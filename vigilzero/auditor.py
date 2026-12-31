"""Passive web security audit: headers, cookies, TLS, redirects and common misconfigurations.

Sends ordinary GET requests and TLS handshakes only. No database, no printing.
"""
import csv
import http.client
import io
import ipaddress
import json
import re
import ssl
import urllib.parse
from datetime import datetime, timezone

from cryptography import x509

from . import checks, scope
from .scanner import _clean

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
PENALTY = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 10, "LOW": 3, "INFO": 0}
MAX_REDIRECTS = 5
BODY_CAP = 64 * 1024
YEAR = 31536000
PROBE_ORIGIN = "https://vigilzero.invalid"  # .invalid can never be a real site
_SESSION = re.compile(r"sess|sid\b|auth|token|jwt|login", re.I)
_READABLE_BY_DESIGN = re.compile(r"csrf|xsrf", re.I)  # scripts must read these cookies


# --- URLs -------------------------------------------------------------------

def parse_url(text):
    """Return {host, port, path, https, tcp}. Raises ValueError for anything but a plain http(s) URL."""
    text = text.strip()
    if "://" not in text:
        text = f"https://{text}"
    try:
        parts = urllib.parse.urlsplit(text)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise ValueError("the URL is malformed") from None
    if parts.scheme not in ("http", "https") or not host:
        raise ValueError("enter an http:// or https:// URL")
    if "@" in parts.netloc:
        raise ValueError("the URL must not contain a user name or password")
    if port == 0:
        raise ValueError("port must be 1-65535")
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        if not scope.is_valid_hostname(host.rstrip(".")):
            raise ValueError(f"not a valid host name: {host!r}") from None
    path = urllib.parse.quote(parts.path or "/", safe="/%:@!$&'()*+,;=~-._")
    if parts.query:
        path += "?" + urllib.parse.quote(parts.query, safe="/%:@!$&'()*+,;=~-._?[]")
    https = parts.scheme == "https"
    return {"host": host, "port": port or (443 if https else 80), "path": path, "https": https, "tcp": False}


def build_url(t):
    host = f"[{t['host']}]" if ":" in t["host"] else t["host"]
    default = 443 if t["https"] else 80
    port = "" if t["port"] == default else f":{t['port']}"
    return f"{'https' if t['https'] else 'http'}://{host}{port}{t['path']}"


def public_url(url):
    """URL for reports. The query and any login may hold secrets, so they are hidden."""
    head, mark, _ = url.partition("?")
    head = re.sub(r"(//)[^/]*@", r"\1***@", head)
    return _clean(head, 300) + ("?***" if mark else "")


# --- helpers ----------------------------------------------------------------

def _finding(severity, check, title, evidence, remediation):
    return {"severity": severity, "check": check, "title": title, "evidence": _clean(evidence, 300), "remediation": remediation}


def _values(headers, name):
    return [v.strip() for k, v in headers if k == name]


def _value(headers, name):
    return ", ".join(_values(headers, name))


# --- headers ----------------------------------------------------------------

def _policies(headers):
    """Every enforced CSP as {directive: [sources]}. Browsers apply all of them together."""
    out = []
    for policy in ",".join(_values(headers, "content-security-policy")).split(","):
        directives = {}
        for part in policy.split(";"):
            words = part.split()
            if words:
                directives.setdefault(words[0].lower(), [w.lower() for w in words[1:]])
        if directives:
            out.append(directives)
    return out


def _check_csp(headers):
    policies = _policies(headers)
    fix = "Send a policy such as: default-src 'self'; object-src 'none'; frame-ancestors 'none'"
    if not policies:
        only = _value(headers, "content-security-policy-report-only")
        evidence = "only Content-Security-Policy-Report-Only is sent, which blocks nothing" if only else "header not sent"
        return [_finding("MEDIUM", "csp", "No Content-Security-Policy", evidence, fix)]
    found = []

    def everywhere(test):
        """A weakness only matters if no other policy closes it."""
        return all(test(p) for p in policies)

    def sources(policy, name):
        return policy.get(name, policy.get("default-src"))

    def inline(policy):
        src = sources(policy, "script-src")
        # Browsers ignore 'unsafe-inline' when a nonce, hash or strict-dynamic is present.
        return src is not None and "'unsafe-inline'" in src and not any(
            s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) or s == "'strict-dynamic'" for s in src)

    def has(name, word):
        return lambda p: word in (sources(p, name) or ())

    text = _value(headers, "content-security-policy")
    if everywhere(lambda p: "default-src" not in p):
        found.append(_finding("LOW", "csp-default", "CSP has no default-src", text,
                              "Add default-src 'self' so that resource types you did not list are restricted too."))
    if everywhere(inline):
        found.append(_finding("MEDIUM", "csp-inline", "CSP allows inline scripts ('unsafe-inline')", text,
                              "Remove 'unsafe-inline' and use nonces or hashes for the inline scripts you need."))
    elif everywhere(has("style-src", "'unsafe-inline'")):
        found.append(_finding("LOW", "csp-inline-style", "CSP allows inline styles ('unsafe-inline')", text,
                              "Move inline styles to files, or use nonces or hashes."))
    if everywhere(has("script-src", "'unsafe-eval'")):
        found.append(_finding("MEDIUM", "csp-eval", "CSP allows eval ('unsafe-eval')", text,
                              "Remove 'unsafe-eval' and replace code that builds scripts from text."))
    wild = sorted({name for p in policies for name, src in p.items() if "*" in src and name != "frame-ancestors"})
    if wild and everywhere(lambda p: any("*" in src for src in p.values())):
        serious = {"default-src", "script-src", "object-src"} & set(wild)
        found.append(_finding("MEDIUM" if serious else "LOW", "csp-wildcard", f"CSP allows any source (*) in {', '.join(wild)}",
                              text, "Replace * with the exact origins you load from."))
    return found


def _check_framing(headers):
    ancestors = [p["frame-ancestors"] for p in _policies(headers) if "frame-ancestors" in p]
    legacy = _value(headers, "x-frame-options").upper()
    if ancestors:  # browsers ignore X-Frame-Options when frame-ancestors is present
        safe, evidence = any("*" not in a for a in ancestors), f"frame-ancestors {' '.join(ancestors[0])}"
    else:
        safe, evidence = legacy in ("DENY", "SAMEORIGIN"), f"X-Frame-Options: {legacy}" if legacy else "header not sent"
    return [] if safe else [_finding(
        "MEDIUM", "framing", "Any site can show this page in a frame", evidence,
        "Send Content-Security-Policy: frame-ancestors 'none' (or 'self'), or X-Frame-Options: DENY.")]


def _check_hsts(headers, host):
    try:
        ipaddress.ip_address(host)
        return [_finding("INFO", "hsts", "HSTS does not apply to IP addresses", host,
                         "Use a host name to benefit from HSTS.")]
    except ValueError:
        pass
    values = _values(headers, "strict-transport-security")
    fix = "Send Strict-Transport-Security: max-age=31536000; includeSubDomains"
    if not values:
        return [_finding("MEDIUM", "hsts", "No Strict-Transport-Security", "header not sent", fix)]
    parts = [p.strip().lower() for p in values[0].split(";")]  # browsers use the first header only
    age = next((re.fullmatch(r'max-age\s*=\s*"?(\d+)"?', p) for p in parts if p.startswith("max-age")), None)
    if not age or int(age[1]) == 0:
        return [_finding("MEDIUM", "hsts", "Strict-Transport-Security is switched off", values[0], fix)]
    found = []
    if int(age[1]) < YEAR:
        found.append(_finding("LOW", "hsts-age", "HSTS lasts less than one year", values[0], fix))
    if "includesubdomains" not in parts:
        found.append(_finding("LOW", "hsts-subdomains", "HSTS does not cover subdomains", values[0],
                              "Add includeSubDomains once every subdomain works over HTTPS."))
    if "preload" not in parts:
        found.append(_finding("INFO", "hsts-preload", "HSTS preload is not requested", values[0],
                              "Optional: add preload and submit the domain at hstspreload.org. This is hard to undo."))
    return found


def _check_simple_headers(headers):
    found = []
    value = _value(headers, "x-content-type-options")
    if value.lower() != "nosniff":
        found.append(_finding("LOW", "nosniff", "Browsers may guess content types",
                              value or "X-Content-Type-Options not sent", "Send X-Content-Type-Options: nosniff"))
    value = _value(headers, "referrer-policy")
    policy = value.split(",")[-1].strip().lower()
    safe = ("no-referrer", "same-origin", "origin", "strict-origin", "origin-when-cross-origin",
            "strict-origin-when-cross-origin")
    if policy not in safe:
        found.append(_finding("LOW", "referrer", "Referrer-Policy is weak" if value else "No Referrer-Policy",
                              value or "header not sent", "Send Referrer-Policy: strict-origin-when-cross-origin"))
    if not _value(headers, "permissions-policy"):
        found.append(_finding("LOW", "permissions", "No Permissions-Policy", "header not sent",
                              "Switch off features you do not use, for example: camera=(), microphone=(), geolocation=()"))
    value = _value(headers, "cross-origin-opener-policy")
    if value.split(";")[0].strip().lower() not in ("same-origin", "same-origin-allow-popups", "noopener-allow-popups"):
        found.append(_finding("LOW", "coop", "No protective Cross-Origin-Opener-Policy", value or "header not sent",
                              "Send Cross-Origin-Opener-Policy: same-origin"))
    return found


def _check_cookies(headers, https):
    """Only cookie names are reported, never values."""
    issues = {}
    for raw in _values(headers, "set-cookie"):
        first, *attributes = raw.split(";")
        name = first.partition("=")[0].strip() or "(unnamed)"
        attrs = {a.partition("=")[0].strip().lower(): a.partition("=")[2].strip().lower() for a in attributes}
        if "secure" not in attrs and (https or attrs.get("samesite") == "none"):
            issues.setdefault("secure", []).append(name)
        if "httponly" not in attrs and not _READABLE_BY_DESIGN.search(name):
            issues.setdefault("httponly-session" if _SESSION.search(name) else "httponly", []).append(name)
        if attrs.get("samesite") not in ("lax", "strict", "none"):
            issues.setdefault("samesite", []).append(name)
    texts = {
        "secure": ("MEDIUM", "Cookies can be sent without encryption", "Add the Secure attribute."),
        "httponly-session": ("MEDIUM", "Scripts can read session cookies", "Add the HttpOnly attribute."),
        "httponly": ("LOW", "Scripts can read cookies", "Add HttpOnly unless a script needs the cookie."),
        "samesite": ("LOW", "Cookies without SameSite", "Add SameSite=Lax, or Strict for sensitive cookies."),
    }
    return [_finding(texts[k][0], f"cookie-{k}", texts[k][1], "cookies: " + ", ".join(sorted(set(names))), texts[k][2])
            for k, names in issues.items()]


def _check_leaks(headers, body):
    found = []
    server = _value(headers, "server")
    if re.search(r"\d", server):
        found.append(_finding("LOW", "server-version", "The Server header reveals a version", server,
                              "Configure the server to hide its version number."))
    names = ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")
    shown = [f"{n}: {_value(headers, n)}" for n in names if _value(headers, n)]
    if shown:
        found.append(_finding("LOW", "framework", "Headers reveal the software in use", "; ".join(shown),
                              "Remove these headers."))
    names = ("x-debug-token", "x-debug-token-link", "x-backend-server", "x-served-by", "x-runtime", "sourcemap", "x-sourcemap")
    shown = [n for n in names if _value(headers, n)]
    if shown:
        found.append(_finding("INFO", "internal-headers", "Headers reveal internal details", ", ".join(shown),
                              "Remove debugging and infrastructure headers from public responses."))
    text = body.decode("utf-8", "replace")
    listing = re.search(r"<title>\s*(Index of /[^<]*|Directory listing for [^<]*)|\[To Parent Directory\]", text, re.I)
    if listing:
        found.append(_finding("MEDIUM", "directory-listing", "The server lists the files in a folder", listing[1] or listing[0],
                              "Switch off directory listing, or add an index page."))
    return found


def _check_cors(headers):
    origin, credentials = _value(headers, "access-control-allow-origin"), _value(headers, "access-control-allow-credentials")
    fix = "Compare Origin with a fixed list of trusted sites and answer only those."
    if origin == PROBE_ORIGIN:
        if credentials.lower() == "true":
            return [_finding("HIGH", "cors", "Any website can read data of logged-in users (CORS)",
                             "a made-up Origin was accepted, with credentials", fix)]
        return [_finding("MEDIUM", "cors", "CORS accepts any website", "a made-up Origin was accepted", fix)]
    if origin == "*":
        return [_finding("LOW", "cors", "CORS allows every website", "Access-Control-Allow-Origin: *",
                         "Fine for public data. Otherwise allow only the sites that need access.")]
    return []


# --- TLS --------------------------------------------------------------------

def _old_context(low, high=None):
    """Client settings that accept old protocol versions, to find out what a server offers."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    ctx.minimum_version = low
    if high is not None:
        ctx.maximum_version = high
    return ctx


def _host_matches(host, sans):
    host = host.lower().rstrip(".")
    for name in sans:
        name = name.lower().rstrip(".")
        if name == host or (name.startswith("*.") and "." in host and host.split(".", 1)[1] == name[2:]):
            return True
    return False


def _inspect_tls(t, ip, der, version, cancel):
    """Return (summary, findings)."""
    cert = x509.load_der_x509_certificate(der)
    try:
        alt = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        sans = [str(n.value) for n in alt if isinstance(n, (x509.DNSName, x509.IPAddress))]
    except x509.ExtensionNotFound:
        sans = []
    now = datetime.now(timezone.utc)
    start, end = cert.not_valid_before_utc, cert.not_valid_after_utc
    days = (end - now).days
    trust_error = checks.trust_error(t, ip, cancel)
    legacy = []
    for name, number in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            checks.handshake(t, ip, _old_context(number, number), cancel)
            legacy.append(name)
        except (OSError, ValueError):
            pass  # refused, which is what we want
    summary = {
        "version": version, "legacy": legacy, "issuer": _clean(cert.issuer.rfc4514_string(), 200),
        "subject": _clean(cert.subject.rfc4514_string(), 200), "sans": [_clean(s, 100) for s in sans[:50]],
        "not_after": end.isoformat(timespec="seconds"), "days": days, "trusted": trust_error is None,
        "host_match": _host_matches(t["host"], sans),
    }
    found = []
    until = f"valid until {end:%Y-%m-%d}"
    if now >= end:
        found.append(_finding("CRITICAL", "cert-expiry", "The certificate has expired", until, "Renew the certificate."))
    elif now < start:
        found.append(_finding("CRITICAL", "cert-expiry", "The certificate is not valid yet", f"valid from {start:%Y-%m-%d}",
                              "Check the server's clock and the certificate."))
    elif days < 7:
        found.append(_finding("CRITICAL", "cert-expiry", f"The certificate expires in {days} days", until, "Renew it now."))
    elif days < 30:
        found.append(_finding("MEDIUM", "cert-expiry", f"The certificate expires in {days} days", until,
                              "Renew it soon and automate renewal."))
    if trust_error and start <= now < end:  # an expired certificate always fails this test too
        found.append(_finding("HIGH", "cert-trust", "Windows does not trust the certificate", trust_error,
                              "Use a certificate from a trusted authority and send the full chain."))
    if not summary["host_match"]:
        found.append(_finding("HIGH", "cert-host", "The certificate is for another name",
                              f"{t['host']} is not in: {', '.join(sans[:10]) or 'no names'}",
                              "Issue a certificate that lists this name under Subject Alternative Name."))
    if version in ("SSLv3", "TLSv1", "TLSv1.1"):
        found.append(_finding("HIGH", "tls-version", f"The best protocol offered is {version}", version,
                              "Enable TLS 1.2 and 1.3."))
    elif legacy:
        found.append(_finding("MEDIUM", "tls-legacy", f"Outdated protocols are accepted: {', '.join(legacy)}",
                              f"a handshake offering only {legacy[0]} succeeded", "Accept only TLS 1.2 and 1.3."))
    return summary, found


# --- audit ------------------------------------------------------------------

def _get(t, ip, cancel, headers=None):
    ctx = _old_context(ssl.TLSVersion.TLSv1) if t["https"] else None
    return checks.exchange(t, ip, cancel=cancel, headers=headers, body_cap=BODY_CAP, ctx=ctx)


def _next_hop(t, response):
    """Target of a redirect, or None."""
    if response["status"] not in (301, 302, 303, 307, 308):
        return None
    location = _value(response["headers"], "location")
    if not location:
        return None
    try:
        return urllib.parse.urljoin(build_url(t), location)
    except ValueError:
        return location  # malformed; parse_url will reject it with a readable message


def _follow(t, allow, cancel):
    """Follow redirects, checking the scope before each connection. Returns (target, ip, response, urls, findings)."""
    ip = scope.resolve(t["host"], allow, cancel=cancel)
    response = _get(t, ip, cancel)
    urls, found = [build_url(t)], []
    while (url := _next_hop(t, response)) is not None:
        shown = public_url(url)
        try:
            hop = parse_url(url)
            if len(urls) > MAX_REDIRECTS:
                raise ValueError(f"more than {MAX_REDIRECTS} redirects")
            hop_ip = scope.resolve(hop["host"], allow, cancel=cancel)
        except (ValueError, OSError) as e:
            if isinstance(e, ValueError) and "outside the allowed scope" in str(e):
                reason = "its host is outside the allowed scope"
            else:
                reason = str(e)
            found.append(_finding("INFO", "redirect-stopped", "A redirect was not followed", f"{shown} ({reason})",
                                  "The response before this redirect was graded. "
                                  "Add the host to allow.txt only if you may test it."))
            break
        if t["https"] and not hop["https"]:
            found.append(_finding("HIGH", "redirect-downgrade", "HTTPS redirects to unencrypted HTTP", shown,
                                  "Redirect to an https:// address."))
        t, ip = hop, hop_ip
        response = _get(t, ip, cancel)
        urls.append(url)
    return t, ip, response, urls, found


def _check_plain_http(t, ip, first, cancel):
    """Is unencrypted HTTP redirected to HTTPS?"""
    fix = "Redirect every http:// request to https:// with status 301 or 308."
    if not t["https"]:
        if ipaddress.ip_address(ip).is_loopback:
            return [_finding("INFO", "plain-http", "Served without encryption on this PC only", public_url(build_url(t)),
                             "Use HTTPS before other machines can reach it.")]
        return [_finding("MEDIUM", "plain-http", "The page is served without encryption", public_url(build_url(t)), fix)]
    if not first["https"] or t["port"] != 443:
        return []  # already seen redirecting, or an unusual port with no matching HTTP port
    plain = {**t, "https": False, "port": 80, "path": "/"}
    try:
        response = checks.exchange(plain, ip, timeout=4.0, cancel=cancel)
    except (OSError, http.client.HTTPException):
        return []  # nothing answers on port 80
    url = _next_hop(plain, response)
    if url and url.lower().startswith("https://"):
        return []
    return [_finding("MEDIUM", "http-redirect", "HTTP is not redirected to HTTPS",
                     f"{public_url(build_url(plain))} answered {response['status']}", fix)]


def grade(findings):
    """Return (score, letter)."""
    score = max(0, 100 - sum(PENALTY[f["severity"]] for f in findings))
    if any(f["severity"] == "CRITICAL" for f in findings):
        score = min(score, 59)
    return score, next((letter for floor, letter in ((90, "A"), (80, "B"), (70, "C"), (60, "D")) if score >= floor), "F")


def audit(t, allow=(), cancel=None):
    """Audit one URL and return the report."""
    final, ip, response, urls, found = _follow(t, allow, cancel)
    headers, tls = response["headers"], None
    if final["https"]:
        tls, tls_findings = _inspect_tls(final, ip, response["der"], response["tls_version"], cancel)
        found += tls_findings + _check_hsts(headers, final["host"])
    found += _check_plain_http(final, ip, t, cancel)
    found += _check_csp(headers) + _check_framing(headers) + _check_simple_headers(headers)
    found += _check_cookies(headers, final["https"]) + _check_leaks(headers, response["body"])
    try:
        found += _check_cors(_get(final, ip, cancel, {"Origin": PROBE_ORIGIN})["headers"])
    except (OSError, http.client.HTTPException):
        found.append(_finding("INFO", "cors", "The CORS check got no answer", "", "Run the audit again."))
    if response["status"] >= 400:
        found.append(_finding("INFO", "status", "An error page was graded", f"HTTP {response['status']}",
                              "Audit a page that loads normally for a representative grade."))
    found.sort(key=lambda f: SEVERITIES.index(f["severity"]))
    score, letter = grade(found)
    return {
        "url": public_url(build_url(t)), "final_url": public_url(urls[-1]), "host": t["host"], "status": response["status"],
        "at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "score": score, "grade": letter,
        "redirects": [public_url(u) for u in urls[1:]], "tls": tls, "findings": found,
    }


def counts(report):
    return {s: n for s in SEVERITIES if (n := sum(f["severity"] == s for f in report["findings"]))}


def passed(report):
    """An audit passes if nothing is MEDIUM or worse."""
    return not any(f["severity"] in SEVERITIES[:3] for f in report["findings"])


def tls_line(tls):
    if not tls:
        return "No TLS: the page was loaded over http://"
    trust = "trusted" if tls["trusted"] else "not trusted"
    names = ", ".join(tls["sans"][:4]) or "none"
    return (f"{tls['version']}, {trust}, {tls['days']} days left, issuer {tls['issuer']}, subject {tls['subject'] or '-'}, "
            f"names {names}{' ...' if len(tls['sans']) > 4 else ''}")


# --- export -----------------------------------------------------------------

def _csv_cell(value):
    """Spreadsheets run cells that start with these characters as formulas."""
    text = str(value)
    return f"'{text}" if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def _md(text):
    text = str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"([\\`*_\[\]|])", r"\\\1", text).replace("\n", " ")


def export(report, kind):
    """Return the report as json, csv or md text."""
    if kind == "json":
        return json.dumps(report, indent=2) + "\n"  # ASCII only, so it survives any console encoding
    if kind == "csv":
        out = io.StringIO()
        writer = csv.writer(out, lineterminator="\n")
        writer.writerow(("url", "at", "grade", "score", "severity", "check", "title", "evidence", "remediation"))
        for f in report["findings"]:
            row = (report["final_url"], report["at"], report["grade"], report["score"], f["severity"], f["check"], f["title"],
                   f["evidence"], f["remediation"])
            writer.writerow([_csv_cell(v) for v in row])
        return out.getvalue()
    if kind != "md":
        raise ValueError(f"unknown format: {kind}")
    lines = [
        "# vigilzero web audit", "", f"- **URL:** {_md(report['url'])}", f"- **Graded page:** {_md(report['final_url'])}",
        f"- **Time (UTC):** {report['at']}", f"- **Grade:** {report['grade']} ({report['score']}/100)",
        f"- **TLS:** {_md(tls_line(report['tls']))}", "", "| Severity | Finding | Evidence | What to do |", "|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {_md(f['title'])} | {_md(f['evidence'])} | {_md(f['remediation'])} |")
    if not report["findings"]:
        lines.append("| - | Nothing found | | |")
    return "\n".join(lines) + "\n"
