# vigilzero

[![Platform: Windows 11](https://img.shields.io/badge/Platform-Windows%2011-blue.svg)](https://www.microsoft.com/windows)
[![Python 3.13](https://img.shields.io/badge/Python-3.13-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**vigilzero** is a native Windows desktop app and command line for watching systems you are authorized to test: uptime, open-port drift, security headers, TLS certificates and network packets, with webhook alerts. Data stays in a local SQLite file. No server, Docker, administrator rights or Python installation is needed to run it.

## Status

| Milestone | Scope | State |
|---|---|---|
| 1 | Core modules, database migrations, window, Dashboard, basic History and Settings | **Done** |
| 2 | Network Scanner & Drift tab: discovery, port profiles, banners, baselines | **Done** |
| 3 | Web Auditor tab: graded headers, cookies, TLS and redirects, with export | **Done** |
| 4 | Packet Monitor tab: Npcap capture with a connection-monitor fallback | **Done** |
| 5 | Hardening and release checks | **Done** |

Roadmap only, not planned in these milestones: a local intercepting HTTP/HTTPS proxy.

## Two executables

| File | Use |
|---|---|
| `vigilzero.exe` | Double-click for the window. With a subcommand it runs as a normal CLI with output and exit codes. |
| `vigilzero-cli.exe` | CLI only. Smaller and quicker to start, so prefer it for scripts and scheduled tasks. |

A console window may flash briefly when you double-click `vigilzero.exe`. `vigilzero.exe --data-dir PATH` opens the window on another data folder.

## The window

| Tab | What it does |
|---|---|
| **Dashboard / Uptime** | Add, edit, enable, disable and remove targets. Check now, or start and stop monitoring. Shows status, latency, uptime for 24 hours, 7 days and all time, and failures in a row. |
| **Network Scanner & Drift** | Discover hosts in a range. Scan one host with a port profile or your own list, and see state, service and banner per port. Compare with a baseline, then **Save Baseline** (replace it with this scan) or **Accept as New Baseline** (accept the changes, keep ports this scan did not cover). |
| **Web Auditor** | Audit any authorized URL. Shows a grade, a TLS summary and findings by severity, each with evidence and what to do. Reopen earlier audits and export to JSON, CSV or Markdown. |
| **Packet Monitor** | Capture packets on one interface with Npcap. Filter by protocol, IP address or subnet, port and text. See the layers and bytes of a packet, and export the filtered list to `.pcap`. Without Npcap it lists this PC's connections with their process. See [Packet monitor](#packet-monitor). |
| **History & Alerts** | Set, clear and test the webhook. Filter past results by host, check and date. Shows the alert log. |
| **Settings & Scope** | Global interval, scan workers, history retention, theme, and an `allow.txt` editor that reports bad lines. |

The status bar shows the database path, scope, capture state and number of active workers. If monitoring was running when you closed the window, it starts again next time. Monitoring only runs while the window (or `serve`) is open.

## Command line

```powershell
.\vigilzero-cli.exe add 192.168.1.1                       # HTTPS, port 443
.\vigilzero-cli.exe add localhost --http --port 8080 --path /health
.\vigilzero-cli.exe add 192.168.1.20 --tcp --port 22 --interval 30
.\vigilzero-cli.exe check
```

| Command | Options | Purpose |
|---|---|---|
| `add HOST` | `--port` `--path` `--http` `--tcp` `--interval` | Add a target. If it exists, its settings are replaced and its history is kept. |
| `edit HOST` | `--port` `--path` `--type http\|https\|tcp` `--interval` | Change only the given settings. `--interval 0` uses the global interval. |
| `enable HOST`, `disable HOST` | | Include or skip a target |
| `remove HOST` | | Delete a target with its results, history and alerts |
| `check [HOST]` | | Uptime check |
| `discover RANGE` | | Find live hosts in an IP, CIDR range or host name |
| `ports HOST` | `--profile quick\|web-db` `--ports 22,80,8000-8100` | Scan one host and show services. Exits `1` if it differs from the baseline. |
| `baseline [HOST]` | `--profile` `--ports` | Save open ports and banners as the baseline (default: `quick`, 26 common ports) |
| `scan [HOST]` | | Compare targets with their baseline, store the result and alert |
| `audit [HOST]` | | Grade web targets. TCP-only targets are skipped with a message. |
| `audit URL` | `--format json\|csv\|md` `--output FILE` | Audit any authorized `http://` or `https://` URL and show or save the findings |
| `history [HOST]` | `--kind` `--limit` | Uptime % and recent results |
| `webhook [URL]` | `--test` `--clear` | Show, set, test or clear the alert webhook |
| `serve` | `--port` `--interval` | Read-only page on `127.0.0.1`. Stops with an error if the port is in use. |

Every command accepts `--data-dir PATH`. Exit codes: `0` passed, `1` failed check, nothing found or error, `2` wrong usage. Characters that a console or pipe cannot show are written as `\uXXXX`.

## Checks performed

- **Uptime:** HTTP, HTTPS or TCP. Down only after three failed attempts. An HTTP status of 500 or higher is a failure.
- **Discovery:** ICMP echo first, then TCP connects to ports 443, 80, 445, 22, 3389 and 135, plus an ARP lookup for the MAC address. It uses Windows' own functions, so no administrator rights are needed. At most 1,024 addresses per run.
- **Ports:** TCP connect only. A port is `open`, `closed` (refused) or `filtered` (no answer in 3 seconds). 64 workers by default, 128 at most.
- **Banners:** at most 512 characters are kept. vigilzero sends a plain `GET /` to well-known HTTP ports and does a TLS handshake on well-known TLS ports, to read the `Server` header, page title and certificate names. On all other ports it only listens, because unexpected input can disturb some devices.
- **Drift:** `opened`, `no_longer_open` and `banner_changed`. Differences are confirmed by a second look. Dates and times inside banners are ignored, and so is a banner that is missing on one side. Only ports covered by both the scan and the baseline are compared.
- **Audit:** see [Web audit](#web-audit).

| State | Meaning | Counts toward uptime | Alerts |
|---|---|---|---|
| `UP` | The check passed | Yes | `RECOVERY`, once, after a failure |
| `DOWN` | The target failed, or its name stopped resolving | Yes | `ALERT`, once per outage |
| `ERROR` | The target could not be tested: out of scope, never resolved, or bad configuration | No | Never |

A new target whose first check fails also sends an `ALERT`. Failed scans and audits alert by the same once-only rule. Work started in the Network Scanner or Web Auditor tab, or with `ports` or `audit URL`, is saved but never alerts and does not appear in the history. `scan`, `audit [HOST]` and `serve` do both.

## Web audit

The audit sends two or three ordinary page requests, plus one per redirect and, for HTTPS, a few extra TLS handshakes. It reads at most 64 KB of the page.

| Area | What is graded |
|---|---|
| Content-Security-Policy | Missing, `unsafe-inline`, `unsafe-eval`, wildcard `*`, no `default-src` |
| Strict-Transport-Security | Missing or off, shorter than one year, no `includeSubDomains`, no `preload` (information only) |
| Other headers | `X-Content-Type-Options`, `X-Frame-Options` or `frame-ancestors`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy` |
| Cookies | `Secure`, `HttpOnly`, `SameSite`. Only names are reported, never values. |
| Certificate | Trusted by Windows, matches the host name, expiry: critical under 7 days, medium under 30 |
| TLS versions | TLS 1.0 and 1.1 still accepted |
| Redirects | HTTP not redirected to HTTPS, HTTPS redirected to HTTP |
| Misconfiguration | CORS open to any site, directory listing, software versions and internal headers |

**Score:** starts at 100. Each CRITICAL costs 40, HIGH 20, MEDIUM 10, LOW 3 and INFO 0. A is 90 or more, B 80, C 70, D 60, and F is anything lower. Any CRITICAL finding means F. An audit *passes* (exit code `0`) if nothing is MEDIUM or worse.

Up to 5 redirects are followed, and every one is checked against the scope before connecting. If a redirect leaves the scope, the page before it is graded. Query strings and logins in URLs are hidden in reports.

## Safety

- **Scope:** only this PC and private networks (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `::1`, `fc00::/7`) unless you list more in `allow.txt` in the data folder: one IP, CIDR range or host name per line, `#` for comments. Bad lines are skipped with a warning. Only add systems you are authorized to test.
- **Ranges:** a CIDR range must lie completely inside the scope, or nothing is sent.
- **No scope escape:** every resolved address must be in scope, and vigilzero connects to the address it checked. Uptime checks do not follow redirects; the web audit follows them only inside the scope.
- **Non-destructive:** the audit is passive. No exploit payloads, password guessing or flooding.
- **Time limits:** each network operation has an overall limit of at most 15 seconds, even if a server answers very slowly.
- **Webhooks:** Discord, Slack or generic JSON. The URL must use `https://`; `http://` is accepted only for this PC. Redirects are not followed and tokens are masked. The URL can also come from `webhook.txt` in the data folder or `VIGILZERO_WEBHOOK_URL`. It is stored unencrypted in your user profile.

## Packet monitor

| | With Npcap | Without Npcap |
|---|---|---|
| Badge | Live Packet Capture (Npcap) | Connection Monitor Fallback — install Npcap for raw packets |
| Shows | Packets on the chosen interface, up to five updates per second | TCP and UDP connections of this PC, every 2 seconds |
| Details | Ethernet, VLAN, ARP, IPv4, IPv6, TCP, UDP and ICMP layers; DNS, HTTP and TLS summaries; hex and ASCII | Addresses, state, PID and process name |
| `.pcap` export | Yes, the packets that match the filter | No |

[Npcap](https://npcap.com/) has its own license. vigilzero does not include, download or install it, and loads it only from the Windows system folder. If Npcap was installed with access limited to administrators, run vigilzero as administrator or use the fallback. After installing Npcap, press **Refresh interfaces**.

- **Out-of-scope packets show headers only.** If either address is outside the authorized scope, the payload is removed as soon as the packet arrives. It is never kept, shown, searched or exported, so DNS, HTTP and TLS names in such packets are hidden too. Normal internet browsing therefore appears as headers. Multicast, broadcast and link-local addresses count as outside.
- **Quoted and tunneled traffic** (ICMP errors, GRE, IPsec and similar) is also hidden, because it can contain packets for other addresses. Tunnels inside TCP or UDP, such as most VPNs, cannot be recognized and are treated as ordinary payload between their two endpoints.
- **Not promiscuous:** only traffic that this PC sends or receives.
- **Limits:** the newest 5,000 packets are kept in memory, with at most 2,048 bytes each. Nothing is written to disk unless you export. **Start** and closing the window clear the list. Packets that arrive while paused are not recorded.
- **`allow.txt`** is read when a capture starts. Host names in it are looked up once, at that moment.
- Encrypted traffic is not decrypted, and split messages are not reassembled.

## Data and upgrades

Data lives in `%LOCALAPPDATA%\vigilzero\vigilzero.db`. The first start of a newer version upgrades the database in place. Before each upgrade it saves a copy such as `vigilzero.db.bak-v0`, named after the old schema version. These copies include your settings and webhook URL, so delete them once you no longer need them.

## Architecture

```text
run_vigilzero.py        window, or CLI with a subcommand
run_vigilzero_cli.py    CLI only
vigilzero/
  scope.py     allow.txt, name resolution, authorized-target guard
  db.py        SQLite schema, migrations and queries
  scanner.py   discovery, banners, baselines and drift
  auditor.py   web audit, grading and export
  checks.py    uptime, port probes, HTTP and TLS transport, webhook delivery
  sniffer.py   Npcap capture, packet decoding, .pcap export, connection list
  service.py   runs and stores checks, alert rules, background monitor
  web.py       the optional `serve` page
  cli.py       arguments and printing
  gui/         window, tabs, table model, background jobs
tests/         unit and window tests
legacy/        archived FastAPI/PostgreSQL/Kubernetes version, not used by the app
```

The window, CLI and `serve` share `service.py`. Network and database work runs in background threads, table updates are limited to five per second, and closing the window stops running work.

## Build and test

Needs Windows and Python 3.12 or newer. Administrator rights are not needed.

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The build script creates `.venv`, installs pinned packages and writes both files to `dist\`. On GitHub, `windows.yml` lints, builds and tests vigilzero, and `ci.yml` checks the archive in `legacy/` when it changes.

The executables are not code-signed, so Windows SmartScreen or an antivirus may warn about them. Building from source avoids relying on a downloaded file.

### Release check results

Windows 11, Python 3.13.14, PyInstaller 6.22.3, PySide6 6.12.1, cryptography 51.0.1, without administrator rights:

| Check | Result |
|---|---|
| Unit and window tests | 117 passed, exit 0 |
| `build.ps1` | exit 0: `vigilzero.exe` 41.3 MB, `vigilzero-cli.exe` 12.8 MB |
| CLI run from a temporary folder, data path with spaces | 43 of 43 commands returned the expected exit code, on each executable |
| Drift on a live loopback service | Opened and closed ports and a changed SSH banner were reported |
| HTTPS audit with each executable | Self-signed certificate, expiry and TLS 1.0/1.1 reported |
| Out-of-scope ranges and redirects | Refused before anything was sent |
| Npcap capture on loopback | Decoded correctly. All of a 30,000-packet burst was received, and Stop took 0.1 s. |
| Every tab of the built window | Check, monitor, scan, save a baseline, audit, history, settings and a loopback capture all worked. Closing during a capture exited 0. |
| Fresh copy of the published files | Built and tested in an empty folder |
| Legacy tests | 5 passed (with current packages on Python 3.13; its Docker images were not built) |
| Secret sweep | No real credentials. The archive in `legacy/` contains placeholder database passwords. |
| Window from a temporary folder | Opened in about 3.9 s, about 88 MB of memory, exit 0, no process left |

Tests use loopback and simulated hosts. ARP lookup, discovery and audits on a real network were not part of them. The connection fallback was tested by simulating a missing Npcap.

## Licenses

vigilzero is [MIT licensed](LICENSE), copyright © 2026 Mahmoud Ajam. The window uses [Qt for Python (PySide6)](https://doc.qt.io/qtforpython-6/) under the LGPL-3.0. PySide6 is unmodified; to use another version, change its version in `build.ps1` and rebuild. The connection list uses [psutil](https://github.com/giampaolo/psutil) (BSD-3-Clause).
