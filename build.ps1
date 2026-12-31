$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
function Step { & $args[0] $args[1..($args.Count-1)]; if ($LASTEXITCODE) { throw "failed: $args" } }
if (-not (Test-Path .\.venv\Scripts\python.exe)) {
    Step python -m venv .venv
}
$py = (Resolve-Path .\.venv\Scripts\python.exe).Path
Step $py -m pip install --disable-pip-version-check cryptography==51.0.1 pyinstaller==6.22.3 PySide6-Essentials==6.12.1 psutil==7.2.2

# vigilzero.exe     window without arguments, CLI with a subcommand (the console hides itself on double-click)
# vigilzero-cli.exe CLI only, small and quick to start
$builds = @(
    @{ name = "vigilzero"; script = "run_vigilzero.py"; extra = @("--hide-console", "hide-early", "--exclude-module", "PySide6.QtQml", "--exclude-module", "PySide6.QtQuick") },
    @{ name = "vigilzero-cli"; script = "run_vigilzero_cli.py"; extra = @("--exclude-module", "PySide6", "--exclude-module", "shiboken6") }
)
New-Item -ItemType Directory -Force build | Out-Null
$running = foreach ($b in $builds) {
    $log = "build\$($b.name).log"
    $arguments = @("-m", "PyInstaller", "--noconfirm", "--onefile", "--specpath", "build", "--workpath", "build\$($b.name)",
        "--distpath", "dist", "--name", $b.name) + $b.extra + $b.script
    $p = Start-Process $py -ArgumentList $arguments -PassThru -NoNewWindow -RedirectStandardError $log -RedirectStandardOutput "$log.out"
    $null = $p.Handle  # keeps ExitCode readable after the process ends
    @{ process = $p; name = $b.name; log = $log }
}
foreach ($r in $running) { $r.process.WaitForExit() }
foreach ($r in $running) {
    if ($r.process.ExitCode) { Get-Content $r.log -Tail 30; throw "build failed: $($r.name)" }
}
foreach ($b in $builds) {
    $exe = ".\dist\$($b.name).exe"
    Step $exe --help | Out-Null
    Write-Host ("Built dist\{0}.exe ({1:N1} MB)" -f $b.name, ((Get-Item $exe).Length / 1MB))
}
