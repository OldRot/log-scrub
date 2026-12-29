$ErrorActionPreference = "Stop"
$bin = ".\target\release\log-scrub.exe"
$tmp = Join-Path $env:TEMP "log-scrub-e2e"
if (Test-Path $tmp) { Remove-Item $tmp -Recurse -Force }
New-Item -ItemType Directory -Path $tmp | Out-Null
@"
user alice@example.com ip 10.0.0.1 phone +1 212 555 0100
card 4111 1111 1111 1111
token ghp_abcdefghijklmnopqrstuvwxyz0123456789
"@ | Set-Content (Join-Path $tmp "a.log")

& $bin (Join-Path $tmp "a.log") --json | Out-Null
& $bin (Join-Path $tmp "a.log") --in-place
$content = Get-Content (Join-Path $tmp "a.log") -Raw
if ($content -notmatch "\[REDACTED_EMAIL\]") { throw "email not redacted" }
if (Test-Path (Join-Path $tmp "a.log.bak")) { Write-Host "E2E OK" } else { throw "backup missing" }
