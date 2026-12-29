$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

# Determine version from Cargo.toml
$cargo = Get-Content (Join-Path $root "Cargo.toml")
$versionLine = ($cargo | Select-String '^version\s*=\s*"([^"]+)"').Matches.Groups[1].Value
if (-not $versionLine) { throw "Could not read version from Cargo.toml" }
$version = $versionLine
$artifactName = "log-scrub-v$version-windows-x64.zip"

Write-Host "==> cargo test"
cargo test

Write-Host "==> cargo build --release"
cargo build --release

$dist = Join-Path $root "dist"
if (Test-Path $dist) { Remove-Item $dist -Recurse -Force }
New-Item -ItemType Directory -Path $dist | Out-Null

$stage = Join-Path $dist "stage"
New-Item -ItemType Directory -Path $stage | Out-Null
Copy-Item (Join-Path $root "target\release\log-scrub.exe") (Join-Path $stage "log-scrub.exe")
Copy-Item (Join-Path $root "README.md") (Join-Path $stage "README.md")
Copy-Item (Join-Path $root "LICENSE") (Join-Path $stage "LICENSE")
Copy-Item (Join-Path $root "CHANGELOG.md") (Join-Path $stage "CHANGELOG.md")

$zipPath = Join-Path $dist $artifactName
Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $zipPath -Force

# SHA256SUMS
$hash = (Get-FileHash $zipPath -Algorithm SHA256).Hash.ToLower()
"$hash  $artifactName" | Set-Content (Join-Path $dist "SHA256SUMS.txt")

# cleanup stage
Remove-Item $stage -Recurse -Force

Write-Host "Created: $zipPath"
Write-Host "SHA256: $hash"