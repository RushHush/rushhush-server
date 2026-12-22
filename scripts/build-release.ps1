param(
  [string]$GOOS = "windows",
  [string]$GOARCH = "amd64",
  [string]$Version = "0.1.0-dev",
  [string]$Mirror = "",
  [switch]$FetchUpstreams
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path "$PSScriptRoot\.."
$WebRoot = Resolve-Path "$RepoRoot\..\rushhush-web"
$DocsRoot = Resolve-Path "$RepoRoot\..\rushhush-docs"

Write-Host "=== 1. Building rushhush-web -> internal/webui/dist ==="
Push-Location $WebRoot
pnpm build
if ($LASTEXITCODE -ne 0) { throw "rushhush-web build failed" }
Pop-Location

$BundleName = "rushhush-server-$Version-$GOOS-$GOARCH"
$StageDir = Join-Path $RepoRoot "dist\$BundleName"
if (Test-Path $StageDir) { Remove-Item -Recurse -Force $StageDir }
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

$ExeExt = if ($GOOS -eq "windows") { ".exe" } else { "" }
$ServerBin = Join-Path $StageDir "rushhush-server$ExeExt"

Write-Host "=== 2. Cross-compiling rushhush-server ($GOOS/$GOARCH) ==="
Push-Location $RepoRoot
$env:GOTOOLCHAIN = "local"
$env:CGO_ENABLED = "0"
$env:GOOS = $GOOS
$env:GOARCH = $GOARCH
go build -ldflags="-s -w" -o $ServerBin ./cmd/rushhush-server
if ($LASTEXITCODE -ne 0) { throw "go build failed" }
Pop-Location

Write-Host "=== 3. Copying config template, notices, and optional sidecars ==="
Copy-Item (Join-Path $DocsRoot "deploy\config.example.yaml") (Join-Path $StageDir "config.example.yaml")
Copy-Item (Join-Path $DocsRoot "THIRD_PARTY_NOTICES.md") (Join-Path $StageDir "THIRD_PARTY_NOTICES.md")

$VendorDir = Join-Path $RepoRoot "vendor\$GOOS-$GOARCH"
if ($FetchUpstreams) {
  Write-Host "=== 2.5. Fetching latest upstream binaries ($GOOS/$GOARCH) ==="
  & (Join-Path $PSScriptRoot "fetch-upstreams.ps1") -GOOS $GOOS -GOARCH $GOARCH -Mirror $Mirror
}
foreach ($binName in @("livekit-server", "easytier-core")) {
  $src = Join-Path $VendorDir "$binName$ExeExt"
  if (Test-Path $src) {
    Copy-Item $src (Join-Path $StageDir "$binName$ExeExt")
    Write-Host "  bundled sidecar: $binName$ExeExt"
  } else {
    Write-Host "  [note] $binName$ExeExt not found in $VendorDir (place upstream binary beside rushhush-server before distribution)"
  }
}

$ArchivePath = Join-Path $RepoRoot "dist\$BundleName.zip"
if (Test-Path $ArchivePath) { Remove-Item -Force $ArchivePath }
Compress-Archive -Path "$StageDir\*" -DestinationPath $ArchivePath
Write-Host "=== Done: $ArchivePath ==="
