param(
  [string]$GOOS = "windows",
  [string]$GOARCH = "amd64",
  [string]$Only = "easytier",
  [string]$Version = "latest",
  [string]$Mirror = "",
  [switch]$CheckOnly,
  [switch]$CopyToDesktop
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path "$PSScriptRoot\.."
$DesktopBinDir = Resolve-Path "$RepoRoot\..\rushhush-desktop\src-tauri\binaries"
$VendorDir = Join-Path $RepoRoot "upstreams\$GOOS-$GOARCH"
New-Item -ItemType Directory -Force -Path $VendorDir | Out-Null

$env:GOTOOLCHAIN = "local"
$argsList = @("run", "./cmd/rushhush-server", "update", "--os", $GOOS, "--arch", $GOARCH, "--only", $Only, "--version", $Version, "--dest", $VendorDir)
if ($CheckOnly) { $argsList += "--check" }
if ($Mirror -ne "") { $argsList += @("--mirror", $Mirror) }

Push-Location $RepoRoot
& go @argsList
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "upstream fetch failed" }
Pop-Location

if ($CopyToDesktop -and -not $CheckOnly) {
  $triple = switch ("$GOOS-$GOARCH") {
    "windows-amd64" { "x86_64-pc-windows-msvc.exe" }
    "windows-arm64" { "aarch64-pc-windows-msvc.exe" }
    "linux-amd64"   { "x86_64-unknown-linux-gnu" }
    "linux-arm64"   { "aarch64-unknown-linux-gnu" }
    "darwin-amd64"  { "x86_64-apple-darwin" }
    "darwin-arm64"  { "aarch64-apple-darwin" }
    default { "" }
  }
  $ext = if ($GOOS -eq "windows") { ".exe" } else { "" }
  $srcEt = Join-Path $VendorDir "easytier-core$ext"
  if ($triple -ne "" -and (Test-Path $srcEt)) {
    $dstEt = Join-Path $DesktopBinDir "easytier-core-$triple"
    Copy-Item -Force $srcEt $dstEt
    Write-Host "Copied EasyTier sidecar -> $dstEt"
  }
}
