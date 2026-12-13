# -----------------------------------------------------------------------------
# CubeX Monorepo Build Script (Windows PowerShell)
# -----------------------------------------------------------------------------
param(
    [switch]$BuildWindows
)
$ErrorActionPreference = "Stop"

Write-Host "[1/3] Building Twilight Crystal Web Frontend..." -ForegroundColor Cyan
Set-Location -Path "$PSScriptRoot\..\web"
npm.cmd run build
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
python "$PSScriptRoot\precompress_dist.py"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if ($BuildWindows) {
    Write-Host "[2/3] Compiling Windows Host Binaries (cubexd.exe / cubex.exe)..." -ForegroundColor Green
    Set-Location -Path "$PSScriptRoot\.."
    go build -ldflags="-s -w" -o dist/cubexd.exe ./cmd/cubexd
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    go build -ldflags="-s -w" -o dist/cubex.exe ./cmd/cubex
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} else {
    Write-Host "[2/3] Skipping Windows Binaries (Strict Gating Policy active, use -BuildWindows to enable)" -ForegroundColor DarkGray
    Set-Location -Path "$PSScriptRoot\.."
}

Write-Host "[3/3] Building Linux amd64, arm64 and armv7 with checksums..." -ForegroundColor Yellow
python "$PSScriptRoot\compile_linux.py"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
