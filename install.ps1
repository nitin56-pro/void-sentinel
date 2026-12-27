# VOID SENTINEL — One-Command Installer for Windows (PowerShell)
# Creates an isolated .venv so your system Python stays clean.
# Optional: pass -WithWatch to also install TUI & Live Watch dependencies.
param([switch]$WithWatch)
$ErrorActionPreference = "Stop"

$AppDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvDir = Join-Path $AppDir ".venv"
$VenvPy = Join-Path $VenvDir "Scripts\python.exe"
$VenvCli = Join-Path $VenvDir "Scripts\void-sentinel.exe"

Write-Host ""
Write-Host "=== VOID SENTINEL Installer (Windows) ===" -ForegroundColor Cyan
Write-Host ""

$pyCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pyCmd) {
    Write-Host "[ERROR] Python is not installed or not in PATH." -ForegroundColor Red
    Write-Host "Install Python 3.9+ from https://www.python.org/downloads/ (check 'Add Python to PATH')."
    exit 1
}

$pyOk = & python -c "import sys; print(int(sys.version_info >= (3, 9)))"
if ($pyOk -ne "1") {
    Write-Host "[ERROR] Python 3.9+ is required. Found: $(& python --version)" -ForegroundColor Red
    exit 1
}

Write-Host "[1/2] Setting up isolated environment (.venv)..."
if (-not (Test-Path $VenvPy)) {
    & python -m venv $VenvDir
}

Write-Host "[2/2] Installing VOID SENTINEL inside .venv..."
& $VenvPy -m pip install --quiet --upgrade pip | Out-Null
if ($WithWatch) {
    Write-Host "      (including optional TUI & Live Watch: textual, psutil, scapy)"
    & $VenvPy -m pip install --quiet -e "${AppDir}[watch]"
} else {
    & $VenvPy -m pip install --quiet -e $AppDir
}

Write-Host ""
Write-Host "==========================================================" -ForegroundColor Green
Write-Host "  VOID SENTINEL installed successfully!" -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green
& $VenvCli check

Write-Host ""
Write-Host "Run anytime from this folder (or double-click start.bat):"
Write-Host "  .\.venv\Scripts\void-sentinel.exe          # Interactive menu"
Write-Host "  .\.venv\Scripts\void-sentinel.exe test     # Safe preview (nothing runs)"
Write-Host "  .\.venv\Scripts\void-sentinel.exe scan     # Quick authorized check + report"
Write-Host "  .\.venv\Scripts\void-sentinel.exe gui      # Desktop GUI"
Write-Host ""
