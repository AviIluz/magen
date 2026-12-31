param(
    [switch]$NoAutoStart,
    [switch]$NoLaunch,
    [string]$InstallDir = "$env:LOCALAPPDATA\Programs\Magen"
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$DataDir = "$env:LOCALAPPDATA\Magen"
$LogFile = "$DataDir\logs\magen.log"

Write-Host "=== Magen v1-core Windows Installer ===" -ForegroundColor Cyan

# Check required binaries
foreach ($bin in @("magen.exe", "magen-agent.exe")) {
    if (-not (Test-Path (Join-Path $ScriptDir $bin))) {
        throw "Missing required binary: $bin in $ScriptDir"
    }
}

# Stop existing instance cleanly if installed
$ExistingCli = Join-Path $InstallDir "magen.exe"
if (Test-Path $ExistingCli) {
    Write-Host "Stopping existing Magen instance..."
    & $ExistingCli stop 2>&1 | Out-Host
    Start-Sleep -Milliseconds 500
}

# Create installation directory and copy files
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path "$DataDir\logs" | Out-Null
New-Item -ItemType Directory -Force -Path "$DataDir\lists" | Out-Null

$Files = @("magen.exe", "magen-agent.exe", "start-magen.cmd", "uninstall.ps1", "harden-browsers.ps1", "enable-safesearch-hosts.ps1", "README-HE.md")
foreach ($f in $Files) {
    $src = Join-Path $ScriptDir $f
    if (Test-Path $src) {
        Copy-Item -Path $src -Destination (Join-Path $InstallDir $f) -Force
    }
}

$InstalledCli = Join-Path $InstallDir "magen.exe"
Write-Host "Installed binaries to: $InstallDir" -ForegroundColor Green

# Autostart on Windows logon (HKCU Run, no admin required)
if (-not $NoAutoStart) {
    & $InstalledCli autostart-on | Out-Host
} else {
    Write-Host "Skipped logon autostart (-NoAutoStart specified)."
}

# Launch and run health check
if (-not $NoLaunch) {
    Write-Host "Launching Magen v1-core silent background service..."
    & $InstalledCli start | Out-Host
}

Write-Host ""
Write-Host "=== Ready ===" -ForegroundColor Green
Write-Host "Run / Status:  & `"$InstalledCli`" health"
Write-Host "Open UI:       http://127.0.0.1:17891/"
Write-Host "Log file:      $LogFile"
Write-Host "Uninstall:     powershell -ExecutionPolicy Bypass -File `"$InstallDir\uninstall.ps1`""
