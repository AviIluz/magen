param(
    [switch]$PurgeData,
    [string]$InstallDir = "$env:LOCALAPPDATA\Programs\Magen"
)

$ErrorActionPreference = "Continue"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$DataDir = "$env:LOCALAPPDATA\Magen"

Write-Host "=== Magen v1-core Clean Uninstall ===" -ForegroundColor Cyan

# Find magen.exe (installed copy or local package copy)
$Cli = Join-Path $InstallDir "magen.exe"
if (-not (Test-Path $Cli)) {
    $Cli = Join-Path $ScriptDir "magen.exe"
}

if (Test-Path $Cli) {
    Write-Host "Stopping Magen cleanly..."
    & $Cli stop | Out-Host
    Write-Host "Removing logon autostart entry..."
    & $Cli autostart-off | Out-Host
    Write-Host "Restoring Windows system proxy..."
    & $Cli restore-proxy | Out-Host
} else {
    # Fallback registry cleanup if binary was already deleted
    Write-Host "CLI binary not found; performing direct registry cleanup..."
    Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "MagenV1Core" -ErrorAction SilentlyContinue
    $inet = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    $curServer = (Get-ItemProperty -Path $inet -Name "ProxyServer" -ErrorAction SilentlyContinue).ProxyServer
    if ($curServer -and $curServer -like "*127.0.0.1:17890*") {
        Set-ItemProperty -Path $inet -Name "ProxyEnable" -Value 0
        Remove-ItemProperty -Path $inet -Name "ProxyServer" -ErrorAction SilentlyContinue
        Write-Host "Cleared stale 127.0.0.1:17890 proxy."
    }
}

# Stop any stray background process
Get-Process -Name "magen-agent" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 400

# Remove installed binaries (if uninstall.ps1 isn't running from inside InstallDir, remove immediately;
# otherwise schedule safe deletion)
if (Test-Path $InstallDir) {
    if ($ScriptDir.TrimEnd('\') -ieq $InstallDir.TrimEnd('\')) {
        Write-Host "Scheduling removal of $InstallDir after script exit..."
        Start-Process cmd.exe -ArgumentList "/c timeout /t 2 /nobreak >nul & rmdir /s /q `"$InstallDir`"" -WindowStyle Hidden
    } else {
        Remove-Item -Path $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "Removed $InstallDir" -ForegroundColor Green
    }
}

if ($PurgeData -and (Test-Path $DataDir)) {
    Remove-Item -Path $DataDir -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "Purged data & logs: $DataDir" -ForegroundColor Green
} else {
    Write-Host "Data and logs kept at: $DataDir (use -PurgeData to delete)."
}

Write-Host "Removing optional browser policies if present..."
$HardenScript = Join-Path $ScriptDir "harden-browsers.ps1"
if (-not (Test-Path $HardenScript)) { $HardenScript = Join-Path $InstallDir "harden-browsers.ps1" }
if (Test-Path $HardenScript) {
    & $HardenScript -Undo 2>$null | Out-Host
}

$HostsScript = Join-Path $ScriptDir "enable-safesearch-hosts.ps1"
if (-not (Test-Path $HostsScript)) { $HostsScript = Join-Path $InstallDir "enable-safesearch-hosts.ps1" }
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($IsAdmin -and (Test-Path $HostsScript)) {
    & $HostsScript -Undo 2>$null | Out-Host
}

Write-Host "Local CA: not installed by v1-core (no cleanup needed)."
Write-Host "DNS:      not modified by v1-core (no cleanup needed)."
Write-Host "=== Uninstall complete ===" -ForegroundColor Green
