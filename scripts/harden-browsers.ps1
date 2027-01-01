param(
    [switch]$Undo
)

$ErrorActionPreference = "Stop"

# Determine registry hive (HKLM when elevated, HKCU fallback)
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$Root = if ($IsAdmin) { "HKLM:" } else { "HKCU:" }

$BrowserKeys = @(
    "$Root\SOFTWARE\Policies\Google\Chrome",
    "$Root\SOFTWARE\Policies\Microsoft\Edge",
    "$Root\SOFTWARE\Policies\BraveSoftware\Brave"
)
$FirefoxDoHKey = "$Root\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS"
$FirefoxProxyKey = "$Root\SOFTWARE\Policies\Mozilla\Firefox\Proxy"

if ($Undo) {
    Write-Host "=== Removing Magen browser DoH/Proxy policies ($Root) ===" -ForegroundColor Cyan
    foreach ($k in $BrowserKeys) {
        if (Test-Path $k) {
            Remove-ItemProperty -Path $k -Name "DnsOverHttpsMode" -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $k -Name "ProxyMode" -ErrorAction SilentlyContinue
            Write-Host "Cleaned: $k"
        }
    }
    foreach ($k in @($FirefoxDoHKey, $FirefoxProxyKey)) {
        if (Test-Path $k) {
            Remove-ItemProperty -Path $k -Name "Enabled", "Locked", "Mode" -ErrorAction SilentlyContinue
            Write-Host "Cleaned: $k"
        }
    }
    Write-Host "Done. Restart open browsers to apply." -ForegroundColor Green
    exit 0
}

Write-Host "=== Magen Browser Bypass Hardening ($Root) ===" -ForegroundColor Cyan
if (-not $IsAdmin) {
    Write-Host "Note: Running without Admin rights; applying policies under HKCU (current user)." -ForegroundColor Yellow
}

foreach ($k in $BrowserKeys) {
    New-Item -Path $k -Force | Out-Null
    Set-ItemProperty -Path $k -Name "DnsOverHttpsMode" -Type String -Value "off"
    Set-ItemProperty -Path $k -Name "ProxyMode" -Type String -Value "system"
    Write-Host "Hardened: $k (DnsOverHttpsMode=off, ProxyMode=system)" -ForegroundColor Green
}

New-Item -Path $FirefoxDoHKey -Force | Out-Null
Set-ItemProperty -Path $FirefoxDoHKey -Name "Enabled" -Type DWord -Value 0
Set-ItemProperty -Path $FirefoxDoHKey -Name "Locked" -Type DWord -Value 1
New-Item -Path $FirefoxProxyKey -Force | Out-Null
Set-ItemProperty -Path $FirefoxProxyKey -Name "Mode" -Type String -Value "system"
Write-Host "Hardened Firefox (DNS over HTTPS off, system proxy locked)." -ForegroundColor Green

Write-Host ""
Write-Host "Restart open browsers so the policies take effect."
Write-Host "To revert: powershell -ExecutionPolicy Bypass -File .\harden-browsers.ps1 -Undo"
