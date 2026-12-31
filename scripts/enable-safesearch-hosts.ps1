param(
    [switch]$Undo
)

$ErrorActionPreference = "Stop"
$HostsPath = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
$StartTag = "# magen-safesearch-start"
$EndTag = "# magen-safesearch-end"

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin) {
    throw "This script modifies the Windows hosts file and must be run as Administrator."
}

$Raw = ""
if (Test-Path $HostsPath) {
    $Raw = Get-Content -Path $HostsPath -Raw -Encoding UTF8
}

# Remove existing Magen SafeSearch block cleanly
$Pattern = "(?s)\r?\n?$([regex]::Escape($StartTag)).*?$([regex]::Escape($EndTag))\r?\n?"
$Cleaned = [regex]::Replace($Raw, $Pattern, "`r`n")

if ($Undo) {
    Set-Content -Path $HostsPath -Value ($Cleaned.TrimEnd() + "`r`n") -Encoding ASCII -NoNewline
    ipconfig /flushdns | Out-Null
    Write-Host "Removed Magen SafeSearch hosts entries and flushed DNS cache." -ForegroundColor Green
    exit 0
}

$Block = @"
$StartTag
# Enforce SafeSearch over HTTPS in all browsers without a MITM CA certificate
216.239.38.120 www.google.com
216.239.38.120 google.com
216.239.38.120 www.google.co.il
216.239.38.120 google.co.il
204.79.197.220 www.bing.com
52.142.124.215 duckduckgo.com
52.142.124.215 www.duckduckgo.com
$EndTag
"@

$Final = ($Cleaned.TrimEnd() + "`r`n`r`n" + $Block + "`r`n")
Set-Content -Path $HostsPath -Value $Final -Encoding ASCII -NoNewline
ipconfig /flushdns | Out-Null

Write-Host "=== SafeSearch HTTPS (hosts) enabled ===" -ForegroundColor Green
Write-Host "Enforced for: Google, Google.co.il, Bing, DuckDuckGo (all browsers, zero CA warnings)."
Write-Host "DNS cache flushed."
Write-Host "To revert: powershell -ExecutionPolicy Bypass -File .\enable-safesearch-hosts.ps1 -Undo"
