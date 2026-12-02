param(
    [ValidateSet("release", "debug")]
    [string]$Profile = "release"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$ExePath = Join-Path $RepoRoot "target\$Profile\netlock-service.exe"

if (-not (Test-Path $ExePath)) {
    $ExePath = Join-Path $RepoRoot "target\debug\netlock-service.exe"
}

if (-not (Test-Path $ExePath)) {
    Write-Error "netlock-service.exe not found. Build with: cargo build --offline -p netlock-service"
    exit 1
}

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin) {
    Start-Process -FilePath $ExePath -ArgumentList "--uninstall" -Verb RunAs -Wait
} else {
    & $ExePath --uninstall
}
