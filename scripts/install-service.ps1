param(
    [ValidateSet("release", "debug")]
    [string]$Profile = "release"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$TargetDir = Join-Path $RepoRoot "target\$Profile"
$TargetExe = Join-Path $TargetDir "netlock-service.exe"
$ResourceDir = Join-Path $RepoRoot "src-tauri\resources"
$ResourceExe = Join-Path $ResourceDir "netlock-service.exe"
$ServiceDir = Join-Path $env:ProgramData "NetLock\service"
$InstalledExe = Join-Path $ServiceDir "netlock-service.exe"

if (-not (Test-Path $TargetExe) -and -not (Test-Path $ResourceExe)) {
    Write-Host "Building netlock-service ($Profile)..." -ForegroundColor Cyan
    Push-Location $RepoRoot
    try {
        if ($Profile -eq "release") {
            cargo build --offline --release -p netlock-service
        } else {
            cargo build --offline -p netlock-service
        }
    } finally {
        Pop-Location
    }
}

$UseStagedResource = $false
if (Test-Path $ResourceExe) {
    if (-not (Test-Path $TargetExe)) {
        $UseStagedResource = $true
    } elseif ($Profile -eq "release" -and (Get-Item $ResourceExe).LastWriteTimeUtc -ge (Get-Item $TargetExe).LastWriteTimeUtc) {
        $UseStagedResource = $true
    }
}

if ($UseStagedResource) {
    $SourceDir = $ResourceDir
    $SourceExe = $ResourceExe
} else {
    $SourceDir = $TargetDir
    $SourceExe = $TargetExe
}

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin) {
    Write-Host "Requesting Administrator elevation to deploy & install NetLockService..." -ForegroundColor Yellow
    $pwshArgs = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Profile $Profile"
    $proc = Start-Process -FilePath "powershell.exe" -ArgumentList $pwshArgs -Verb RunAs -Wait -PassThru
    exit $proc.ExitCode
}

$existingSvc = Get-Service -Name "NetLockService" -ErrorAction SilentlyContinue
if ($existingSvc -and $existingSvc.Status -ne "Stopped") {
    Write-Host "Stopping existing NetLockService before copying binaries..." -ForegroundColor Yellow
    Stop-Service -Name "NetLockService" -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 600
}

New-Item -ItemType Directory -Force -Path $ServiceDir | Out-Null
Write-Host "Deploying service binary from $SourceExe..." -ForegroundColor Cyan
Copy-Item -Path $SourceExe -Destination $InstalledExe -Force

foreach ($asset in @("WinDivert.dll", "WinDivert64.sys")) {
    $candidates = @(
        (Join-Path $SourceDir $asset),
        (Join-Path $ResourceDir $asset),
        (Join-Path $TargetDir $asset),
        (Join-Path $PSScriptRoot $asset)
    )
    $found = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($found) {
        Copy-Item -Path $found -Destination (Join-Path $ServiceDir $asset) -Force
    }
}

& $InstalledExe --install --start
& $InstalledExe --status
