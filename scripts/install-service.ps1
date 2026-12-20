param(
    [ValidateSet("release", "debug")]
    [string]$Profile = "release"
)

$ErrorActionPreference = "Stop"
$RepoRoot = [System.IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
$TargetDir = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot "target\$Profile"))
$TargetExe = Join-Path $TargetDir "netlock-service.exe"
$ResourceDir = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot "src-tauri\resources"))
$ResourceExe = Join-Path $ResourceDir "netlock-service.exe"
$ServiceDir = [System.IO.Path]::GetFullPath((Join-Path $env:ProgramData "NetLock\service"))
$InstalledExe = Join-Path $ServiceDir "netlock-service.exe"
$ScExe = Join-Path $env:SystemRoot "System32\sc.exe"
$IcaclsExe = Join-Path $env:SystemRoot "System32\icacls.exe"

if (-not (Test-Path $TargetExe) -and -not (Test-Path $ResourceExe)) {
    Write-Host "Building netlock-service ($Profile)..." -ForegroundColor Cyan
    Push-Location $RepoRoot
    try {
        if ($Profile -eq "release") {
            cargo build --offline --release -p netlock-service
        } else {
            cargo build --offline -p netlock-service
        }
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build failed with exit code $LASTEXITCODE"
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

if (-not (Test-Path $SourceExe)) {
    throw "Service binary not found at $SourceExe"
}

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin) {
    Write-Host "Requesting Administrator elevation to deploy & install NetLockService..." -ForegroundColor Yellow
    $pwshArgs = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Profile $Profile"
    $proc = Start-Process -FilePath (Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe") -ArgumentList $pwshArgs -Verb RunAs -Wait -PassThru
    exit $proc.ExitCode
}

$existingSvc = Get-Service -Name "NetLockService" -ErrorAction SilentlyContinue
if ($existingSvc -and $existingSvc.Status -ne "Stopped") {
    Write-Host "Stopping existing NetLockService before copying binaries..." -ForegroundColor Yellow
    & $ScExe stop NetLockService | Out-Null
    Start-Sleep -Milliseconds 900
    Stop-Service -Name "NetLockService" -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 400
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

# Harden ACLs on the service directory so standard users cannot tamper with SYSTEM binaries or drivers.
Write-Host "Applying restrictive ACLs to $ServiceDir ..." -ForegroundColor Cyan
& $IcaclsExe $ServiceDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" /T /C | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "icacls hardening failed with exit code $LASTEXITCODE"
}

& $InstalledExe --install --start
if ($LASTEXITCODE -ne 0) {
    throw "netlock-service.exe --install --start failed with exit code $LASTEXITCODE"
}
& $InstalledExe --status
