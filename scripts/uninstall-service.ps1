param(
    [ValidateSet("release", "debug")]
    [string]$Profile = "release"
)

$ErrorActionPreference = "Stop"
$RepoRoot = [System.IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
$ServiceDirExe = [System.IO.Path]::GetFullPath((Join-Path $env:ProgramData "NetLock\service\netlock-service.exe"))
$ResourceExe = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot "src-tauri\resources\netlock-service.exe"))
$TargetProfileExe = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot "target\$Profile\netlock-service.exe"))
$TargetDebugExe = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot "target\debug\netlock-service.exe"))
$ScExe = Join-Path $env:SystemRoot "System32\sc.exe"
$TaskKillExe = Join-Path $env:SystemRoot "System32\taskkill.exe"

$ExePath = @($ServiceDirExe, $ResourceExe, $TargetProfileExe, $TargetDebugExe) |
    Where-Object { Test-Path $_ } |
    Select-Object -First 1

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin) {
    Write-Host "Requesting Administrator elevation to uninstall NetLockService and WinDivert..." -ForegroundColor Yellow
    $pwshArgs = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Profile $Profile"
    $proc = Start-Process -FilePath (Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe") -ArgumentList $pwshArgs -Verb RunAs -Wait -PassThru
    exit $proc.ExitCode
}

if ($ExePath) {
    Write-Host "Running $ExePath --uninstall ..." -ForegroundColor Cyan
    & $ExePath --uninstall
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "netlock-service.exe --uninstall exited with code $LASTEXITCODE; continuing with sc.exe cleanup."
    }
} else {
    Write-Warning "netlock-service.exe not found; running sc.exe cleanup directly."
}

& $ScExe stop NetLockService | Out-Null
Start-Sleep -Milliseconds 800
& $TaskKillExe /F /IM netlock-service.exe /T | Out-Null
& $ScExe delete NetLockService | Out-Null

foreach ($driver in @("WinDivert", "WinDivert1.4")) {
    Write-Host "Stopping and removing driver service $driver (if present)..." -ForegroundColor DarkGray
    & $ScExe stop $driver | Out-Null
    & $ScExe delete $driver | Out-Null
}

Write-Host "NetLockService and WinDivert cleanup completed." -ForegroundColor Green
