param(
    [string]$ArchivePath = "",
    [ValidateSet("release", "debug")]
    [string]$Profile = "release"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$TargetDir = Join-Path $RepoRoot "target\$Profile"
$ScriptsDir = $PSScriptRoot
$WinDivertUrl = "https://reqrypt.org/download/WinDivert-2.2.2-A.zip"

function Copy-WinDivertArtifacts([string]$SourceDir) {
    $dll = Get-ChildItem -Path $SourceDir -Recurse -Filter "WinDivert.dll" | Where-Object { $_.FullName -match "x64" } | Select-Object -First 1
    $sys = Get-ChildItem -Path $SourceDir -Recurse -Filter "WinDivert64.sys" | Where-Object { $_.FullName -match "x64" } | Select-Object -First 1
    if (-not $dll -or -not $sys) {
        throw "Could not find x64 WinDivert.dll and WinDivert64.sys inside $SourceDir"
    }
    Copy-Item $dll.FullName (Join-Path $ScriptsDir "WinDivert.dll") -Force
    Copy-Item $sys.FullName (Join-Path $ScriptsDir "WinDivert64.sys") -Force
    if (Test-Path $TargetDir) {
        Copy-Item $dll.FullName (Join-Path $TargetDir "WinDivert.dll") -Force
        Copy-Item $sys.FullName (Join-Path $TargetDir "WinDivert64.sys") -Force
    }
    Write-Host "WinDivert x64 driver files installed to scripts/ and target/$Profile." -ForegroundColor Green
}

if ($ArchivePath -and (Test-Path $ArchivePath)) {
    $ExtractDir = Join-Path $env:TEMP "netlock-windivert-extract"
    if (Test-Path $ExtractDir) { Remove-Item $ExtractDir -Recurse -Force }
    Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force
    Copy-WinDivertArtifacts -SourceDir $ExtractDir
    exit 0
}

$LocalZip = Join-Path $ScriptsDir "WinDivert-2.2.2-A.zip"
if (-not (Test-Path $LocalZip)) {
    Write-Host "Downloading WinDivert 2.2.2 from $WinDivertUrl ..." -ForegroundColor Cyan
    try {
        Invoke-WebRequest -Uri $WinDivertUrl -OutFile $LocalZip -TimeoutSec 30
    } catch {
        Write-Warning "Download failed (offline or blocked). Place WinDivert.dll and WinDivert64.sys (x64) in $ScriptsDir or pass -ArchivePath <zip>."
        exit 1
    }
}

$ExtractDir = Join-Path $env:TEMP "netlock-windivert-extract"
if (Test-Path $ExtractDir) { Remove-Item $ExtractDir -Recurse -Force }
Expand-Archive -Path $LocalZip -DestinationPath $ExtractDir -Force
Copy-WinDivertArtifacts -SourceDir $ExtractDir
