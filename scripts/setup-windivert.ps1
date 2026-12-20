param(
    [string]$ArchivePath = "",
    [string]$ExpectedSha256 = "",
    [ValidateSet("release", "debug")]
    [string]$Profile = "release"
)

$ErrorActionPreference = "Stop"
$RepoRoot = [System.IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
$TargetDir = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot "target\$Profile"))
$ResourceDir = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot "src-tauri\resources"))
$ScriptsDir = [System.IO.Path]::GetFullPath($PSScriptRoot)
$WinDivertUrl = "https://reqrypt.org/download/WinDivert-2.2.2-A.zip"

function Verify-ArchiveHash([string]$ZipPath, [string]$Expected) {
    $actual = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host "Archive SHA-256: $actual" -ForegroundColor DarkGray
    if ($Expected) {
        $norm = $Expected.Trim().ToLowerInvariant() -replace "^sha256:", ""
        if ($actual -ne $norm) {
            throw "SHA-256 mismatch for $ZipPath (expected $norm, got $actual)"
        }
        Write-Host "Archive SHA-256 verified against expected digest." -ForegroundColor Green
    } else {
        Write-Warning "No -ExpectedSha256 supplied. Verify the SHA-256 above against the official reqrypt.org release notes before distributing."
    }
}

function Copy-WinDivertArtifacts([string]$SourceDir) {
    $dll = Get-ChildItem -Path $SourceDir -Recurse -Filter "WinDivert.dll" | Where-Object { $_.FullName -match "x64" } | Select-Object -First 1
    $sys = Get-ChildItem -Path $SourceDir -Recurse -Filter "WinDivert64.sys" | Where-Object { $_.FullName -match "x64" } | Select-Object -First 1
    if (-not $dll -or -not $sys) {
        throw "Could not find x64 WinDivert.dll and WinDivert64.sys inside $SourceDir"
    }

    $sig = Get-AuthenticodeSignature -FilePath $sys.FullName
    if ($sig.Status -ne "Valid") {
        Write-Warning "WinDivert64.sys Authenticode signature status is '$($sig.Status)'. Kernel driver loading may fail on Windows!"
    } else {
        Write-Host "WinDivert64.sys Authenticode signature verified ($($sig.SignerCertificate.Subject))." -ForegroundColor Green
    }

    Write-Host ("WinDivert.dll SHA-256: " + (Get-FileHash -Path $dll.FullName -Algorithm SHA256).Hash.ToLowerInvariant()) -ForegroundColor DarkGray
    Write-Host ("WinDivert64.sys SHA-256: " + (Get-FileHash -Path $sys.FullName -Algorithm SHA256).Hash.ToLowerInvariant()) -ForegroundColor DarkGray

    Copy-Item $dll.FullName (Join-Path $ScriptsDir "WinDivert.dll") -Force
    Copy-Item $sys.FullName (Join-Path $ScriptsDir "WinDivert64.sys") -Force
    if (Test-Path $TargetDir) {
        Copy-Item $dll.FullName (Join-Path $TargetDir "WinDivert.dll") -Force
        Copy-Item $sys.FullName (Join-Path $TargetDir "WinDivert64.sys") -Force
    }
    if (Test-Path $ResourceDir) {
        Copy-Item $dll.FullName (Join-Path $ResourceDir "WinDivert.dll") -Force
        Copy-Item $sys.FullName (Join-Path $ResourceDir "WinDivert64.sys") -Force
    }
    Write-Host "WinDivert x64 driver files installed cleanly." -ForegroundColor Green
}

$ExtractDir = Join-Path $env:TEMP ("netlock-windivert-extract-" + [Guid]::NewGuid().ToString("N"))

try {
    if ($ArchivePath) {
        $ResolvedArchive = [System.IO.Path]::GetFullPath($ArchivePath)
        if (-not (Test-Path $ResolvedArchive)) {
            throw "Archive not found at $ResolvedArchive"
        }
        Verify-ArchiveHash -ZipPath $ResolvedArchive -Expected $ExpectedSha256
        Expand-Archive -Path $ResolvedArchive -DestinationPath $ExtractDir -Force
        Copy-WinDivertArtifacts -SourceDir $ExtractDir
        exit 0
    }

    $LocalZip = Join-Path $ScriptsDir "WinDivert-2.2.2-A.zip"
    if (-not (Test-Path $LocalZip)) {
        Write-Host "Downloading WinDivert 2.2.2 from $WinDivertUrl ..." -ForegroundColor Cyan
        try {
            Invoke-WebRequest -Uri $WinDivertUrl -OutFile $LocalZip -TimeoutSec 30 -UseBasicParsing
        } catch {
            Write-Warning "Download failed (offline or blocked). Place WinDivert.dll and WinDivert64.sys (x64) in $ScriptsDir or pass -ArchivePath <zip>."
            exit 1
        }
    }

    Verify-ArchiveHash -ZipPath $LocalZip -Expected $ExpectedSha256
    Expand-Archive -Path $LocalZip -DestinationPath $ExtractDir -Force
    Copy-WinDivertArtifacts -SourceDir $ExtractDir
} finally {
    if (Test-Path $ExtractDir) {
        Remove-Item $ExtractDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
