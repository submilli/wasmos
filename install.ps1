#Requires -Version 5.1
<#
.SYNOPSIS
  Install the wasmos CLI on Windows (x86_64) from submilli/wasmos GitHub Releases.
.EXAMPLE
  irm https://github.com/submilli/wasmos/releases/latest/download/install.ps1 | iex
#>
param(
    [string]$BinDir = $(if ($env:WASMOS_INSTALL_DIR) { $env:WASMOS_INSTALL_DIR } else { Join-Path $env:USERPROFILE ".wasmos\bin" }),
    [string]$Version = $(if ($env:WASMOS_VERSION) { $env:WASMOS_VERSION } else { "latest" }),
    [string]$Repo = $(if ($env:WASMOS_REPO) { $env:WASMOS_REPO } else { "submilli/wasmos" }),
    [switch]$NoModifyPath
)

$ErrorActionPreference = "Stop"

$Target = "windows-x86_64"
$Asset = "wasmos-$Target.zip"

if ($Version -eq "latest") {
    $BaseUrl = "https://github.com/$Repo/releases/latest/download"
} else {
    $BaseUrl = "https://github.com/$Repo/releases/download/$Version"
}

$TmpWork = Join-Path ([System.IO.Path]::GetTempPath()) ("wasmos-install-" + [System.Guid]::NewGuid().ToString("N"))
$Stage = Join-Path $TmpWork "stage"
New-Item -ItemType Directory -Force -Path $Stage | Out-Null

try {
    Write-Host "Installing wasmos ($Version) for $Target into $BinDir"

    $SumsPath = Join-Path $TmpWork "SHA256SUMS"
    $ArchivePath = Join-Path $TmpWork $Asset

    Write-Host "==> Downloading SHA256SUMS"
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS" -OutFile $SumsPath -UseBasicParsing

    Write-Host "==> Downloading $Asset"
    Invoke-WebRequest -Uri "$BaseUrl/$Asset" -OutFile $ArchivePath -UseBasicParsing

    $Expected = $null
    foreach ($Line in Get-Content $SumsPath) {
        $Parts = $Line.Trim() -split "\s+"
        if ($Parts.Count -ge 2 -and $Parts[1] -eq $Asset) {
            $Expected = $Parts[0].ToLowerInvariant()
            break
        }
    }
    if (-not $Expected) {
        throw "$Asset not listed in SHA256SUMS"
    }
    $Actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Actual -ne $Expected) {
        throw "SHA-256 mismatch for $Asset (expected $Expected, got $Actual)"
    }

    Expand-Archive -Path $ArchivePath -DestinationPath $Stage -Force
    $ExtractedBin = Join-Path $Stage "wasmos.exe"
    if (-not (Test-Path $ExtractedBin)) {
        throw "Archive $Asset did not contain expected 'wasmos.exe' binary"
    }

    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
    $DestBin = Join-Path $BinDir "wasmos.exe"
    Move-Item -Path $ExtractedBin -Destination $DestBin -Force

    if (-not $NoModifyPath) {
        $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
        $Entries = if ($UserPath) { $UserPath -split ";" | Where-Object { $_ -ne "" } } else { @() }
        if ($Entries -notcontains $BinDir) {
            $NewUserPath = ($Entries + $BinDir) -join ";"
            [Environment]::SetEnvironmentVariable("Path", $NewUserPath, "User")
            Write-Host "==> Added $BinDir to your user PATH (restart your shell to pick it up)"
        }
        if (($env:PATH -split ";") -notcontains $BinDir) {
            $env:PATH = "$BinDir;$env:PATH"
        }
    }

    $InstalledVer = (& $DestBin --version).Trim()
    Write-Host ""
    Write-Host "Installed $InstalledVer to $DestBin"
} finally {
    if (Test-Path $TmpWork) { Remove-Item -Recurse -Force $TmpWork }
}
