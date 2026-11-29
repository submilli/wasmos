#Requires -Version 5.1
<#
.SYNOPSIS
  Install the wasmos CLI on Windows (x86_64) from submilli/wasmos GitHub Releases.
.EXAMPLE
  irm https://github.com/submilli/wasmos/releases/latest/download/install.ps1 | iex
#>
[CmdletBinding()]
param(
    [string]$InstallDir = $(if ($env:WASMOS_INSTALL_DIR) { $env:WASMOS_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'wasmos\bin' }),
    [string]$Version = $(if ($env:WASMOS_VERSION) { $env:WASMOS_VERSION } else { "latest" }),
    [string]$Repo = $(if ($env:WASMOS_REPO) { $env:WASMOS_REPO } else { "submilli/wasmos" }),
    [switch]$NoModifyPath
)

$ErrorActionPreference = 'Stop'

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'Use install.sh on macOS or Linux.'
}

$arch = [Environment]::GetEnvironmentVariable('PROCESSOR_ARCHITEW6432')
if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
if ($arch -ne 'AMD64') {
    throw 'The Windows release supports x86_64 only.'
}
if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    throw 'Install directory must not be empty.'
}
$InstallDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($InstallDir)

# Windows PowerShell 5.1 may otherwise negotiate an obsolete TLS version.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$headers = @{ 'User-Agent' = 'wasmos-installer' }

if ($Version -eq 'latest') {
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $headers
    $Version = $release.tag_name
}
if ($Version -notmatch '^[a-zA-Z0-9_][a-zA-Z0-9._-]*$') {
    throw "Invalid release tag: $Version"
}

$target = 'windows-x86_64'
$asset = "wasmos-$target.zip"
$baseUrl = "https://github.com/$Repo/releases/download/$Version"
$scratch = Join-Path ([IO.Path]::GetTempPath()) ('wasmos-install-' + [Guid]::NewGuid().ToString('N'))
$stage = Join-Path $scratch 'stage'
$stagedFile = $null
New-Item -ItemType Directory -Force -Path $stage | Out-Null

try {
    Write-Host "Installing wasmos $Version ($target) into $InstallDir"

    $sumsPath = Join-Path $scratch 'SHA256SUMS'
    $archivePath = Join-Path $scratch $asset

    Write-Host '==> Downloading SHA256SUMS'
    Invoke-WebRequest -UseBasicParsing -Uri "$baseUrl/SHA256SUMS" -Headers $headers -OutFile $sumsPath

    Write-Host "==> Downloading $asset"
    Invoke-WebRequest -UseBasicParsing -Uri "$baseUrl/$asset" -Headers $headers -OutFile $archivePath

    $matchesForAsset = @(Get-Content -LiteralPath $sumsPath | Where-Object { $_ -match ('^[0-9a-fA-F]{64}\s+' + [regex]::Escape($asset) + '$') })
    if ($matchesForAsset.Count -ne 1) {
        throw "Missing or ambiguous checksum for $asset"
    }
    $expected = ($matchesForAsset[0] -split '\s+')[0]
    if ((Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash -ne $expected) {
        throw 'Checksum mismatch; existing installation was not changed.'
    }

    Expand-Archive -LiteralPath $archivePath -DestinationPath $stage -Force
    $extractedBin = Join-Path $stage 'wasmos.exe'
    if (-not (Test-Path -LiteralPath $extractedBin -PathType Leaf)) {
        throw "Archive $asset did not contain expected 'wasmos.exe' binary"
    }

    $installedVer = (& $extractedBin --version).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw 'Downloaded wasmos.exe failed its version check.'
    }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $destBin = Join-Path $InstallDir 'wasmos.exe'
    if (Test-Path -LiteralPath $destBin -PathType Container) {
        throw "Installation target $destBin is a directory."
    }

    $stagedFile = Join-Path $InstallDir ('.wasmos-' + [Guid]::NewGuid().ToString('N') + '.exe')
    Copy-Item -LiteralPath $extractedBin -Destination $stagedFile
    if (Test-Path -LiteralPath $destBin) {
        [IO.File]::Replace($stagedFile, $destBin, [NullString]::Value)
    } else {
        [IO.File]::Move($stagedFile, $destBin)
    }
    $stagedFile = $null

    if (-not $NoModifyPath) {
        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        $entries = if ($userPath) { $userPath -split ';' | Where-Object { $_ -ne '' } } else { @() }
        if ($entries -notcontains $InstallDir) {
            $newUserPath = ($entries + $InstallDir) -join ';'
            [Environment]::SetEnvironmentVariable('Path', $newUserPath, 'User')
            Write-Host "==> Added $InstallDir to your user PATH (restart your shell to pick it up)"
        }
        if (($env:PATH -split ';') -notcontains $InstallDir) {
            $env:PATH = "$InstallDir;$env:PATH"
        }
    }

    Write-Host ''
    Write-Host "Installed $installedVer to $destBin"
} finally {
    if (Test-Path -LiteralPath $scratch) { Remove-Item -LiteralPath $scratch -Recurse -Force }
    if ($stagedFile -and (Test-Path -LiteralPath $stagedFile)) { Remove-Item -LiteralPath $stagedFile -Force }
}
