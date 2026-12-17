# agy-persistent one-line installer for Windows PowerShell 5.1+ / pwsh (no Go required).
# Usage:
#   irm https://raw.githubusercontent.com/amidrent/agy-persistent/main/install.ps1 | iex
#   .\install.ps1 [-Version v0.3.0] [-BinDir "$env:LOCALAPPDATA\agy-persistent\bin"] [-FromSource]

[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$BinDir = "",
    [switch]$FromSource
)

$ErrorActionPreference = "Stop"

# Ensure TLS 1.2 is enabled on Windows PowerShell 5.1 for GitHub Releases downloads.
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {}

$Repo = "amidrent/agy-persistent"
if ([string]::IsNullOrWhiteSpace($Version)) {
    if (-not [string]::IsNullOrWhiteSpace($env:AGY_PERSISTENT_VERSION)) {
        $Version = $env:AGY_PERSISTENT_VERSION.Trim()
    } elseif (-not [string]::IsNullOrWhiteSpace($env:AGY_PERSIST_VERSION)) {
        $Version = $env:AGY_PERSIST_VERSION.Trim()
    }
}
if ([string]::IsNullOrWhiteSpace($BinDir)) {
    if (-not [string]::IsNullOrWhiteSpace($env:AGY_PERSISTENT_BIN_DIR)) {
        $BinDir = $env:AGY_PERSISTENT_BIN_DIR.Trim()
    } elseif (-not [string]::IsNullOrWhiteSpace($env:AGY_PERSIST_BIN_DIR)) {
        $BinDir = $env:AGY_PERSIST_BIN_DIR.Trim()
    } elseif (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        $BinDir = Join-Path $env:LOCALAPPDATA "agy-persistent\bin"
    } else {
        $BinDir = Join-Path $env:USERPROFILE "AppData\Local\agy-persistent\bin"
    }
}

$BinAsset = "agy-persistent-windows-amd64.exe"
$PluginAsset = "agy-persistent-plugin.zip"
$ChecksumsAsset = "checksums.txt"

function Verify-Sha256 {
    param(
        [string]$ChecksumsPath,
        [string]$AssetName,
        [string]$FilePath
    )
    $expected = $null
    foreach ($line in Get-Content -Path $ChecksumsPath) {
        $trimmed = $line.Trim()
        if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }
        $parts = $trimmed -split '\s+'
        if ($parts.Length -ge 2) {
            $name = $parts[1].TrimStart('*')
            if ($name -eq $AssetName) {
                $expected = $parts[0].ToLowerInvariant()
                break
            }
        }
    }
    if ([string]::IsNullOrWhiteSpace($expected)) {
        throw "Checksum entry for '$AssetName' not found in checksums.txt"
    }
    $actual = (Get-FileHash -Path $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "SHA-256 mismatch for '$AssetName'! Expected: $expected, Actual: $actual"
    }
    Write-Host "[agy-persistent] verified SHA-256 for $AssetName"
}

function Add-ToUserPathIdempotent {
    param([string]$Dir)
    $normDir = $Dir.TrimEnd('\')
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $entries = @()
    if (-not [string]::IsNullOrWhiteSpace($userPath)) {
        $entries = $userPath -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    }
    $alreadyPresent = $false
    foreach ($entry in $entries) {
        if ($entry.TrimEnd('\').Equals($normDir, [System.StringComparison]::OrdinalIgnoreCase)) {
            $alreadyPresent = $true
            break
        }
    }
    if (-not $alreadyPresent) {
        # Put the compatibility copy ahead of any v0.2 installation on the User PATH.
        $newPath = if ($entries.Count -gt 0) { $normDir + ';' + ($entries -join ';') } else { $normDir }
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        Write-Host "[agy-persistent] added '$normDir' to User PATH"
    }
    $sessionEntries = ($env:Path -split ';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    $inSession = $false
    foreach ($entry in $sessionEntries) {
        if ($entry.TrimEnd('\').Equals($normDir, [System.StringComparison]::OrdinalIgnoreCase)) {
            $inSession = $true
            break
        }
    }
    if (-not $inSession) {
        $env:Path = "$normDir;$env:Path"
    }
}

function Install-Binary {
    param([string]$Source)
    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
    $targetExe = Join-Path $BinDir "agy-persistent.exe"
    $aliasExe = Join-Path $BinDir "agy-persist.exe"
    if ((Test-Path -LiteralPath $targetExe -PathType Container) -or (Test-Path -LiteralPath $aliasExe -PathType Container)) {
        throw "binary or compatibility alias points to a directory in '$BinDir'"
    }

    # Stage both files on the destination volume, swap atomically, and roll back on failure.
    $stamp = [System.Guid]::NewGuid().ToString("N")
    $stageTarget = Join-Path $BinDir ".agy-persistent.$stamp.tmp"
    $stageAlias = Join-Path $BinDir ".agy-persist.$stamp.tmp"
    $backupTarget = Join-Path $BinDir ".agy-persistent.$stamp.bak"
    $backupAlias = Join-Path $BinDir ".agy-persist.$stamp.bak"
    $movedTargetBackup = $false
    $movedAliasBackup = $false
    $placedTarget = $false
    $placedAlias = $false

    try {
        Copy-Item -Force -LiteralPath $Source -Destination $stageTarget
        Copy-Item -Force -LiteralPath $stageTarget -Destination $stageAlias

        if (Test-Path -LiteralPath $targetExe -PathType Leaf) {
            Move-Item -LiteralPath $targetExe -Destination $backupTarget -Force
            $movedTargetBackup = $true
        }
        if (Test-Path -LiteralPath $aliasExe -PathType Leaf) {
            Move-Item -LiteralPath $aliasExe -Destination $backupAlias -Force
            $movedAliasBackup = $true
        }

        Move-Item -LiteralPath $stageTarget -Destination $targetExe -Force
        $placedTarget = $true
        Move-Item -LiteralPath $stageAlias -Destination $aliasExe -Force
        $placedAlias = $true
    } catch {
        if ($placedAlias -and (Test-Path -LiteralPath $aliasExe -PathType Leaf)) {
            Remove-Item -LiteralPath $aliasExe -Force -ErrorAction SilentlyContinue
        }
        if ($placedTarget -and (Test-Path -LiteralPath $targetExe -PathType Leaf)) {
            Remove-Item -LiteralPath $targetExe -Force -ErrorAction SilentlyContinue
        }
        if ($movedAliasBackup -and (Test-Path -LiteralPath $backupAlias -PathType Leaf)) {
            Move-Item -LiteralPath $backupAlias -Destination $aliasExe -Force -ErrorAction SilentlyContinue
        }
        if ($movedTargetBackup -and (Test-Path -LiteralPath $backupTarget -PathType Leaf)) {
            Move-Item -LiteralPath $backupTarget -Destination $targetExe -Force -ErrorAction SilentlyContinue
        }
        throw
    } finally {
        Remove-Item -LiteralPath $stageTarget -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $stageAlias -Force -ErrorAction SilentlyContinue
        if ($placedTarget -and $placedAlias) {
            Remove-Item -LiteralPath $backupTarget -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $backupAlias -Force -ErrorAction SilentlyContinue
        }
    }

    Write-Host "[agy-persistent] installed binary to $targetExe"
    Add-ToUserPathIdempotent -Dir $BinDir
}

function Remove-PluginDirectory {
    param([string]$Dir)
    if (-not (Test-Path -LiteralPath $Dir -PathType Container)) { return }
    Write-Host "[agy-persistent] removing previous plugin $Dir"
    if ((Get-Item -Force -LiteralPath $Dir).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        # Do not recurse into a junction or directory symlink on PowerShell 5.1.
        [IO.Directory]::Delete($Dir)
    } else {
        Remove-Item -LiteralPath $Dir -Recurse -Force
    }
}

function Install-PluginBundle {
    param([string]$PluginDir)
    $manifest = Join-Path $PluginDir "plugin.json"
    if (-not (Test-Path -Path $manifest -PathType Leaf)) {
        throw "plugin.json not found in '$PluginDir'"
    }

    # Remove the old registration before the CLI or fallback can add new hooks.
    $parentDir = Join-Path $env:USERPROFILE ".gemini\config\plugins"
    Remove-PluginDirectory -Dir (Join-Path $parentDir "agy-persist")

    $agyCmd = Get-Command agy -ErrorAction SilentlyContinue
    if ($null -ne $agyCmd) {
        Write-Host "[agy-persistent] installing Antigravity plugin via 'agy plugin install'..."
        & $agyCmd.Source plugin install $PluginDir
        if ($LASTEXITCODE -eq 0) {
            Write-Host "[agy-persistent] plugin installed via agy CLI"
            return
        }
        Write-Warning "'agy plugin install' exited with code $LASTEXITCODE; falling back to direct copy"
    }

    $fallbackDir = Join-Path $parentDir "agy-persistent"
    New-Item -ItemType Directory -Force -Path $parentDir | Out-Null
    Remove-PluginDirectory -Dir $fallbackDir
    Copy-Item -Recurse -Force -Path $PluginDir -Destination $fallbackDir
    Write-Host "[agy-persistent] copied plugin bundle to $fallbackDir"
    Write-Host "[agy-persistent] note: once 'agy' is on PATH, validate with: agy plugin validate `"$fallbackDir`" --strict --json"
}

function Install-FromSource {
    param([string]$TempDir)
    $goCmd = Get-Command go -ErrorAction SilentlyContinue
    if ($null -eq $goCmd) {
        throw "Go 1.26+ is required for -FromSource build."
    }

    $srcDir = ""
    if ([string]::IsNullOrWhiteSpace($Version) -and (Test-Path -Path ".\go.mod" -PathType Leaf) -and (Test-Path -Path ".\cmd\agy-persistent\main.go" -PathType Leaf) -and (Test-Path -Path ".\plugin\plugin.json" -PathType Leaf)) {
        $srcDir = (Get-Location).Path
        Write-Host "[agy-persistent] building from local checkout: $srcDir"
    } else {
        $gitCmd = Get-Command git -ErrorAction SilentlyContinue
        if ($null -eq $gitCmd) {
            throw "git is required to clone $Repo for -FromSource build."
        }
        $srcDir = Join-Path $TempDir "src"
        Write-Host "[agy-persistent] cloning https://github.com/$Repo.git..."
        if (-not [string]::IsNullOrWhiteSpace($Version)) {
            & $gitCmd.Source clone --depth 1 --branch $Version "https://github.com/$Repo.git" $srcDir
        } else {
            & $gitCmd.Source clone --depth 1 "https://github.com/$Repo.git" $srcDir
        }
        if ($LASTEXITCODE -ne 0) {
            throw "git clone failed with exit code $LASTEXITCODE"
        }
    }

    $builtExe = Join-Path $TempDir "agy-persistent.exe"
    Push-Location $srcDir
    try {
        $prevCgo = $env:CGO_ENABLED
        $env:CGO_ENABLED = "0"
        try {
            & $goCmd.Source build -trimpath -o $builtExe ./cmd/agy-persistent
            if ($LASTEXITCODE -ne 0) {
                throw "go build failed with exit code $LASTEXITCODE"
            }
        } finally {
            $env:CGO_ENABLED = $prevCgo
        }
    } finally {
        Pop-Location
    }

    Install-Binary -Source $builtExe
    Install-PluginBundle -PluginDir (Join-Path $srcDir "plugin")
}

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("agy-persistent-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null

try {
    if ($FromSource) {
        Install-FromSource -TempDir $TempDir
    } else {
        $BaseUrl = if (-not [string]::IsNullOrWhiteSpace($Version)) {
            "https://github.com/$Repo/releases/download/$Version"
        } else {
            "https://github.com/$Repo/releases/latest/download"
        }

        $checksumsPath = Join-Path $TempDir $ChecksumsAsset
        $binPath = Join-Path $TempDir $BinAsset
        $pluginZipPath = Join-Path $TempDir $PluginAsset

        try {
            Write-Host "[agy-persistent] downloading $BinAsset and $PluginAsset from $BaseUrl..."
            Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$ChecksumsAsset" -OutFile $checksumsPath
            Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$BinAsset" -OutFile $binPath
            Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$PluginAsset" -OutFile $pluginZipPath
        } catch {
            throw "Failed to download release artifacts from $BaseUrl ($($_.Exception.Message)). Verify network connectivity and release tag, or pass -FromSource explicitly to build locally with Go."
        }

        Verify-Sha256 -ChecksumsPath $checksumsPath -AssetName $BinAsset -FilePath $binPath
        Verify-Sha256 -ChecksumsPath $checksumsPath -AssetName $PluginAsset -FilePath $pluginZipPath

        Install-Binary -Source $binPath

        $extractDir = Join-Path $TempDir "plugin-extract"
        Expand-Archive -Path $pluginZipPath -DestinationPath $extractDir -Force
        $nestedPlugin = Join-Path $extractDir "plugin"
        if (Test-Path -Path (Join-Path $nestedPlugin "plugin.json") -PathType Leaf) {
            Install-PluginBundle -PluginDir $nestedPlugin
        } elseif (Test-Path -Path (Join-Path $extractDir "plugin.json") -PathType Leaf) {
            Install-PluginBundle -PluginDir $extractDir
        } else {
            throw "Extracted $PluginAsset does not contain plugin.json"
        }
    }

    $FinalExe = Join-Path $BinDir "agy-persistent.exe"
    Write-Host ""
    & $FinalExe version
    Write-Host "[agy-persistent] installation complete! Open a new terminal/Antigravity session to use the native MCP tools."
} finally {
    if (Test-Path -Path $TempDir) {
        Remove-Item -Recurse -Force -Path $TempDir -ErrorAction SilentlyContinue
    }
}
