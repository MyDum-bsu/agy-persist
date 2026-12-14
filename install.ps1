# agy-persist one-line installer for Windows PowerShell 5.1+ / pwsh (no Go required).
# Usage:
#   irm https://raw.githubusercontent.com/MyDum-bsu/agy-persist/main/install.ps1 | iex
#   .\install.ps1 [-Version v0.2.0] [-BinDir "$env:LOCALAPPDATA\agy-persist\bin"] [-FromSource]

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

$Repo = "MyDum-bsu/agy-persist"
if ([string]::IsNullOrWhiteSpace($Version) -and -not [string]::IsNullOrWhiteSpace($env:AGY_PERSIST_VERSION)) {
    $Version = $env:AGY_PERSIST_VERSION.Trim()
}
if ([string]::IsNullOrWhiteSpace($BinDir)) {
    if (-not [string]::IsNullOrWhiteSpace($env:AGY_PERSIST_BIN_DIR)) {
        $BinDir = $env:AGY_PERSIST_BIN_DIR.Trim()
    } elseif (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        $BinDir = Join-Path $env:LOCALAPPDATA "agy-persist\bin"
    } else {
        $BinDir = Join-Path $env:USERPROFILE "AppData\Local\agy-persist\bin"
    }
}

$BinAsset = "agy-persist-windows-amd64.exe"
$PluginAsset = "agy-persist-plugin.zip"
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
    Write-Host "[agy-persist] verified SHA-256 for $AssetName"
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
        $newPath = if ($entries.Count -gt 0) { ($entries -join ';') + ';' + $normDir } else { $normDir }
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        Write-Host "[agy-persist] added '$normDir' to User PATH"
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

function Install-PluginBundle {
    param([string]$PluginDir)
    $manifest = Join-Path $PluginDir "plugin.json"
    if (-not (Test-Path -Path $manifest -PathType Leaf)) {
        throw "plugin.json not found in '$PluginDir'"
    }

    $agyCmd = Get-Command agy -ErrorAction SilentlyContinue
    if ($null -ne $agyCmd) {
        Write-Host "[agy-persist] installing Antigravity plugin via 'agy plugin install'..."
        & $agyCmd.Source plugin install $PluginDir
        if ($LASTEXITCODE -eq 0) {
            Write-Host "[agy-persist] plugin installed via agy CLI"
            return
        }
        Write-Warning "'agy plugin install' exited with code $LASTEXITCODE; falling back to direct copy"
    }

    $fallbackDir = Join-Path $env:USERPROFILE ".gemini\config\plugins\agy-persist"
    $parentDir = Split-Path -Path $fallbackDir -Parent
    New-Item -ItemType Directory -Force -Path $parentDir | Out-Null
    if (Test-Path -Path $fallbackDir) {
        Remove-Item -Recurse -Force -Path $fallbackDir
    }
    Copy-Item -Recurse -Force -Path $PluginDir -Destination $fallbackDir
    Write-Host "[agy-persist] copied plugin bundle to $fallbackDir"
    Write-Host "[agy-persist] note: once 'agy' is on PATH, validate with: agy plugin validate `"$fallbackDir`" --strict --json"
}

function Install-FromSource {
    param([string]$TempDir)
    $goCmd = Get-Command go -ErrorAction SilentlyContinue
    if ($null -eq $goCmd) {
        throw "Go 1.26+ is required for -FromSource build."
    }

    $srcDir = ""
    if ((Test-Path -Path ".\go.mod" -PathType Leaf) -and (Test-Path -Path ".\cmd\agy-persist\main.go" -PathType Leaf) -and (Test-Path -Path ".\plugin\plugin.json" -PathType Leaf)) {
        $srcDir = (Get-Location).Path
        Write-Host "[agy-persist] building from local checkout: $srcDir"
    } else {
        $gitCmd = Get-Command git -ErrorAction SilentlyContinue
        if ($null -eq $gitCmd) {
            throw "git is required to clone $Repo for -FromSource build."
        }
        $srcDir = Join-Path $TempDir "src"
        Write-Host "[agy-persist] cloning https://github.com/$Repo.git..."
        if (-not [string]::IsNullOrWhiteSpace($Version)) {
            & $gitCmd.Source clone --depth 1 --branch $Version "https://github.com/$Repo.git" $srcDir
        } else {
            & $gitCmd.Source clone --depth 1 "https://github.com/$Repo.git" $srcDir
        }
        if ($LASTEXITCODE -ne 0) {
            throw "git clone failed with exit code $LASTEXITCODE"
        }
    }

    $builtExe = Join-Path $TempDir "agy-persist.exe"
    Push-Location $srcDir
    try {
        $prevCgo = $env:CGO_ENABLED
        $env:CGO_ENABLED = "0"
        try {
            & $goCmd.Source build -trimpath -o $builtExe ./cmd/agy-persist
            if ($LASTEXITCODE -ne 0) {
                throw "go build failed with exit code $LASTEXITCODE"
            }
        } finally {
            $env:CGO_ENABLED = $prevCgo
        }
    } finally {
        Pop-Location
    }

    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
    $targetExe = Join-Path $BinDir "agy-persist.exe"
    Copy-Item -Force -Path $builtExe -Destination $targetExe
    Write-Host "[agy-persist] installed binary to $targetExe"
    Add-ToUserPathIdempotent -Dir $BinDir
    Install-PluginBundle -PluginDir (Join-Path $srcDir "plugin")
}

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("agy-persist-install-" + [System.Guid]::NewGuid().ToString("N"))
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

        $downloaded = $false
        try {
            Write-Host "[agy-persist] downloading $BinAsset and $PluginAsset from $BaseUrl..."
            Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$ChecksumsAsset" -OutFile $checksumsPath
            Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$BinAsset" -OutFile $binPath
            Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$PluginAsset" -OutFile $pluginZipPath
            $downloaded = $true
        } catch {
            Write-Warning "Release download failed: $_"
        }

        if ($downloaded) {
            Verify-Sha256 -ChecksumsPath $checksumsPath -AssetName $BinAsset -FilePath $binPath
            Verify-Sha256 -ChecksumsPath $checksumsPath -AssetName $PluginAsset -FilePath $pluginZipPath

            New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
            $targetExe = Join-Path $BinDir "agy-persist.exe"
            Copy-Item -Force -Path $binPath -Destination $targetExe
            Write-Host "[agy-persist] installed binary to $targetExe"
            Add-ToUserPathIdempotent -Dir $BinDir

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
        } else {
            $goCmd = Get-Command go -ErrorAction SilentlyContinue
            if ($null -ne $goCmd) {
                Write-Host "[agy-persist] attempting -FromSource fallback..."
                Install-FromSource -TempDir $TempDir
            } else {
                throw "Failed to download release artifacts from $BaseUrl and Go is not installed for source fallback."
            }
        }
    }

    $FinalExe = Join-Path $BinDir "agy-persist.exe"
    Write-Host ""
    & $FinalExe version
    Write-Host "[agy-persist] installation complete! Open a new terminal/Antigravity session to use the native MCP tools."
} finally {
    if (Test-Path -Path $TempDir) {
        Remove-Item -Recurse -Force -Path $TempDir -ErrorAction SilentlyContinue
    }
}
