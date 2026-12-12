# SPDX-FileCopyrightText: 2026 tobagin
# SPDX-License-Identifier: AGPL-3.0-only
#
# Packages a self-contained, portable Windows (x86_64 or arm64) Harbor bundle from a
# CMake build's bin/ directory:
#   - Verifies harbor.exe exists and no unbranded eden*.exe, PDBs, or proprietary keys/firmware ship
#   - Bundles app-local MSVC runtime DLLs (when present) and audits DLL imports via dumpbin
#   - Produces harbor-<tag>-windows-<arch>.zip, .sha256, and .manifest.json

param(
    [Parameter(Mandatory = $true)][string]$BuildBinDir,
    [Parameter(Mandatory = $true)][string]$OutDir,
    [Parameter(Mandatory = $true)][string]$Tag,
    [Parameter(Mandatory = $true)][string]$CommitSha,
    [Parameter(Mandatory = $true)][string]$Version,
    [string]$Arch = "x86_64"
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$BuildBin = (Resolve-Path $BuildBinDir).Path
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutAbs = (Resolve-Path $OutDir).Path

$HarborExe = Join-Path $BuildBin "harbor.exe"
if (-not (Test-Path -LiteralPath $HarborExe)) {
    throw "Expected executable not found at $HarborExe"
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$StagingRoot = Join-Path $OutAbs ".staging-windows"
if (Test-Path -LiteralPath $StagingRoot) {
    Remove-Item -Recurse -Force -LiteralPath $StagingRoot
}
$BundleDir = Join-Path $StagingRoot "harbor"
New-Item -ItemType Directory -Force -Path $BundleDir | Out-Null

try {
    # 1. Copy harbor.exe and any non-system DLLs produced alongside it
    Copy-Item -LiteralPath $HarborExe -Destination (Join-Path $BundleDir "harbor.exe")
    Get-ChildItem -LiteralPath $BuildBin -Filter "*.dll" -File -ErrorAction SilentlyContinue | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $BundleDir $_.Name)
    }

    # Include license and readme files
    foreach ($doc in @("LICENSE.txt", "README.md")) {
        $src = Join-Path $RepoRoot $doc
        if (Test-Path -LiteralPath $src) {
            Copy-Item -LiteralPath $src -Destination (Join-Path $BundleDir $doc)
        }
    }
    $LicensesDir = Join-Path $RepoRoot "LICENSES"
    if (Test-Path -LiteralPath $LicensesDir) {
        Copy-Item -Recurse -LiteralPath $LicensesDir -Destination (Join-Path $BundleDir "LICENSES")
    }

    # 2. Bundle app-local MSVC runtime DLLs so Harbor launches on fresh Windows installs
    $BundledCrt = @()
    $CrtArchDir = if ($Arch -eq "arm64") { "arm64" } else { "x64" }
    if ($env:VCToolsRedistDir) {
        $CrtDirs = Get-ChildItem -Path (Join-Path $env:VCToolsRedistDir $CrtArchDir) -Directory -Filter "Microsoft.VC*.CRT" -ErrorAction SilentlyContinue
        foreach ($crtDir in $CrtDirs) {
            foreach ($dllName in @(
                "vcruntime140.dll",
                "vcruntime140_1.dll",
                "msvcp140.dll",
                "msvcp140_1.dll",
                "msvcp140_2.dll",
                "msvcp140_atomic_wait.dll",
                "concrt140.dll"
            )) {
                $cand = Join-Path $crtDir.FullName $dllName
                $dest = Join-Path $BundleDir $dllName
                if ((Test-Path -LiteralPath $cand) -and (-not (Test-Path -LiteralPath $dest))) {
                    Copy-Item -LiteralPath $cand -Destination $dest
                    $BundledCrt += $dllName
                }
            }
        }
    }

    # 3. Hygiene audit: ensure no unbranded binaries, PDBs, or proprietary keys/firmware ship
    $ForbiddenPatterns = @("eden*.exe", "yuzu*.exe", "*.pdb", "*prod.keys*", "*title.keys*", "*.nca", "*.kip*", "*.nsp", "*.xci")
    $BadFiles = Get-ChildItem -LiteralPath $BundleDir -Recurse -File -Include $ForbiddenPatterns
    if ($BadFiles) {
        $list = ($BadFiles | ForEach-Object { $_.FullName }) -join "`n"
        throw "Forbidden file(s) found in Windows staging:`n$list"
    }

    # 4. Dependency audit via dumpbin: every imported DLL must be a Windows system DLL or bundled
    $Dumpbin = Get-Command dumpbin.exe -ErrorAction SilentlyContinue
    if ($Dumpbin) {
        $Imports = @()
        $InSection = $false
        $Output = & $Dumpbin.Source /dependents (Join-Path $BundleDir "harbor.exe")
        if ($LASTEXITCODE -ne 0) {
            throw "dumpbin /dependents failed with exit code $LASTEXITCODE"
        }
        foreach ($line in $Output) {
            if ($line -match "Image has the following dependencies:") {
                $InSection = $true
                continue
            }
            if ($InSection) {
                $trimmed = $line.Trim()
                if ($trimmed -eq "Summary") {
                    break
                }
                if ($trimmed -match "^[^\s]+\.(dll|drv)$") {
                    $Imports += $trimmed
                }
            }
        }

        $Missing = @()
        $System32 = Join-Path $env:SystemRoot "System32"
        foreach ($dll in $Imports) {
            $lower = $dll.ToLowerInvariant()
            if ($lower -match "^(api|ext)-ms-win-") { continue }
            if ($lower -eq "vulkan-1.dll") { continue }
            if (Test-Path -LiteralPath (Join-Path $BundleDir $dll)) { continue }
            if (Test-Path -LiteralPath (Join-Path $System32 $dll)) { continue }
            $Missing += $dll
        }
        if ($Missing.Count -gt 0) {
            throw ("Non-system DLL dependencies missing from Windows bundle: " + ($Missing -join ", "))
        }
        Write-Host ("Verified " + $Imports.Count + " DLL imports for harbor.exe (0 missing).")
    } else {
        Write-Warning "dumpbin.exe not found in PATH; skipping DLL import audit."
    }

    # 5. Create portable ZIP archive
    $Asset = "harbor-$Tag-windows-$Arch.zip"
    $ShaFile = "harbor-$Tag-windows-$Arch.sha256"
    $ManifestFile = "harbor-$Tag-windows-$Arch.manifest.json"
    $AssetPath = Join-Path $OutAbs $Asset
    if (Test-Path -LiteralPath $AssetPath) {
        Remove-Item -Force -LiteralPath $AssetPath
    }

    $SevenZip = Get-Command 7z.exe -ErrorAction SilentlyContinue
    if ($SevenZip) {
        Push-Location $BundleDir
        try {
            & $SevenZip.Source a -tzip -mx=9 $AssetPath * | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "7z failed with exit code $LASTEXITCODE"
            }
        } finally {
            Pop-Location
        }
    } else {
        Compress-Archive -Path (Join-Path $BundleDir "*") -DestinationPath $AssetPath -CompressionLevel Optimal
    }

    # 6. SHA-256 checksum (sha256sum-compatible UTF-8 LF format, no BOM)
    $Hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $AssetPath).Hash.ToLowerInvariant()
    $ShaLine = "$Hash  $Asset`n"
    [System.IO.File]::WriteAllText((Join-Path $OutAbs $ShaFile), $ShaLine, (New-Object System.Text.UTF8Encoding($false)))

    # 7. Build manifest JSON matching Linux bundle schema
    $AssetSize = (Get-Item -LiteralPath $AssetPath).Length
    $BundledDlls = @(Get-ChildItem -LiteralPath $BundleDir -Filter "*.dll" -File)
    $OsName = (Get-CimInstance Win32_OperatingSystem).Caption.Trim()
    $OsVersion = [System.Environment]::OSVersion.VersionString
    $CmakeVer = (& cmake --version | Select-Object -First 1).Trim()
    $ClVer = "unknown"
    $ClCmd = Get-Command cl.exe -ErrorAction SilentlyContinue
    if ($ClCmd) {
        $ClOut = (& $ClCmd.Source 2>&1 | Select-Object -First 1)
        if ($ClOut) { $ClVer = "$ClOut".Trim() }
    }

    $Manifest = [ordered]@{
        generated_utc            = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
        project                  = "openpak/harbor"
        platform                 = "windows-$Arch"
        tag                      = $Tag
        version                  = $Version
        git_commit               = $CommitSha
        artifact                 = $Asset
        sha256                   = $Hash
        size_bytes               = [int64]$AssetSize
        build_environment        = [ordered]@{
            os       = "$OsName ($OsVersion)"
            compiler = $ClVer
            cmake    = $CmakeVer
            qt6      = "bundled-static-6.11.1"
        }
        bundled_shared_libraries = $BundledDlls.Count
        binaries                 = @("harbor.exe")
    }
    $ManifestJson = ($Manifest | ConvertTo-Json -Depth 4) + "`n"
    [System.IO.File]::WriteAllText((Join-Path $OutAbs $ManifestFile), $ManifestJson, (New-Object System.Text.UTF8Encoding($false)))

    Write-Host "Packaged $AssetPath ($AssetSize bytes, sha256=$Hash, bundled_dlls=$($BundledDlls.Count))"
} finally {
    if (Test-Path -LiteralPath $StagingRoot) {
        Remove-Item -Recurse -Force -LiteralPath $StagingRoot
    }
}
