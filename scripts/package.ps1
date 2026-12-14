# Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
<#
.SYNOPSIS
    Fetches and verifies the third-party engines, publishes the app and builds the Inno Setup installer.
.DESCRIPTION
    1. Downloads the official ClamAV Windows x64 ZIP and verifies its SHA-256 against -ClamAvSha256
       (the digest published for the official release). The ZIP's executables are not Authenticode-signed
       by upstream; any executable that DOES carry a signature must validate, otherwise packaging aborts.
    2. Downloads the official YARA-X Windows ZIP and verifies its SHA-256 against -YaraSha256
       (take the value from the GitHub release page). Mismatch aborts packaging.
    3. Publishes the app (scripts/publish.ps1) and compiles installer/SilentGuard.iss with ISCC.exe.

    Requires: Windows, PowerShell 7+, .NET 10 SDK, Inno Setup 6 (ISCC.exe on PATH or default location).
.EXAMPLE
    ./scripts/package.ps1 -ClamAvZipUrl 'https://www.clamav.net/downloads/production/clamav-1.4.3.win.x64.zip' `
                          -YaraZipUrl 'https://github.com/VirusTotal/yara-x/releases/download/v1.25.0/yara-x-v1.25.0-x86_64-pc-windows-msvc.zip' `
                          -YaraSha256 '<sha256 from the release page>' -ClamAvSha256 '<sha256 from the release page>'
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$ClamAvZipUrl,
    [Parameter(Mandatory)] [string]$YaraZipUrl,
    [Parameter(Mandatory)] [ValidatePattern('^[0-9a-fA-F]{64}$')] [string]$YaraSha256,
    [Parameter(Mandatory)] [ValidatePattern('^[0-9a-fA-F]{64}$')] [string]$ClamAvSha256
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (-not $IsWindows) { throw 'Packaging must run on Windows (Authenticode verification and Inno Setup).' }

$root = Split-Path -Parent $PSScriptRoot
$engines = Join-Path $root 'engines'
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("sg-pkg-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null

function Get-Verified([string]$url, [string]$expectedSha) {
    if (-not $url.StartsWith('https://')) { throw "Only HTTPS downloads are allowed: $url" }
    $file = Join-Path $tmp ([IO.Path]::GetFileName(([Uri]$url).AbsolutePath))
    Invoke-WebRequest -Uri $url -OutFile $file -UseBasicParsing
    if ($expectedSha) {
        $actual = (Get-FileHash -Algorithm SHA256 $file).Hash
        if ($actual -ne $expectedSha.ToUpperInvariant()) { throw "SHA-256 mismatch for $url`n expected $expectedSha`n actual   $actual" }
    }
    return $file
}

try {
    # --- ClamAV ---------------------------------------------------------------
    $clamZip = Get-Verified $ClamAvZipUrl $ClamAvSha256
    $clamDir = Join-Path $tmp 'clamav'
    Expand-Archive $clamZip -DestinationPath $clamDir
    $bin = Get-ChildItem $clamDir -Recurse -Filter clamscan.exe | Select-Object -First 1
    if (-not $bin) { throw 'clamscan.exe not found in the ClamAV archive.' }
    foreach ($exe in 'clamscan.exe', 'freshclam.exe', 'clamd.exe') {
        $sig = Get-AuthenticodeSignature (Join-Path $bin.DirectoryName $exe)
        switch ($sig.Status) {
            'Valid' { Write-Host "$exe signed by: $($sig.SignerCertificate.Subject)" -ForegroundColor DarkGray }
            'NotSigned' { Write-Host "$exe is not Authenticode-signed upstream; integrity verified by the release SHA-256." -ForegroundColor DarkYellow }
            default { throw "$exe has an INVALID signature ($($sig.Status)). Aborting." }
        }
    }
    $clamTarget = Join-Path $engines 'clamav'
    Get-ChildItem $clamTarget -Exclude README.md -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force
    New-Item -ItemType Directory -Force -Path $clamTarget | Out-Null
    # Executables, DLLs and the certs folder needed by freshclam; no sample configs or databases.
    Copy-Item (Join-Path $bin.DirectoryName '*.exe') $clamTarget
    Copy-Item (Join-Path $bin.DirectoryName '*.dll') $clamTarget
    if (Test-Path (Join-Path $bin.DirectoryName 'certs')) { Copy-Item (Join-Path $bin.DirectoryName 'certs') $clamTarget -Recurse }
    Copy-Item (Join-Path $bin.DirectoryName 'COPYING*') $clamTarget -ErrorAction SilentlyContinue

    # --- YARA-X ----------------------------------------------------------------
    $yaraZip = Get-Verified $YaraZipUrl $YaraSha256
    $yaraDir = Join-Path $tmp 'yarax'
    Expand-Archive $yaraZip -DestinationPath $yaraDir
    $yr = Get-ChildItem $yaraDir -Recurse -Filter yr.exe | Select-Object -First 1
    if (-not $yr) { throw 'yr.exe not found in the YARA-X archive.' }
    $yaraTarget = Join-Path $engines 'yara-x'
    New-Item -ItemType Directory -Force -Path $yaraTarget | Out-Null
    Copy-Item $yr.FullName $yaraTarget -Force
    & (Join-Path $yaraTarget 'yr.exe') compile (Join-Path $root 'rules') --output (Join-Path $tmp 'check.yarc')
    if ($LASTEXITCODE -ne 0) { throw 'Bundled YARA rules failed to compile with the packaged yr.exe.' }

    # --- Publish + installer ---------------------------------------------------
    & (Join-Path $PSScriptRoot 'publish.ps1') -SelfContained
    $iscc = (Get-Command ISCC.exe -ErrorAction SilentlyContinue)?.Source
    if (-not $iscc) { $iscc = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe" }
    if (-not (Test-Path $iscc)) { throw 'Inno Setup 6 (ISCC.exe) not found. Install it from https://jrsoftware.org/isinfo.php' }
    & $iscc (Join-Path $root 'installer/SilentGuard.iss')
    if ($LASTEXITCODE -ne 0) { throw 'Installer compilation failed.' }

    Write-Host 'Installer created in installer/Output. Test it on clean Windows 10 and Windows 11 VMs before distribution (docs/TESTING.md).' -ForegroundColor Green
}
finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
