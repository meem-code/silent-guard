# Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
<#
.SYNOPSIS
    Creates a signed YARA rules package (manifest.json + manifest.json.sig + rules-<version>.zip).
.DESCRIPTION
    -NewKey generates an ECDSA P-256 key pair: keep the private key OFFLINE; paste the printed public key
    (Base64) into SILENT GUARD → Settings → "المفتاح العام للتحقق". Clients accept only packages signed with
    that key, only .yar/.yara/.txt/.md files, and only after the rules compile successfully.
.EXAMPLE
    ./scripts/sign-rules.ps1 -NewKey -KeyPath ./rules-signing.key
    ./scripts/sign-rules.ps1 -RulesDir ./rules -Version 2026.12.14 -KeyPath ./rules-signing.key -OutDir ./dist/rules
#>
[CmdletBinding(DefaultParameterSetName = 'Sign')]
param(
    [Parameter(ParameterSetName = 'Key', Mandatory)] [switch]$NewKey,
    [Parameter(Mandatory)] [string]$KeyPath,
    [Parameter(ParameterSetName = 'Sign', Mandatory)] [string]$RulesDir,
    [Parameter(ParameterSetName = 'Sign', Mandatory)] [ValidatePattern('^\d{4}\.\d{2}\.\d{2}(\.\d+)?$')] [string]$Version,
    [Parameter(ParameterSetName = 'Sign', Mandatory)] [string]$OutDir
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($NewKey) {
    $ec = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
    [IO.File]::WriteAllText($KeyPath, [Convert]::ToBase64String($ec.ExportPkcs8PrivateKey()))
    Write-Host "Private key written to $KeyPath (keep it secret and offline)."
    Write-Host "Public key (paste into Settings):"
    Write-Host ([Convert]::ToBase64String($ec.ExportSubjectPublicKeyInfo())) -ForegroundColor Green
    return
}

$ec = [System.Security.Cryptography.ECDsa]::Create()
$ec.ImportPkcs8PrivateKey([Convert]::FromBase64String([IO.File]::ReadAllText($KeyPath).Trim()), [ref]0)
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$rulesRoot = (Resolve-Path $RulesDir).Path
$files = Get-ChildItem $rulesRoot -Recurse -File | Where-Object { $_.Extension -in '.yar', '.yara', '.txt', '.md' }
$package = "rules-$Version.zip"
$zipPath = Join-Path $OutDir $package
if (Test-Path $zipPath) { Remove-Item $zipPath }

Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::Open($zipPath, 'Create')
$entries = @()
try {
    foreach ($f in $files) {
        $rel = [IO.Path]::GetRelativePath($rulesRoot, $f.FullName).Replace('\', '/')
        [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $f.FullName, $rel) | Out-Null
        $entries += [ordered]@{ path = $rel; sha256 = (Get-FileHash -Algorithm SHA256 $f.FullName).Hash.ToLowerInvariant() }
    }
}
finally { $zip.Dispose() }

$manifest = [ordered]@{
    version = $Version
    created = [DateTimeOffset]::UtcNow.ToString('o')
    package = $package
    sha256  = (Get-FileHash -Algorithm SHA256 $zipPath).Hash.ToLowerInvariant()
    files   = $entries
}
$json = $manifest | ConvertTo-Json -Depth 5 -Compress
$bytes = [Text.Encoding]::UTF8.GetBytes($json)
[IO.File]::WriteAllBytes((Join-Path $OutDir 'manifest.json'), $bytes)
$sig = $ec.SignData($bytes, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.DSASignatureFormat]::IeeeP1363FixedFieldConcatenation)
[IO.File]::WriteAllText((Join-Path $OutDir 'manifest.json.sig'), [Convert]::ToBase64String($sig))
Write-Host "Signed package written to $OutDir ($($files.Count) files). Upload all three files to your HTTPS rules URL." -ForegroundColor Green
