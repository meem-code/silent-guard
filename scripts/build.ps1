# Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
<#
.SYNOPSIS
    Restores and builds the SILENT GUARD solution.
.EXAMPLE
    ./scripts/build.ps1 -Configuration Release
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    $sdk = & dotnet --version
    if (-not $sdk.StartsWith('10.')) {
        throw "يتطلب .NET SDK 10.x (الموجود: $sdk). ثبّته من https://dotnet.microsoft.com/download/dotnet/10.0"
    }

    Write-Host "== Restore ==" -ForegroundColor Cyan
    dotnet restore SILENT_GUARD.sln
    if ($LASTEXITCODE -ne 0) { throw 'restore failed' }

    Write-Host "== Build ($Configuration) ==" -ForegroundColor Cyan
    dotnet build SILENT_GUARD.sln -c $Configuration --no-restore -warnaserror
    if ($LASTEXITCODE -ne 0) { throw 'build failed' }

    Write-Host "Build succeeded." -ForegroundColor Green
}
finally {
    Pop-Location
}
