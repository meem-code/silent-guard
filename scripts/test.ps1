# Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
<#
.SYNOPSIS
    Runs unit, integration and security tests.
.DESCRIPTION
    Integration tests use the REAL engines. Point them at your installation with:
      $env:SG_CLAMSCAN  = 'C:\Program Files\ClamAV\clamscan.exe'
      $env:SG_CLAMD     = 'C:\Program Files\ClamAV\clamd.exe'
      $env:SG_FRESHCLAM = 'C:\Program Files\ClamAV\freshclam.exe'
      $env:SG_YR        = 'C:\Tools\yara-x\yr.exe'
    Tests whose engine is missing are reported as "Skipped", never as "Passed".

    NOTE: integration tests write the harmless EICAR test file to %TEMP%. Microsoft Defender will
    (correctly) detect it. Either accept the Defender alerts or add a Defender exclusion for the
    test temp folder on your DEVELOPMENT machine only. Never disable Defender.
.PARAMETER SkipBenchmarks
    Excludes the Category=Benchmark tests.
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',
    [switch]$SkipBenchmarks
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    $results = Join-Path $root 'TestResults'
    New-Item -ItemType Directory -Force -Path $results | Out-Null
    $filter = if ($SkipBenchmarks) { '--filter', 'Category!=Benchmark' } else { @() }

    $failed = $false
    foreach ($proj in 'SILENT_GUARD.UnitTests', 'SILENT_GUARD.IntegrationTests', 'SILENT_GUARD.SecurityTests') {
        Write-Host "== $proj ==" -ForegroundColor Cyan
        dotnet test "tests/$proj" -c $Configuration --logger "trx;LogFileName=$proj.trx" --results-directory $results @filter
        if ($LASTEXITCODE -ne 0) { $failed = $true }
    }

    if ($failed) { throw 'One or more test projects failed.' }
    Write-Host "All tests passed. Results: $results" -ForegroundColor Green
}
finally {
    Pop-Location
}
