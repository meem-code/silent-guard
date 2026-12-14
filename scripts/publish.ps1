# Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
<#
.SYNOPSIS
    Publishes the desktop application for Windows x64.
.PARAMETER SelfContained
    Include the .NET runtime (~205 MB on disk, ~70 MB compressed in the installer).
    Without it the target PC needs the ".NET 10 Desktop Runtime (x64)" (~58 MB output).
#>
[CmdletBinding()]
param(
    [switch]$SelfContained = $true,
    [string]$Output = (Join-Path (Split-Path -Parent $PSScriptRoot) 'artifacts/publish/win-x64')
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    if (Test-Path $Output) { Remove-Item -Recurse -Force $Output }
    dotnet publish src/SILENT_GUARD.Desktop/SILENT_GUARD.Desktop.csproj `
        -c Release -r win-x64 --self-contained:$($SelfContained.IsPresent) `
        -p:PublishReadyToRun=true -p:DebugType=embedded -o $Output
    if ($LASTEXITCODE -ne 0) { throw 'publish failed' }

    if (-not (Test-Path (Join-Path $Output 'engines/clamav/clamscan.exe'))) {
        Write-Warning 'ClamAV binaries are not bundled (engines/clamav is empty). Run scripts/package.ps1 or install ClamAV separately.'
    }
    if (-not (Test-Path (Join-Path $Output 'engines/yara-x/yr.exe'))) {
        Write-Warning 'YARA-X (yr.exe) is not bundled. YARA scanning will be reported as unavailable.'
    }
    Write-Host "Published to $Output" -ForegroundColor Green
}
finally {
    Pop-Location
}
