# Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
<#
.SYNOPSIS
    Installs SILENT GUARD and captures real screenshots of every page (after a real signature update,
    a real scan of the harmless EICAR test file, and quarantine).
.EXAMPLE
    ./scripts/capture-screenshots.ps1 -Installer installer/Output/SilentGuard-Setup-0.9.0-x64.exe -OutDir screenshots
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$Installer,
    [string]$OutDir = 'screenshots',
    [string]$DemoDir = 'C:\SGDemo'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
New-Item -ItemType Directory -Force $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path
$installDir = Join-Path $env:ProgramFiles 'SILENT GUARD'

# Demo folder: a few normal files + the official EICAR test file (plain and inside a ZIP).
# Only this folder is excluded from Defender on the CI machine so the test file stays in place.
New-Item -ItemType Directory -Force (Join-Path $DemoDir 'Documents') | Out-Null
try { Add-MpPreference -ExclusionPath $DemoDir -ErrorAction Stop } catch { Write-Warning "Defender exclusion not applied: $_" }
Set-Content (Join-Path $DemoDir 'Documents\report.txt') 'Quarterly report draft.' -Encoding utf8
Set-Content (Join-Path $DemoDir 'Documents\notes.md') '# Notes' -Encoding utf8
$eicar = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$' + 'EICAR-STANDARD-ANTIVIRUS-' + 'TEST-FILE!$H+H*'
[IO.File]::WriteAllText((Join-Path $DemoDir 'invoice.com'), $eicar, [Text.Encoding]::ASCII)
Compress-Archive -Path (Join-Path $DemoDir 'invoice.com') -DestinationPath (Join-Path $DemoDir 'Documents\photos.zip') -Force

$p = Start-Process $Installer -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/DIR=`"$installDir`"" -Wait -PassThru
if ($p.ExitCode -ne 0) { throw "install failed: $($p.ExitCode)" }

$app = Start-Process (Join-Path $installDir 'SilentGuard.exe') -ArgumentList '--capture', "`"$OutDir`"", '--capture-scan', "`"$DemoDir`"" -PassThru
if (-not $app.WaitForExit(15 * 60 * 1000)) { Stop-Process -Id $app.Id -Force; throw 'capture timed out' }
Get-ChildItem $OutDir | Format-Table Name, Length
if (Test-Path (Join-Path $OutDir 'capture-log.txt')) { Get-Content (Join-Path $OutDir 'capture-log.txt') }
if ((Get-ChildItem $OutDir -Filter *.png).Count -lt 8) { throw 'not all screenshots were produced' }
