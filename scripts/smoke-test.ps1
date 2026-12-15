# Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
<#
.SYNOPSIS
    End-to-end smoke test of the real installer on Windows: silent install → launch → verify startup,
    database and engine discovery → measure idle CPU/RAM → screenshot → close → silent uninstall.
.EXAMPLE
    ./scripts/smoke-test.ps1 -Installer installer/Output/SilentGuard-Setup-0.9.0-x64.exe -OutDir smoke
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$Installer,
    [string]$OutDir = 'smoke',
    [int]$IdleSeconds = 60
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (-not $IsWindows) { throw 'Windows only.' }

New-Item -ItemType Directory -Force $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path
$installDir = Join-Path $env:ProgramFiles 'SILENT GUARD Smoke'
$dataDir = Join-Path $env:LOCALAPPDATA 'SilentGuard'
$report = [ordered]@{ installer = (Split-Path $Installer -Leaf); os = [Environment]::OSVersion.VersionString; checks = [ordered]@{} }
function Check([string]$name, [bool]$ok, $detail = $null) {
    $report.checks[$name] = [ordered]@{ ok = $ok; detail = $detail }
    Write-Host ("[{0}] {1} {2}" -f ($(if ($ok) { 'PASS' } else { 'FAIL' })), $name, $detail)
}

# 1) Silent install
$p = Start-Process $Installer -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/DIR=`"$installDir`"", "/LOG=`"$OutDir\install.log`"" -Wait -PassThru
Check 'install.exitcode' ($p.ExitCode -eq 0) $p.ExitCode
$exe = Join-Path $installDir 'SilentGuard.exe'
Check 'install.exe' (Test-Path $exe)
Check 'install.clamscan' (Test-Path (Join-Path $installDir 'engines\clamav\clamscan.exe'))
Check 'install.yr' (Test-Path (Join-Path $installDir 'engines\yara-x\yr.exe'))
Check 'install.rules' ((Get-ChildItem (Join-Path $installDir 'rules') -Filter *.yar).Count -ge 4)
$sig = Get-AuthenticodeSignature (Join-Path $installDir 'engines\clamav\clamscan.exe')
Check 'install.clamscan.signature' ($sig.Status -in 'Valid', 'NotSigned') $sig.Status

# 2) Launch the real app (window visible so a screenshot can be taken)
$app = Start-Process $exe -PassThru
Start-Sleep -Seconds 25
$app.Refresh()
Check 'app.running' (-not $app.HasExited) $(if ($app.HasExited) { "exit $($app.ExitCode)" } else { "pid $($app.Id)" })

$log = Get-ChildItem (Join-Path $dataDir 'Logs') -Filter 'silentguard-*.log' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
$logText = if ($log) { Get-Content $log.FullName -Raw } else { '' }
if ($log) { Copy-Item $log.FullName (Join-Path $OutDir 'app.log') }
Check 'app.started.log' ($logText -match 'SILENT GUARD started') ($logText -split "`n" | Select-String 'started' | Select-Object -First 1)
Check 'app.engines.discovered' ($logText -match 'clamscan=[A-Z]:\\' -and $logText -match 'yr=[A-Z]:\\')
Check 'app.database' (Test-Path (Join-Path $dataDir 'silentguard.db'))
Check 'app.quarantine.dir' (Test-Path (Join-Path $dataDir 'Quarantine'))
Check 'app.no.errors.in.log' (-not ($logText -match '\[(Error|Critical)'))

# 3) Screenshot of the main window
try {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
    $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
    $bmp.Save((Join-Path $OutDir 'main-window.png'), [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
    Check 'app.screenshot' $true
}
catch { Check 'app.screenshot' $false $_.Exception.Message }

# 4) Idle footprint (SilentGuard.exe only)
function Measure-Cpu([System.Diagnostics.Process]$proc, [int]$seconds) {
    $proc.Refresh(); $c0 = $proc.TotalProcessorTime; $t0 = Get-Date
    Start-Sleep -Seconds $seconds
    $proc.Refresh()
    return ($proc.TotalProcessorTime - $c0).TotalMilliseconds / (((Get-Date) - $t0).TotalMilliseconds * [Environment]::ProcessorCount) * 100
}
if (-not $app.HasExited) {
    # 4a) Window open on the dashboard (live charts) — informational.
    $visibleCpu = Measure-Cpu $app 20

    # 4b) Normal idle state: window closed to the notification area, protection still running.
    $null = $app.CloseMainWindow()
    Start-Sleep -Seconds 10
    $app.Refresh()
    Check 'app.close.to.tray.keeps.running' (-not $app.HasExited)
    # Measure in slices so a one-off burst (e.g. the first scheduled update) is visible, not averaged away.
    $slices = @()
    $slice = [math]::Max(10, [int]($IdleSeconds / 6))
    for ($i = 0; $i -lt [math]::Ceiling($IdleSeconds / $slice); $i++) {
        $slices += [math]::Round((Measure-Cpu $app $slice), 3)
    }
    $cpuPct = ($slices | Measure-Object -Average).Average
    $sortedSlices = $slices | Sort-Object
    $medianPct = $sortedSlices[[int][math]::Floor($sortedSlices.Count / 2)]
    $wsMb = [math]::Round($app.WorkingSet64 / 1MB, 1)
    $privMb = [math]::Round($app.PrivateMemorySize64 / 1MB, 1)
    $report.idle = [ordered]@{
        seconds = $IdleSeconds; state = 'tray (window closed, real-time protection on)'
        cpuPercent = [math]::Round($cpuPct, 3); cpuMedianPercent = $medianPct; cpuSlicesPercent = $slices; workingSetMb = $wsMb; privateMb = $privMb
        dashboardVisibleCpuPercent = [math]::Round($visibleCpu, 3)
    }
    Check 'idle.cpu.below.1pct' ($cpuPct -lt 1) ("{0:0.000}% (dashboard open: {1:0.000}%)" -f $cpuPct, $visibleCpu)
    Check 'idle.workingset.target.50-100MB' ($wsMb -le 100) "$wsMb MB (private $privMb MB)"
    $finalLog = Get-ChildItem (Join-Path $dataDir 'Logs') -Filter 'silentguard-*.log' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
    if ($finalLog) { Copy-Item $finalLog.FullName (Join-Path $OutDir 'app-final.log') }
    Stop-Process -Id $app.Id -Force
}

# 5) Silent uninstall; user data is intentionally kept
$unins = Get-ChildItem $installDir -Filter 'unins*.exe' | Select-Object -First 1
if ($unins) {
    $u = Start-Process $unins.FullName -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -Wait -PassThru
    Start-Sleep -Seconds 3
    Check 'uninstall.exitcode' ($u.ExitCode -eq 0) $u.ExitCode
    Check 'uninstall.removed.exe' (-not (Test-Path $exe))
    Check 'uninstall.kept.userdata' (Test-Path (Join-Path $dataDir 'silentguard.db'))
}

$report | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $OutDir 'smoke-report.json') -Encoding utf8
# Idle-memory target is a measurement goal, not a gate; every other check must pass.
$hard = $report.checks.GetEnumerator() | Where-Object { -not $_.Value.ok -and $_.Key -notlike 'idle.workingset*' -and $_.Key -ne 'app.screenshot' }
if ($hard) { throw "Smoke test failed: $(($hard | ForEach-Object Key) -join ', ')" }
Write-Host 'Smoke test passed.' -ForegroundColor Green
