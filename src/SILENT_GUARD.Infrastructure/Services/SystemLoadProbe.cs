// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Diagnostics;
using System.Runtime.InteropServices;
using SilentGuard.Core.Interfaces;

namespace SilentGuard.Infrastructure.Services;

/// <summary>Samples total system CPU usage. Windows: GetSystemTimes. Linux: /proc/stat.</summary>
public sealed partial class SystemLoadProbe : ISystemLoadProbe
{
    private ulong _prevIdle;
    private ulong _prevTotal;
    private readonly object _gate = new();

    public double? SampleSystemCpuPercent()
    {
        lock (_gate)
        {
            if (!TryReadTimes(out var idle, out var total))
            {
                return null;
            }

            var dIdle = idle - _prevIdle;
            var dTotal = total - _prevTotal;
            var first = _prevTotal == 0;
            _prevIdle = idle;
            _prevTotal = total;
            if (first || dTotal == 0)
            {
                return null;
            }

            return Math.Clamp(100.0 * (1.0 - (double)dIdle / dTotal), 0, 100);
        }
    }

    private static bool TryReadTimes(out ulong idle, out ulong total)
    {
        idle = total = 0;
        if (OperatingSystem.IsWindows())
        {
            if (!GetSystemTimes(out var i, out var k, out var u))
            {
                return false;
            }

            idle = i;
            total = k + u; // kernel time already includes idle time
            return true;
        }

        if (OperatingSystem.IsLinux())
        {
            try
            {
                var line = File.ReadLines("/proc/stat").First();
                var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries).Skip(1).Select(ulong.Parse).ToArray();
                idle = parts[3] + (parts.Length > 4 ? parts[4] : 0);
                total = 0;
                foreach (var p in parts.Take(8))
                {
                    total += p;
                }

                return true;
            }
            catch (Exception)
            {
                return false;
            }
        }

        return false;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetSystemTimes(out ulong idleTime, out ulong kernelTime, out ulong userTime);
}

/// <summary>Measures this process' own CPU and memory, for the dashboard and benchmarks.</summary>
public sealed class ProcessResourceMonitor
{
    private TimeSpan _prevCpu;
    private DateTime _prevWall;
    private readonly Process _self = Process.GetCurrentProcess();

    public ProcessResourceMonitor()
    {
        _prevCpu = _self.TotalProcessorTime;
        _prevWall = DateTime.UtcNow;
    }

    public (double CpuPercent, double WorkingSetMb, double PrivateMb) Sample()
    {
        _self.Refresh();
        var cpu = _self.TotalProcessorTime;
        var now = DateTime.UtcNow;
        var wall = (now - _prevWall).TotalMilliseconds;
        var used = (cpu - _prevCpu).TotalMilliseconds;
        _prevCpu = cpu;
        _prevWall = now;
        var percent = wall <= 0 ? 0 : used / (wall * Environment.ProcessorCount) * 100.0;
        return (Math.Clamp(percent, 0, 100), _self.WorkingSet64 / 1048576.0, _self.PrivateMemorySize64 / 1048576.0);
    }
}
