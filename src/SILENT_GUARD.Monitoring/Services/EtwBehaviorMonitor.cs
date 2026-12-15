// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Runtime.Versioning;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SilentGuard.Monitoring.Models;

namespace SilentGuard.Monitoring.Services;

public enum EtwState
{
    NotStarted,
    Running,
    NotSupported,
    RequiresElevation,
    Failed,
    Stopped,
}

/// <summary>
/// Collects behavioural signals from the Windows kernel ETW provider: process starts (image, command line, parent)
/// and file write/rename/create activity attributed to a process ID. Requires administrator rights.
/// This is telemetry for scoring – it does not block anything.
/// </summary>
public sealed class EtwBehaviorMonitor : IDisposable
{
    private const string SessionName = "SilentGuard-Behavior";
    private readonly BehaviorAnalyzer _analyzer;
    private readonly ILogger _log;
    private readonly int _selfPid = Environment.ProcessId;
    private readonly Dictionary<int, string> _processNames = [];
    private TraceEventSession? _session;
    private Thread? _thread;

    private readonly bool _includeFileActivity;

    public EtwBehaviorMonitor(BehaviorAnalyzer analyzer, ILogger<EtwBehaviorMonitor>? log = null, bool includeFileActivity = false)
    {
        _includeFileActivity = includeFileActivity;
        _analyzer = analyzer;
        _log = (ILogger?)log ?? NullLogger.Instance;
    }

    public EtwState State { get; private set; } = EtwState.NotStarted;
    public string? StateMessage { get; private set; }
    public long EventsProcessed { get; private set; }

    public bool IncludesFileActivity => _includeFileActivity;

    public EtwState Start()
    {
        if (!OperatingSystem.IsWindows())
        {
            return SetState(EtwState.NotSupported, "ETW متاح على Windows فقط.");
        }

        return StartWindows();
    }

    [SupportedOSPlatform("windows")]
    private EtwState StartWindows()
    {
        try
        {
            if (TraceEventSession.IsElevated() != true)
            {
                return SetState(EtwState.RequiresElevation, "مراقبة ETW تتطلب تشغيل البرنامج بصلاحيات المسؤول.");
            }

            _session = new TraceEventSession(SessionName) { StopOnDispose = true };
            // Process events are cheap. Kernel file I/O is a firehose on busy machines, so it is opt-in.
            var keywords = KernelTraceEventParser.Keywords.Process;
            if (_includeFileActivity)
            {
                keywords |= KernelTraceEventParser.Keywords.FileIOInit | KernelTraceEventParser.Keywords.FileIO;
            }

            _session.EnableKernelProvider(keywords);

            var kernel = _session.Source.Kernel;
            kernel.ProcessStart += OnProcessStart;
            kernel.ProcessStop += d => { lock (_processNames) { _processNames.Remove(d.ProcessID); } };
            if (_includeFileActivity)
            {
                kernel.FileIOWrite += d => OnFile(FileActivityKind.Changed, d.FileName, null, d.ProcessID);
                kernel.FileIOCreate += d => OnFile(FileActivityKind.Created, d.FileName, null, d.ProcessID);
                kernel.FileIORename += d => OnFile(FileActivityKind.Renamed, d.FileName, null, d.ProcessID);
                kernel.FileIODelete += d => OnFile(FileActivityKind.Deleted, d.FileName, null, d.ProcessID);
            }

            _thread = new Thread(() =>
            {
                try
                {
                    _session.Source.Process();
                }
                catch (Exception ex)
                {
                    _log.LogError(ex, "ETW processing stopped");
                    SetState(EtwState.Failed, ex.Message);
                }
            })
            {
                IsBackground = true,
                Name = "SilentGuard ETW",
                Priority = ThreadPriority.BelowNormal,
            };
            _thread.Start();
            return SetState(EtwState.Running, _includeFileActivity
                ? "مراقبة ETW تعمل (العمليات + الملفات)."
                : "مراقبة ETW تعمل (العمليات).");
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or InvalidOperationException or System.Runtime.InteropServices.COMException or NotSupportedException)
        {
            _log.LogWarning(ex, "ETW start failed");
            _session?.Dispose();
            _session = null;
            return SetState(EtwState.Failed, "تعذّر بدء جلسة ETW: " + ex.Message);
        }
    }

    private void OnProcessStart(ProcessTraceData d)
    {
        EventsProcessed++;
        string? parentName;
        lock (_processNames)
        {
            _processNames[d.ProcessID] = d.ImageFileName;
            _processNames.TryGetValue(d.ParentID, out parentName);
        }

        _analyzer.ObserveProcessStart(new ProcessStartEvent(
            DateTimeOffset.UtcNow, d.ProcessID, d.ParentID, d.ImageFileName, d.CommandLine, parentName));
    }

    private void OnFile(FileActivityKind kind, string? fileName, string? oldName, int pid)
    {
        if (pid == _selfPid || pid <= 4 || string.IsNullOrEmpty(fileName))
        {
            return;
        }

        EventsProcessed++;
        string? name;
        lock (_processNames)
        {
            _processNames.TryGetValue(pid, out name);
        }

        _analyzer.Observe(new FileActivity(DateTimeOffset.UtcNow, kind, fileName, oldName, pid, name));
    }

    private EtwState SetState(EtwState state, string message)
    {
        State = state;
        StateMessage = message;
        return state;
    }

    public void Dispose()
    {
        try
        {
            _session?.Dispose();
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "ETW dispose");
        }

        _session = null;
        if (State == EtwState.Running)
        {
            SetState(EtwState.Stopped, "متوقفة");
        }
    }
}
