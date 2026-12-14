// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Runtime.Versioning;
using Microsoft.Win32;
using SilentGuard.Monitoring.Models;

namespace SilentGuard.Monitoring.Services;

/// <summary>
/// Detects new auto-start entries: registry Run/RunOnce keys (HKCU, HKLM) and the Startup folders.
/// Uses a cheap snapshot comparison every 30 seconds (registry) plus FileSystemWatcher (folders).
/// </summary>
public sealed class StartupEntriesMonitor : IAsyncDisposable
{
    private static readonly string[] RunKeys =
    [
        @"Software\Microsoft\Windows\CurrentVersion\Run",
        @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    ];

    private readonly Action<StartupChange> _onChange;
    private readonly TimeSpan _interval;
    private readonly List<FileSystemWatcher> _watchers = [];
    private Dictionary<string, string?> _snapshot = new(StringComparer.OrdinalIgnoreCase);
    private CancellationTokenSource? _cts;
    private Task? _loop;

    public StartupEntriesMonitor(Action<StartupChange> onChange, TimeSpan? interval = null)
    {
        _onChange = onChange;
        _interval = interval ?? TimeSpan.FromSeconds(30);
    }

    public void Start()
    {
        if (_cts is not null)
        {
            return;
        }

        _cts = new CancellationTokenSource();
        if (OperatingSystem.IsWindows())
        {
            _snapshot = ReadRegistry();
            var token = _cts.Token;
            _loop = Task.Run(() => OperatingSystem.IsWindows() ? PollAsync(token) : Task.CompletedTask, token);
        }

        foreach (var folder in new[]
                 {
                     Environment.GetFolderPath(Environment.SpecialFolder.Startup),
                     Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup),
                 }.Where(f => !string.IsNullOrEmpty(f) && Directory.Exists(f)))
        {
            try
            {
                var w = new FileSystemWatcher(folder) { IncludeSubdirectories = false, NotifyFilter = NotifyFilters.FileName };
                w.Created += (_, e) => _onChange(new StartupChange(DateTimeOffset.UtcNow, folder, e.Name ?? e.FullPath, e.FullPath, true));
                w.Renamed += (_, e) => _onChange(new StartupChange(DateTimeOffset.UtcNow, folder, e.Name ?? e.FullPath, e.FullPath, true));
                w.EnableRaisingEvents = true;
                _watchers.Add(w);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
            {
                // Folder not watchable; registry monitoring continues.
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private async Task PollAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(_interval);
        while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
        {
            var current = ReadRegistry();
            foreach (var (key, value) in current)
            {
                if (!_snapshot.TryGetValue(key, out var old) || !string.Equals(old, value, StringComparison.Ordinal))
                {
                    var sep = key.LastIndexOf('|');
                    _onChange(new StartupChange(DateTimeOffset.UtcNow, key[..sep], key[(sep + 1)..], value, true));
                }
            }

            _snapshot = current;
        }
    }

    [SupportedOSPlatform("windows")]
    internal static Dictionary<string, string?> ReadRegistry()
    {
        var result = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (var (hive, hiveName) in new[] { (Registry.CurrentUser, "HKCU"), (Registry.LocalMachine, "HKLM") })
        {
            foreach (var sub in RunKeys)
            {
                try
                {
                    using var key = hive.OpenSubKey(sub, writable: false);
                    if (key is null)
                    {
                        continue;
                    }

                    foreach (var name in key.GetValueNames())
                    {
                        result[$@"{hiveName}\{sub}|{name}"] = key.GetValue(name)?.ToString();
                    }
                }
                catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
                {
                    // Skip unreadable keys.
                }
            }
        }

        return result;
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var w in _watchers)
        {
            w.Dispose();
        }

        _watchers.Clear();
        if (_cts is not null)
        {
            await _cts.CancelAsync().ConfigureAwait(false);
            try
            {
                if (_loop is not null)
                {
                    await _loop.ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
            }

            _cts.Dispose();
            _cts = null;
        }
    }
}
