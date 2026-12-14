// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Collections.Concurrent;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SilentGuard.Core.Utilities;
using SilentGuard.Monitoring.Models;

namespace SilentGuard.Monitoring.Services;

/// <summary>
/// User-mode real-time file monitoring (version 1): FileSystemWatcher → debounce → de-duplicated queue → batch scan.
/// IMPORTANT: this is post-write detection. It does NOT block a file from executing before it is scanned and is
/// NOT kernel-level protection. Pre-execution blocking requires a signed minifilter driver (future phase).
/// </summary>
public sealed class RealTimeMonitor : IAsyncDisposable
{
    private readonly IReadOnlyList<string> _folders;
    private readonly Func<IReadOnlyList<string>, CancellationToken, Task> _scanHandler;
    private readonly RealTimeOptions _options;
    private readonly ILogger _log;
    private readonly List<FileSystemWatcher> _watchers = [];
    private readonly ConcurrentDictionary<string, DateTimeOffset> _pending;
    private readonly ConcurrentDictionary<string, (long Size, long Ticks, DateTimeOffset At)> _recent;
    private readonly ConcurrentDictionary<string, byte> _inFlight;
    private readonly SemaphoreSlim _wake = new(0, 1);
    private Channel<string>? _queue;
    private CancellationTokenSource? _cts;
    private Task? _debounceLoop;
    private Task? _worker;
    private long _scanned;
    private long _events;
    private long _coalesced;
    private long _overflows;
    private long _accessErrors;

    public RealTimeMonitor(
        IEnumerable<string> folders,
        Func<IReadOnlyList<string>, CancellationToken, Task> scanHandler,
        RealTimeOptions? options = null,
        ILogger<RealTimeMonitor>? log = null)
    {
        _folders = folders.Where(Directory.Exists).Select(Path.GetFullPath).Distinct(PathValidator.Comparer).ToList();
        _scanHandler = scanHandler;
        _options = options ?? new RealTimeOptions();
        _log = (ILogger?)log ?? NullLogger.Instance;
        _pending = new ConcurrentDictionary<string, DateTimeOffset>(PathValidator.Comparer);
        _recent = new ConcurrentDictionary<string, (long, long, DateTimeOffset)>(PathValidator.Comparer);
        _inFlight = new ConcurrentDictionary<string, byte>(PathValidator.Comparer);
    }

    public bool IsRunning => _cts is { IsCancellationRequested: false };
    public IReadOnlyList<string> Folders => _folders;

    /// <summary>Every raw event (for behaviour analysis).</summary>
    public event EventHandler<FileActivity>? Activity;

    /// <summary>Monitoring problems (buffer overflow, access denied, watcher failure).</summary>
    public event EventHandler<string>? MonitorError;

    public RealTimeStats Stats => new(IsRunning, _pending.Count + (_queue?.Reader.CanCount == true ? _queue.Reader.Count : 0),
        Interlocked.Read(ref _scanned), Interlocked.Read(ref _events), Interlocked.Read(ref _coalesced),
        Interlocked.Read(ref _overflows), Interlocked.Read(ref _accessErrors));

    public void Start()
    {
        if (IsRunning)
        {
            return;
        }

        _cts = new CancellationTokenSource();
        _queue = Channel.CreateBounded<string>(new BoundedChannelOptions(_options.MaxQueueLength)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
        });

        foreach (var folder in _folders)
        {
            try
            {
                var w = new FileSystemWatcher(folder)
                {
                    IncludeSubdirectories = true,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                    InternalBufferSize = 64 * 1024,
                };
                w.Created += (_, e) => OnEvent(FileActivityKind.Created, e.FullPath, null);
                w.Changed += (_, e) => OnEvent(FileActivityKind.Changed, e.FullPath, null);
                w.Renamed += (_, e) => OnEvent(FileActivityKind.Renamed, e.FullPath, e.OldFullPath);
                w.Deleted += (_, e) => Activity?.Invoke(this, new FileActivity(DateTimeOffset.UtcNow, FileActivityKind.Deleted, e.FullPath));
                w.Error += (_, e) => OnWatcherError(folder, e.GetException());
                w.EnableRaisingEvents = true;
                _watchers.Add(w);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException or PlatformNotSupportedException)
            {
                Interlocked.Increment(ref _accessErrors);
                MonitorError?.Invoke(this, $"تعذّر مراقبة المجلد {folder}: {ex.Message}");
            }
        }

        var token = _cts.Token;
        _debounceLoop = Task.Run(() => DebounceLoopAsync(token), token);
        _worker = Task.Run(() => WorkerLoopAsync(token), token);
    }

    public async Task StopAsync()
    {
        if (_cts is null)
        {
            return;
        }

        foreach (var w in _watchers)
        {
            w.EnableRaisingEvents = false;
            w.Dispose();
        }

        _watchers.Clear();
        await _cts.CancelAsync().ConfigureAwait(false);
        _queue?.Writer.TryComplete();
        try
        {
            await Task.WhenAll(_debounceLoop ?? Task.CompletedTask, _worker ?? Task.CompletedTask).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }

        _cts.Dispose();
        _cts = null;
        _pending.Clear();
    }

    /// <summary>Queues a path as if a change event was received (also used by tests and manual triggers).</summary>
    public void Enqueue(string path) => OnEvent(FileActivityKind.Changed, path, null, raiseActivity: false);

    private void OnEvent(FileActivityKind kind, string path, string? oldPath, bool raiseActivity = true)
    {
        Interlocked.Increment(ref _events);
        if (raiseActivity)
        {
            try
            {
                Activity?.Invoke(this, new FileActivity(DateTimeOffset.UtcNow, kind, path, oldPath));
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "Activity handler failed");
            }
        }

        if (ShouldIgnore(path))
        {
            return;
        }

        // Debounce: every event just refreshes the "last seen" timestamp; one scan happens after things settle.
        var now = DateTimeOffset.UtcNow;
        _pending.AddOrUpdate(path, now, (_, _) =>
        {
            Interlocked.Increment(ref _coalesced);
            return now;
        });

        // Wake the debounce loop (it sleeps without any timer while nothing is pending → ~0% idle CPU).
        if (_wake.CurrentCount == 0)
        {
            try
            {
                _wake.Release();
            }
            catch (SemaphoreFullException)
            {
            }
        }
    }

    private bool ShouldIgnore(string path)
    {
        if (_options.IgnoredExtensions.Contains(Path.GetExtension(path)))
        {
            return true;
        }

        foreach (var folder in _options.IgnoredFolders)
        {
            if (PathValidator.IsWithin(folder, path))
            {
                return true;
            }
        }

        return false;
    }

    private async Task DebounceLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            if (_pending.IsEmpty)
            {
                await _wake.WaitAsync(ct).ConfigureAwait(false);
            }

            await Task.Delay(250, ct).ConfigureAwait(false);
            var now = DateTimeOffset.UtcNow;
            foreach (var (path, last) in _pending)
            {
                if (now - last < _options.Debounce)
                {
                    continue;
                }

                if (!_pending.TryRemove(new KeyValuePair<string, DateTimeOffset>(path, last)))
                {
                    continue; // updated meanwhile; wait for the next tick
                }

                if (!IsReadyForScan(path))
                {
                    continue;
                }

                if (_inFlight.ContainsKey(path))
                {
                    _pending.TryAdd(path, now); // being scanned now; re-check after it finishes
                    continue;
                }

                if (!_queue!.Writer.TryWrite(path))
                {
                    _log.LogWarning("Real-time queue full; dropping {Path}", path);
                }
            }

            PruneRecent(now);
        }
    }

    private bool IsReadyForScan(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || (info.Attributes & FileAttributes.Directory) != 0)
            {
                return false;
            }

            // Skip files that were already scanned and have not changed since.
            if (_recent.TryGetValue(path, out var r) && r.Size == info.Length && r.Ticks == info.LastWriteTimeUtc.Ticks)
            {
                Interlocked.Increment(ref _coalesced);
                return false;
            }

            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            Interlocked.Increment(ref _accessErrors);
            return false;
        }
    }

    private async Task WorkerLoopAsync(CancellationToken ct)
    {
        var reader = _queue!.Reader;
        var batch = new List<string>(_options.MaxBatchSize);
        while (await reader.WaitToReadAsync(ct).ConfigureAwait(false))
        {
            batch.Clear();
            while (batch.Count < _options.MaxBatchSize && reader.TryRead(out var p))
            {
                if (_inFlight.TryAdd(p, 0))
                {
                    batch.Add(p);
                }
            }

            if (batch.Count == 0)
            {
                continue;
            }

            try
            {
                await _scanHandler(batch.ToArray(), ct).ConfigureAwait(false);
                Interlocked.Add(ref _scanned, batch.Count);
                var now = DateTimeOffset.UtcNow;
                foreach (var p in batch)
                {
                    try
                    {
                        var info = new FileInfo(p);
                        if (info.Exists)
                        {
                            _recent[p] = (info.Length, info.LastWriteTimeUtc.Ticks, now);
                        }
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        Interlocked.Increment(ref _accessErrors);
                    }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _log.LogError(ex, "Real-time scan batch failed");
                MonitorError?.Invoke(this, "فشل فحص دفعة الحماية الفورية: " + ex.Message);
            }
            finally
            {
                foreach (var p in batch)
                {
                    _inFlight.TryRemove(p, out _);
                }
            }
        }
    }

    private void PruneRecent(DateTimeOffset now)
    {
        if (_recent.Count < 5000)
        {
            return;
        }

        foreach (var (k, v) in _recent)
        {
            if (now - v.At > _options.RecentScanTtl)
            {
                _recent.TryRemove(k, out _);
            }
        }
    }

    private void OnWatcherError(string folder, Exception ex)
    {
        if (ex is InternalBufferOverflowException)
        {
            Interlocked.Increment(ref _overflows);
            MonitorError?.Invoke(this, $"عدد كبير جداً من التغييرات في {folder}؛ قد تكون بعض الأحداث فُقدت. يُنصح بفحص سريع.");
        }
        else
        {
            MonitorError?.Invoke(this, $"خطأ في مراقبة {folder}: {ex.Message}");
        }
    }

    public async ValueTask DisposeAsync() => await StopAsync().ConfigureAwait(false);
}
