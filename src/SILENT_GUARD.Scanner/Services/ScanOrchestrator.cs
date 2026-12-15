// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Diagnostics;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SilentGuard.Core.Interfaces;
using SilentGuard.Core.Models;
using SilentGuard.Core.Utilities;
using SilentGuard.Infrastructure.Services;

namespace SilentGuard.Scanner.Services;

public sealed record ScanRequest(ScanKind Kind, IReadOnlyList<string> Targets, AppSettings Settings)
{
    public int MaxDepth { get; init; } = int.MaxValue;
    public bool UseCache { get; init; } = true;
}

/// <summary>
/// Drives a scan: enumerates targets, hashes files, consults the verified cache, batches files
/// to every available engine in parallel, aggregates verdicts and persists results.
/// </summary>
public sealed class ScanOrchestrator
{
    private const int BatchSize = 64;
    private const int PersistEvery = 500;

    private readonly IReadOnlyList<IScanEngine> _engines;
    private readonly IHashService _hash;
    private readonly IFileCacheStore? _cache;
    private readonly IScanHistoryRepository? _history;
    private readonly IThreatRepository? _threats;
    private readonly ISystemLoadProbe? _load;
    private readonly ILogger _log;

    public ScanOrchestrator(
        IEnumerable<IScanEngine> engines,
        IHashService hash,
        IFileCacheStore? cache = null,
        IScanHistoryRepository? history = null,
        IThreatRepository? threats = null,
        ISystemLoadProbe? load = null,
        ILogger<ScanOrchestrator>? log = null)
    {
        _engines = engines.ToList();
        _hash = hash;
        _cache = cache;
        _history = history;
        _threats = threats;
        _load = load;
        _log = (ILogger?)log ?? NullLogger.Instance;
    }

    public IReadOnlyList<IScanEngine> Engines => _engines;

    /// <summary>Raised for every non-clean result (threat, suspicious, unknown, error).</summary>
    public event EventHandler<FileScanResult>? FindingDetected;

    public async Task<ScanSummary> RunAsync(ScanRequest request, IProgress<ScanProgress>? progress, ScanControl? control, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        control ??= new ScanControl();
        var settings = request.Settings;
        var sw = Stopwatch.StartNew();
        var started = DateTimeOffset.UtcNow;
        long sessionId = _history is null ? 0 : await _history.StartSessionAsync(request.Kind, request.Targets, CancellationToken.None).ConfigureAwait(false);

        var active = await ResolveActiveEnginesAsync(settings, ct).ConfigureAwait(false);
        var stats = new Counters();
        var pending = new List<FileScanResult>();
        string? message = active.Missing.Count > 0 ? "محركات غير متاحة: " + string.Join("، ", active.Missing) : null;

        var channel = Channel.CreateBounded<string>(new BoundedChannelOptions(10_000) { SingleWriter = true, FullMode = BoundedChannelFullMode.Wait });
        var discoveryDone = false;
        var enumerator = new FileEnumerator();
        var exclusions = ExclusionMatcher.FromSettings(settings);

        var producer = Task.Run(async () =>
        {
            try
            {
                foreach (var file in enumerator.Enumerate(request.Targets, exclusions, request.MaxDepth, ct))
                {
                    Interlocked.Increment(ref stats.Discovered);
                    await channel.Writer.WriteAsync(file, ct).ConfigureAwait(false);
                }
            }
            finally
            {
                discoveryDone = true;
                channel.Writer.TryComplete();
            }
        }, ct);

        string? current = null;
        void Report(ScanState state) => progress?.Report(new ScanProgress(
            Interlocked.Read(ref stats.Processed), Interlocked.Read(ref stats.Discovered), discoveryDone, current,
            Interlocked.Read(ref stats.Threats), Interlocked.Read(ref stats.Suspicious), sw.Elapsed, state));

        var state = ScanState.Running;
        try
        {
            var batch = new List<string>(BatchSize);
            var workers = new List<Task<IReadOnlyList<FileScanResult>>>();
            var maxWorkers = WorkerCount(settings.ResourceLevel);

            await foreach (var file in channel.Reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                batch.Add(file);
                if (batch.Count < BatchSize)
                {
                    continue;
                }

                await DrainAsync(workers, maxWorkers - 1).ConfigureAwait(false);
                await control.WaitIfPausedAsync(ct).ConfigureAwait(false);
                await BackOffIfBusyAsync(settings, ct).ConfigureAwait(false);
                var toScan = batch.ToArray();
                batch.Clear();
                workers.Add(ScanBatchCoreAsync(toScan, active, settings, request, f => { current = f; Interlocked.Increment(ref stats.Processed); Report(control.IsPaused ? ScanState.Paused : ScanState.Running); }, ct));
            }

            if (batch.Count > 0)
            {
                await control.WaitIfPausedAsync(ct).ConfigureAwait(false);
                workers.Add(ScanBatchCoreAsync(batch.ToArray(), active, settings, request, f => { current = f; Interlocked.Increment(ref stats.Processed); Report(ScanState.Running); }, ct));
            }

            await DrainAsync(workers, 0).ConfigureAwait(false);
            await producer.ConfigureAwait(false);
            state = ScanState.Completed;

            async Task DrainAsync(List<Task<IReadOnlyList<FileScanResult>>> running, int keep)
            {
                while (running.Count > keep)
                {
                    var done = await Task.WhenAny(running).ConfigureAwait(false);
                    running.Remove(done);
                    await RecordAsync(await done.ConfigureAwait(false)).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            state = ScanState.Cancelled;
            message = "أُلغي الفحص من قبل المستخدم";
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "Scan failed");
            state = ScanState.Failed;
            message = "فشل الفحص: " + ex.Message;
        }

        if (enumerator.InaccessibleDirectories > 0)
        {
            message = (message is null ? string.Empty : message + " | ") +
                      $"مجلدات تعذّر الوصول إليها: {enumerator.InaccessibleDirectories}";
        }

        await FlushAsync(force: true).ConfigureAwait(false);
        var summary = new ScanSummary
        {
            SessionId = sessionId,
            Kind = request.Kind,
            State = state,
            Targets = request.Targets,
            StartedAt = started,
            FinishedAt = DateTimeOffset.UtcNow,
            FilesScanned = stats.Recorded,
            CleanCount = stats.Clean,
            ThreatCount = stats.Threats,
            SuspiciousCount = stats.Suspicious,
            UnknownCount = stats.Unknown,
            ErrorCount = stats.Errors,
            SkippedCount = stats.Skipped,
            CachedCount = stats.Cached,
            Message = message,
        };
        if (_history is not null)
        {
            await _history.CompleteSessionAsync(summary, CancellationToken.None).ConfigureAwait(false);
        }

        Report(state);
        return summary;

        async Task RecordAsync(IReadOnlyList<FileScanResult> results)
        {
            foreach (var r in results)
            {
                Interlocked.Increment(ref stats.Recorded);
                switch (r.Verdict)
                {
                    case ScanVerdict.Clean: Interlocked.Increment(ref stats.Clean); break;
                    case ScanVerdict.Threat: Interlocked.Increment(ref stats.Threats); break;
                    case ScanVerdict.Suspicious: Interlocked.Increment(ref stats.Suspicious); break;
                    case ScanVerdict.Unknown: Interlocked.Increment(ref stats.Unknown); break;
                    case ScanVerdict.Error: Interlocked.Increment(ref stats.Errors); break;
                }

                if (r.FromCache)
                {
                    Interlocked.Increment(ref stats.Cached);
                }

                if (r.Details == SkippedMarker)
                {
                    Interlocked.Increment(ref stats.Skipped);
                }

                if (r.Verdict != ScanVerdict.Clean || settings.RecordCleanFilesInReports)
                {
                    pending.Add(r);
                }

                if (r.Verdict is ScanVerdict.Threat or ScanVerdict.Suspicious)
                {
                    await RecordThreatAsync(r, sessionId == 0 ? null : sessionId).ConfigureAwait(false);
                }

                if (r.Verdict != ScanVerdict.Clean)
                {
                    FindingDetected?.Invoke(this, r);
                }
            }

            await FlushAsync(force: false).ConfigureAwait(false);
        }

        async Task FlushAsync(bool force)
        {
            if (_history is null || sessionId == 0 || pending.Count == 0 || (!force && pending.Count < PersistEvery))
            {
                return;
            }

            await _history.AddResultsAsync(sessionId, pending.ToList(), CancellationToken.None).ConfigureAwait(false);
            pending.Clear();
        }
    }

    /// <summary>Scans an explicit list of files (used by real-time protection). Records threats, not sessions.</summary>
    public async Task<IReadOnlyList<FileScanResult>> ScanFilesAsync(IReadOnlyList<string> files, AppSettings settings, ScanKind kind, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(files);
        var active = await ResolveActiveEnginesAsync(settings, ct).ConfigureAwait(false);
        var exclusions = ExclusionMatcher.FromSettings(settings);
        var list = files.Where(f => File.Exists(f) && !exclusions.IsPathExcluded(f)).ToArray();
        var results = await ScanBatchCoreAsync(list, active, settings, new ScanRequest(kind, list, settings), null, ct).ConfigureAwait(false);
        foreach (var r in results.Where(r => r.Verdict is ScanVerdict.Threat or ScanVerdict.Suspicious))
        {
            await RecordThreatAsync(r, null).ConfigureAwait(false);
        }

        foreach (var r in results.Where(r => r.Verdict != ScanVerdict.Clean))
        {
            FindingDetected?.Invoke(this, r);
        }

        return results;
    }

    private const string SkippedMarker = "مستثنى بالبصمة";

    private sealed record ActiveEngines(IReadOnlyList<IScanEngine> Engines, IReadOnlyList<string> Required, IReadOnlyList<string> Missing, string Fingerprint);

    private async Task<ActiveEngines> ResolveActiveEnginesAsync(AppSettings settings, CancellationToken ct)
    {
        var active = new List<IScanEngine>();
        var missing = new List<string>();
        foreach (var engine in _engines)
        {
            if (engine.Name.Contains("YARA", StringComparison.OrdinalIgnoreCase) && !settings.YaraEnabled)
            {
                continue;
            }

            var status = await engine.GetStatusAsync(ct).ConfigureAwait(false);
            if (status.Available)
            {
                active.Add(engine);
            }
            else
            {
                missing.Add(engine.Name);
                _log.LogWarning("Engine {Engine} unavailable: {Message}", engine.Name, status.Message);
            }
        }

        // Required engines are required even when unavailable: their absence must prevent "Clean".
        var required = _engines.Where(e => e.IsRequiredForClean).Select(e => e.Name).ToList();
        var fingerprint = string.Join('|', active.Select(e => e.Fingerprint));
        return new ActiveEngines(active, required, missing, fingerprint);
    }

    private async Task<IReadOnlyList<FileScanResult>> ScanBatchCoreAsync(
        IReadOnlyList<string> files, ActiveEngines active, AppSettings settings, ScanRequest request,
        Action<string>? onFileDone, CancellationToken ct)
    {
        var results = new List<FileScanResult>(files.Count);
        var toScan = new List<(string Path, string Sha, long Size, long Ticks)>(files.Count);
        var maxBytes = (long)settings.MaxFileSizeMb * 1024 * 1024;
        var exclusions = ExclusionMatcher.FromSettings(settings);

        foreach (var path in files)
        {
            ct.ThrowIfCancellationRequested();
            FileInfo info;
            try
            {
                info = new FileInfo(path);
                if (!info.Exists)
                {
                    results.Add(Result(path, ScanVerdict.Error, null, 0, "الملف لم يعد موجوداً"));
                    onFileDone?.Invoke(path);
                    continue;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                results.Add(Result(path, ScanVerdict.Error, null, 0, "تعذّر الوصول: " + ex.Message));
                onFileDone?.Invoke(path);
                continue;
            }

            if (info.Length > maxBytes)
            {
                results.Add(Result(path, ScanVerdict.Unknown, null, info.Length, $"حجم الملف يتجاوز الحد المسموح ({settings.MaxFileSizeMb} MB)"));
                onFileDone?.Invoke(path);
                continue;
            }

            string sha;
            try
            {
                sha = await _hash.ComputeSha256Async(path, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                results.Add(Result(path, ScanVerdict.Error, null, info.Length, "تعذّر قراءة الملف (صلاحيات أو قفل): " + ex.Message));
                onFileDone?.Invoke(path);
                continue;
            }

            if (exclusions.IsHashExcluded(sha))
            {
                results.Add(Result(path, ScanVerdict.Clean, sha, info.Length, SkippedMarker));
                onFileDone?.Invoke(path);
                continue;
            }

            var ticks = info.LastWriteTimeUtc.Ticks;
            if (request.UseCache && _cache is not null && active.Engines.Count > 0)
            {
                var cached = await _cache.GetAsync(path, ct).ConfigureAwait(false);
                if (cached is not null && cached.Verdict == ScanVerdict.Clean && cached.Size == info.Length &&
                    cached.LastWriteUtcTicks == ticks && cached.Sha256 == sha && cached.EngineFingerprint == active.Fingerprint &&
                    active.Required.All(r => active.Engines.Any(e => e.Name == r)))
                {
                    results.Add(Result(path, ScanVerdict.Clean, sha, info.Length, null) with { FromCache = true });
                    onFileDone?.Invoke(path);
                    continue;
                }
            }

            toScan.Add((path, sha, info.Length, ticks));
        }

        if (toScan.Count == 0)
        {
            return results;
        }

        var paths = toScan.Select(t => t.Path).ToList();
        var options = EngineScanOptions.FromSettings(settings, lowPriority: settings.ResourceLevel != ResourceLevel.High);

        // Exactly one engine (the first required one that reports every file) drives per-file progress.
        var reporter = active.Engines.FirstOrDefault(e => e.IsRequiredForClean);
        var engineTasks = active.Engines.Select(e => SafeScanAsync(e, paths, options, ReferenceEquals(e, reporter) ? onFileDone : null, ct)).ToList();
        var engineResults = await Task.WhenAll(engineTasks).ConfigureAwait(false);
        if (reporter is null)
        {
            foreach (var p in paths)
            {
                onFileDone?.Invoke(p);
            }
        }

        var cacheEntries = new List<FileCacheEntry>();
        foreach (var (path, sha, size, ticks) in toScan)
        {
            var perEngine = engineResults
                .Select((dict, i) => dict.TryGetValue(path, out var r) ? r : EngineResult.Error(active.Engines[i].Name, "لا توجد نتيجة"))
                .ToList();
            var (verdict, decisive) = VerdictAggregator.Aggregate(perEngine, active.Required);
            results.Add(new FileScanResult
            {
                Path = path,
                Verdict = verdict,
                Sha256 = sha,
                SizeBytes = size,
                ThreatName = decisive?.ThreatName,
                DetectedBy = decisive?.EngineName,
                Severity = decisive?.Severity is { } s && s != Severity.Info ? s : VerdictAggregator.DefaultSeverity(verdict),
                Details = decisive?.Details,
                EngineResults = perEngine,
            });

            if (verdict == ScanVerdict.Clean)
            {
                cacheEntries.Add(new FileCacheEntry(path, size, ticks, sha, verdict, active.Fingerprint, DateTimeOffset.UtcNow));
            }
            else if (_cache is not null)
            {
                await _cache.InvalidateAsync(path, ct).ConfigureAwait(false);
            }
        }

        if (_cache is not null && cacheEntries.Count > 0)
        {
            await _cache.UpsertManyAsync(cacheEntries, ct).ConfigureAwait(false);
        }

        return results;
    }

    private async Task<IReadOnlyDictionary<string, EngineResult>> SafeScanAsync(
        IScanEngine engine, IReadOnlyList<string> paths, EngineScanOptions options, Action<string>? onDone, CancellationToken ct)
    {
        try
        {
            return await engine.ScanBatchAsync(paths, options, onDone, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "Engine {Engine} crashed", engine.Name);
            return paths.ToDictionary(p => p, _ => EngineResult.Error(engine.Name, "توقف المحرك: " + ex.Message));
        }
    }

    private async Task RecordThreatAsync(FileScanResult r, long? sessionId)
    {
        if (_threats is null)
        {
            return;
        }

        await _threats.AddAsync(new ThreatRecord
        {
            ThreatName = r.ThreatName ?? "Unknown",
            FilePath = r.Path,
            Sha256 = r.Sha256,
            Engine = r.DetectedBy ?? "?",
            Verdict = r.Verdict,
            Severity = r.Severity,
            SessionId = sessionId,
        }, CancellationToken.None).ConfigureAwait(false);
    }

    private async Task BackOffIfBusyAsync(AppSettings settings, CancellationToken ct)
    {
        if (_load is null || settings.ResourceLevel == ResourceLevel.High)
        {
            return;
        }

        for (var i = 0; i < 15; i++)
        {
            var cpu = _load.SampleSystemCpuPercent();
            if (cpu is null || cpu < settings.BackoffCpuPercent)
            {
                return;
            }

            await Task.Delay(TimeSpan.FromSeconds(2), ct).ConfigureAwait(false);
        }
    }

    internal static int WorkerCount(ResourceLevel level) => level switch
    {
        ResourceLevel.Low => 1,
        ResourceLevel.Balanced => 2,
        _ => Math.Clamp(Environment.ProcessorCount / 2, 2, 4),
    };

    private static FileScanResult Result(string path, ScanVerdict v, string? sha, long size, string? details) => new()
    {
        Path = path,
        Verdict = v,
        Sha256 = sha,
        SizeBytes = size,
        Details = details,
        Severity = VerdictAggregator.DefaultSeverity(v),
    };

    private sealed class Counters
    {
        public long Discovered;
        public long Processed;
        public long Recorded;
        public long Clean;
        public long Threats;
        public long Suspicious;
        public long Unknown;
        public long Errors;
        public long Skipped;
        public long Cached;
    }
}
