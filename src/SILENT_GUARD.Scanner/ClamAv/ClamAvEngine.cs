// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Globalization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SilentGuard.Core.Interfaces;
using SilentGuard.Core.Models;
using SilentGuard.Infrastructure.Services;

namespace SilentGuard.Scanner.ClamAv;

public sealed record ClamAvOptions
{
    /// <summary>Absolute path to clamscan(.exe). Null → engine unavailable.</summary>
    public string? ClamscanPath { get; init; }

    public required string DatabaseDirectory { get; init; }

    /// <summary>When set, files are scanned through this clamd client instead of spawning clamscan.</summary>
    public ClamdClient? Clamd { get; init; }

    /// <summary>Maximum command-line characters per clamscan batch (Windows limit is 32,767).</summary>
    public int MaxCommandLineChars { get; init; } = 24_000;
}

/// <summary>
/// ClamAV signature engine. Uses the official CLI (clamscan) with each path passed as a separate
/// argument, or a private loopback clamd when the resident mode is enabled.
/// </summary>
public sealed class ClamAvEngine : IScanEngine
{
    private static readonly string[] SignatureExtensions =
        [".cvd", ".cld", ".cud", ".hdb", ".hsb", ".ndb", ".ldb", ".cdb", ".mdb", ".msb", ".yar", ".yara", ".ign2", ".fp", ".sfp"];

    private readonly ClamAvOptions _options;
    private readonly IProcessRunner _runner;
    private readonly ILogger _log;
    private string _fingerprint = "clamav:unknown";

    public ClamAvEngine(ClamAvOptions options, IProcessRunner runner, ILogger<ClamAvEngine>? log = null)
    {
        _options = options;
        _runner = runner;
        _log = (ILogger?)log ?? NullLogger.Instance;
    }

    public string Name => ClamAvOutputParser.EngineName;
    public bool IsRequiredForClean => true;
    public string Fingerprint => _fingerprint;

    public bool HasSignatures =>
        Directory.Exists(_options.DatabaseDirectory) &&
        Directory.EnumerateFiles(_options.DatabaseDirectory)
            .Any(f => SignatureExtensions.Contains(Path.GetExtension(f), StringComparer.OrdinalIgnoreCase));

    public async Task<EngineStatus> GetStatusAsync(CancellationToken ct = default)
    {
        if (_options.ClamscanPath is null || !File.Exists(_options.ClamscanPath))
        {
            return new EngineStatus(Name, false, Message: "لم يتم العثور على ClamAV (clamscan). ثبّت المحرك أو أعد تثبيت البرنامج.");
        }

        if (!HasSignatures)
        {
            return new EngineStatus(Name, false, Message: "لا توجد قواعد تواقيع ClamAV. نفّذ التحديث أولاً.");
        }

        try
        {
            var result = await _runner.RunAsync(new ProcessSpec
            {
                FileName = _options.ClamscanPath,
                Arguments = ["--version", "--database=" + _options.DatabaseDirectory],
                Timeout = TimeSpan.FromSeconds(60),
            }, ct).ConfigureAwait(false);

            var (engine, sig, date) = ClamAvOutputParser.ParseVersion(result.StdOut);
            if (engine is null)
            {
                return new EngineStatus(Name, false, Message: "تعذّر قراءة إصدار ClamAV: " + FirstLine(result.StdErr));
            }

            _fingerprint = string.Create(CultureInfo.InvariantCulture, $"clamav:{engine}/{sig}/{DatabaseStamp()}");
            var mode = _options.Clamd is not null && await _options.Clamd.PingAsync(ct).ConfigureAwait(false) ? "مقيم (clamd)" : "عند الطلب (clamscan)";
            return new EngineStatus(Name, true, engine, sig, date, mode);
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "ClamAV status check failed");
            return new EngineStatus(Name, false, Message: ex.Message);
        }
    }

    public async Task<IReadOnlyDictionary<string, EngineResult>> ScanBatchAsync(
        IReadOnlyList<string> paths, EngineScanOptions options, Action<string>? onFileCompleted, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(paths);
        ArgumentNullException.ThrowIfNull(options);
        var results = new Dictionary<string, EngineResult>(paths.Count, ComparerForPlatform);
        if (paths.Count == 0)
        {
            return results;
        }

        foreach (var p in paths)
        {
            if (!Path.IsPathFullyQualified(p))
            {
                throw new ArgumentException("Only absolute paths may be passed to the engine.", nameof(paths));
            }
        }

        if (_options.ClamscanPath is null && _options.Clamd is null)
        {
            foreach (var p in paths)
            {
                results[p] = EngineResult.Unknown(Name, "محرك ClamAV غير متوفر");
            }

            return results;
        }

        if (_options.Clamd is not null && await _options.Clamd.PingAsync(ct).ConfigureAwait(false))
        {
            await ScanWithClamdAsync(paths, options, onFileCompleted, results, ct).ConfigureAwait(false);
            return results;
        }

        foreach (var chunk in ChunkByCommandLine(paths, _options.MaxCommandLineChars))
        {
            ct.ThrowIfCancellationRequested();
            await ScanWithClamscanAsync(chunk, options, onFileCompleted, results, ct).ConfigureAwait(false);
        }

        return results;
    }

    private async Task ScanWithClamscanAsync(
        IReadOnlyList<string> paths, EngineScanOptions o, Action<string>? onFileCompleted,
        Dictionary<string, EngineResult> results, CancellationToken ct)
    {
        var submitted = new HashSet<string>(paths, ComparerForPlatform);
        var args = new List<string>
        {
            "--no-summary",
            "--stdout",
            "--database=" + _options.DatabaseDirectory,
            "--scan-archive=" + (o.ScanArchives ? "yes" : "no"),
            string.Create(CultureInfo.InvariantCulture, $"--max-filesize={o.MaxArchiveFileSizeMb}M"),
            string.Create(CultureInfo.InvariantCulture, $"--max-scansize={o.MaxArchiveScanSizeMb}M"),
            string.Create(CultureInfo.InvariantCulture, $"--max-recursion={o.MaxArchiveRecursion}"),
            string.Create(CultureInfo.InvariantCulture, $"--max-files={o.MaxArchiveFiles}"),
            "--alert-exceeds-max=yes",
            "--alert-encrypted-archive=yes",
        };
        args.AddRange(paths);

        var timeout = o.Timeout + TimeSpan.FromSeconds(Math.Min(paths.Count * 2, 600));
        ProcessResult run;
        try
        {
            run = await _runner.RunAsync(new ProcessSpec
            {
                FileName = _options.ClamscanPath!,
                Arguments = args,
                Timeout = timeout,
                LowPriority = o.LowPriority,
                OnStdOutLine = line =>
                {
                    if (ClamAvOutputParser.TryMatchLine(line, submitted, out var path, out var r))
                    {
                        bool first;
                        lock (results)
                        {
                            first = !results.TryGetValue(path, out var previous);
                            // A file can produce several lines; keep the most severe verdict and report progress once.
                            if (first || r.Verdict > previous!.Verdict)
                            {
                                results[path] = r;
                            }
                        }

                        if (first)
                        {
                            onFileCompleted?.Invoke(path);
                        }
                    }
                },
            }, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _log.LogError(ex, "clamscan failed to start");
            foreach (var p in paths)
            {
                results.TryAdd(p, EngineResult.Error(Name, "تعذّر تشغيل محرك الفحص: " + ex.Message));
            }

            return;
        }

        if (run.Cancelled)
        {
            ct.ThrowIfCancellationRequested();
        }

        string reason = run.TimedOut
            ? "انتهت مهلة الفحص"
            : run.ExitCode is 0 or 1
                ? "لم يُرجع المحرك نتيجة لهذا الملف"
                : "توقف محرك الفحص (رمز " + run.ExitCode.ToString(CultureInfo.InvariantCulture) + "): " + FirstLine(run.StdErr);

        lock (results)
        {
            foreach (var p in paths)
            {
                if (!results.ContainsKey(p))
                {
                    results[p] = EngineResult.Error(Name, reason);
                }
            }
        }
    }

    private async Task ScanWithClamdAsync(
        IReadOnlyList<string> paths, EngineScanOptions o, Action<string>? onFileCompleted,
        Dictionary<string, EngineResult> results, CancellationToken ct)
    {
        var submitted = new HashSet<string>(paths, ComparerForPlatform);
        foreach (var p in paths)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                var reply = await _options.Clamd!.ScanFileAsync(p, o.Timeout, ct).ConfigureAwait(false);
                results[p] = ClamAvOutputParser.TryMatchLine(reply, submitted, out _, out var r)
                    ? r
                    : EngineResult.Error(Name, "رد غير متوقع من clamd: " + reply);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                results[p] = EngineResult.Error(Name, "انتهت مهلة الفحص");
            }
            catch (Exception ex) when (ex is IOException or System.Net.Sockets.SocketException)
            {
                results[p] = EngineResult.Error(Name, "انقطع الاتصال بمحرك clamd: " + ex.Message);
            }

            onFileCompleted?.Invoke(p);
        }
    }

    internal static IEnumerable<IReadOnlyList<string>> ChunkByCommandLine(IReadOnlyList<string> paths, int maxChars)
    {
        var chunk = new List<string>();
        var length = 0;
        foreach (var p in paths)
        {
            var cost = p.Length + 3;
            if (chunk.Count > 0 && length + cost > maxChars)
            {
                yield return chunk;
                chunk = [];
                length = 0;
            }

            chunk.Add(p);
            length += cost;
        }

        if (chunk.Count > 0)
        {
            yield return chunk;
        }
    }

    private string DatabaseStamp()
    {
        try
        {
            return Directory.EnumerateFiles(_options.DatabaseDirectory)
                .Select(f => new FileInfo(f))
                .Where(f => SignatureExtensions.Contains(f.Extension, StringComparer.OrdinalIgnoreCase))
                .Select(f => f.LastWriteTimeUtc.Ticks ^ f.Length)
                .Aggregate(17L, (acc, v) => unchecked((acc * 31) + v))
                .ToString("x", CultureInfo.InvariantCulture);
        }
        catch (IOException)
        {
            return "0";
        }
    }

    private static string FirstLine(string s) =>
        s.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault() ?? string.Empty;

    private static StringComparer ComparerForPlatform =>
        OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
}
