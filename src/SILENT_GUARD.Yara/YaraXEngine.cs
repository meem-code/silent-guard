// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SilentGuard.Core.Interfaces;
using SilentGuard.Core.Models;
using SilentGuard.Infrastructure.Services;

namespace SilentGuard.Yara;

public sealed record YaraXOptions
{
    /// <summary>Absolute path to the official YARA-X CLI (yr / yr.exe).</summary>
    public string? YrPath { get; init; }

    /// <summary>Rules source directories in priority order; the first existing one with rules is used.</summary>
    public required IReadOnlyList<string> RuleDirectories { get; init; }

    /// <summary>Where the compiled rule set and scan lists are written.</summary>
    public required string WorkDirectory { get; init; }
}

/// <summary>
/// YARA-X pattern engine, integrated through the official "yr" CLI:
/// rules are compiled once ("yr compile"), then scanned with "--compiled-rules --scan-list --output-format=ndjson".
/// YARA matches are Suspicious unless the rule declares meta: verdict = "threat".
/// </summary>
public sealed partial class YaraXEngine : IScanEngine
{
    public const string EngineName = "YARA-X";

    private readonly YaraXOptions _options;
    private readonly IProcessRunner _runner;
    private readonly ILogger _log;
    private readonly SemaphoreSlim _compileLock = new(1, 1);
    private string _fingerprint = "yarax:none";
    private string? _compiledPath;
    private string? _compiledSourceStamp;
    private string? _version;

    public YaraXEngine(YaraXOptions options, IProcessRunner runner, ILogger<YaraXEngine>? log = null)
    {
        _options = options;
        _runner = runner;
        _log = (ILogger?)log ?? NullLogger.Instance;
    }

    public string Name => EngineName;
    public bool IsRequiredForClean => false;
    public string Fingerprint => _fingerprint;

    public string? ActiveRulesDirectory =>
        _options.RuleDirectories.FirstOrDefault(d => Directory.Exists(d) && EnumerateRuleFiles(d).Any());

    public async Task<EngineStatus> GetStatusAsync(CancellationToken ct = default)
    {
        if (_options.YrPath is null || !File.Exists(_options.YrPath))
        {
            return new EngineStatus(Name, false, Message: "لم يتم العثور على YARA-X (yr). ");
        }

        var rulesDir = ActiveRulesDirectory;
        if (rulesDir is null)
        {
            return new EngineStatus(Name, false, Message: "لا توجد قواعد YARA.");
        }

        try
        {
            _version ??= (await _runner.RunAsync(new ProcessSpec
            {
                FileName = _options.YrPath,
                Arguments = ["--version"],
                Timeout = TimeSpan.FromSeconds(30),
            }, ct).ConfigureAwait(false)).StdOut.Trim();

            var compile = await EnsureCompiledAsync(rulesDir, ct).ConfigureAwait(false);
            if (compile is not null)
            {
                return new EngineStatus(Name, false, _version, Message: "فشل تجميع قواعد YARA: " + compile);
            }

            var count = EnumerateRuleFiles(rulesDir).Count();
            return new EngineStatus(Name, true, _version, _compiledSourceStamp?[..12],
                Directory.GetLastWriteTimeUtc(rulesDir), $"{count} ملف قواعد من {rulesDir}");
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "YARA-X status failed");
            return new EngineStatus(Name, false, Message: ex.Message);
        }
    }

    /// <summary>Validates rules by compiling them. Returns null on success, else the compiler diagnostics.</summary>
    public async Task<string?> ValidateRulesAsync(string rulesDirectory, CancellationToken ct = default)
    {
        if (_options.YrPath is null)
        {
            return "YARA-X غير متوفر";
        }

        Directory.CreateDirectory(_options.WorkDirectory);
        var output = Path.Combine(_options.WorkDirectory, "validate-" + Guid.NewGuid().ToString("N") + ".yarc");
        try
        {
            var result = await _runner.RunAsync(new ProcessSpec
            {
                FileName = _options.YrPath,
                Arguments = ["compile", rulesDirectory, "--output=" + output, "--disable-warnings"],
                Timeout = TimeSpan.FromMinutes(2),
            }, ct).ConfigureAwait(false);
            return result.ExitCode == 0 && File.Exists(output) ? null : (result.StdErr + result.StdOut).Trim();
        }
        finally
        {
            TryDelete(output);
        }
    }

    private async Task<string?> EnsureCompiledAsync(string rulesDir, CancellationToken ct)
    {
        await _compileLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var stamp = SourceStamp(rulesDir);
            if (_compiledPath is not null && stamp == _compiledSourceStamp && File.Exists(_compiledPath))
            {
                return null;
            }

            Directory.CreateDirectory(_options.WorkDirectory);
            var target = Path.Combine(_options.WorkDirectory, "rules-" + stamp[..16] + ".yarc");
            if (!File.Exists(target))
            {
                var tmp = target + ".tmp";
                var result = await _runner.RunAsync(new ProcessSpec
                {
                    FileName = _options.YrPath!,
                    Arguments = ["compile", rulesDir, "--output=" + tmp, "--disable-warnings"],
                    Timeout = TimeSpan.FromMinutes(2),
                }, ct).ConfigureAwait(false);
                if (result.ExitCode != 0 || !File.Exists(tmp))
                {
                    TryDelete(tmp);
                    return (result.StdErr + result.StdOut).Trim();
                }

                File.Move(tmp, target, overwrite: true);
            }

            if (_compiledPath is not null && !string.Equals(_compiledPath, target, StringComparison.Ordinal))
            {
                TryDelete(_compiledPath);
            }

            _compiledPath = target;
            _compiledSourceStamp = stamp;
            _fingerprint = "yarax:" + (_version ?? "?") + ":" + stamp[..16];
            return null;
        }
        finally
        {
            _compileLock.Release();
        }
    }

    public async Task<IReadOnlyDictionary<string, EngineResult>> ScanBatchAsync(
        IReadOnlyList<string> paths, EngineScanOptions options, Action<string>? onFileCompleted, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(paths);
        ArgumentNullException.ThrowIfNull(options);
        var cmp = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var results = new Dictionary<string, EngineResult>(cmp);
        if (paths.Count == 0)
        {
            return results;
        }

        var rulesDir = ActiveRulesDirectory;
        string? compileError = rulesDir is null ? "لا توجد قواعد" : _options.YrPath is null ? "YARA-X غير متوفر" : await EnsureCompiledAsync(rulesDir, ct).ConfigureAwait(false);
        if (compileError is not null || _compiledPath is null)
        {
            foreach (var p in paths)
            {
                results[p] = EngineResult.Error(Name, compileError ?? "القواعد غير مجمّعة");
                onFileCompleted?.Invoke(p);
            }

            return results;
        }

        var listable = new List<string>();
        foreach (var p in paths)
        {
            if (!Path.IsPathFullyQualified(p))
            {
                throw new ArgumentException("Only absolute paths may be passed to the engine.", nameof(paths));
            }

            if (p.Contains('\n', StringComparison.Ordinal) || p.Contains('\r', StringComparison.Ordinal))
            {
                results[p] = EngineResult.Error(Name, "اسم الملف يحتوي على أحرف لا يدعمها محرك YARA");
                continue;
            }

            listable.Add(p);
        }

        var listFile = Path.Combine(_options.WorkDirectory, "scanlist-" + Guid.NewGuid().ToString("N") + ".txt");
        await File.WriteAllLinesAsync(listFile, listable, new UTF8Encoding(false), ct).ConfigureAwait(false);
        var submitted = new HashSet<string>(listable, cmp);
        try
        {
            var perFileTimeout = Math.Max(5, (int)options.Timeout.TotalSeconds);
            var run = await _runner.RunAsync(new ProcessSpec
            {
                FileName = _options.YrPath!,
                Arguments =
                [
                    "scan",
                    "--compiled-rules",
                    "--scan-list",
                    "--output-format=ndjson",
                    "--print-meta",
                    "--disable-console-logs",
                    "--threads=" + (options.LowPriority ? "1" : "2"),
                    "--timeout=" + perFileTimeout.ToString(CultureInfo.InvariantCulture),
                    _compiledPath,
                    listFile,
                ],
                Timeout = options.Timeout + TimeSpan.FromSeconds(Math.Min(listable.Count * 2, 600)),
                LowPriority = options.LowPriority,
            }, ct).ConfigureAwait(false);

            if (run.Cancelled)
            {
                ct.ThrowIfCancellationRequested();
            }

            foreach (var line in run.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (TryParseMatch(line, out var path, out var result) && submitted.Contains(path))
                {
                    results[path] = result;
                }
            }

            foreach (Match m in ErrorPathRegex().Matches(run.StdErr))
            {
                var path = m.Groups["path"].Value;
                if (submitted.Contains(path) && !results.ContainsKey(path))
                {
                    var line = run.StdErr[m.Index..].Split('\n')[0].Trim();
                    results[path] = line.Contains("timeout", StringComparison.OrdinalIgnoreCase)
                        ? EngineResult.Error(Name, "انتهت مهلة فحص YARA")
                        : EngineResult.Error(Name, line);
                }
            }

            var failed = run.TimedOut || run.ExitCode != 0;
            var fallback = run.TimedOut ? "انتهت مهلة الفحص" : "توقف محرك YARA-X: " + FirstLine(run.StdErr);
            foreach (var p in listable)
            {
                if (!results.ContainsKey(p))
                {
                    // No match line and no error line: clean for this engine (only if the process completed normally).
                    results[p] = failed ? EngineResult.Error(Name, fallback) : EngineResult.Clean(Name);
                }

                onFileCompleted?.Invoke(p);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _log.LogError(ex, "YARA-X scan failed");
            foreach (var p in listable)
            {
                results.TryAdd(p, EngineResult.Error(Name, "تعذّر تشغيل YARA-X: " + ex.Message));
            }
        }
        finally
        {
            TryDelete(listFile);
        }

        return results;
    }

    /// <summary>Parses a YARA-X ndjson line: {"path":"...","rules":[{"identifier":"x","meta":[["k","v"]]}]}.</summary>
    internal static bool TryParseMatch(string line, out string path, out EngineResult result)
    {
        path = string.Empty;
        result = EngineResult.Clean(EngineName);
        if (!line.StartsWith('{'))
        {
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(line);
            var root = doc.RootElement;
            if (!root.TryGetProperty("path", out var p) || !root.TryGetProperty("rules", out var rules) || rules.GetArrayLength() == 0)
            {
                return false;
            }

            path = p.GetString() ?? string.Empty;
            var best = (Verdict: ScanVerdict.Suspicious, Severity: Severity.Low, Name: string.Empty, Desc: (string?)null);
            var names = new List<string>();
            foreach (var rule in rules.EnumerateArray())
            {
                var id = rule.GetProperty("identifier").GetString() ?? "?";
                names.Add(id);
                var meta = ReadMeta(rule);
                var verdict = meta.TryGetValue("verdict", out var v) && v.Equals("threat", StringComparison.OrdinalIgnoreCase)
                    ? ScanVerdict.Threat
                    : ScanVerdict.Suspicious;
                var severity = meta.TryGetValue("severity", out var s) ? ParseSeverity(s) : Severity.Medium;
                if (verdict > best.Verdict || (verdict == best.Verdict && severity > best.Severity) || best.Name.Length == 0)
                {
                    best = (verdict, severity, id, meta.GetValueOrDefault("description"));
                }
            }

            result = new EngineResult(EngineName, best.Verdict, "YARA." + best.Name,
                best.Desc ?? "تطابق قواعد: " + string.Join(", ", names), best.Severity);
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static Dictionary<string, string> ReadMeta(JsonElement rule)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (rule.TryGetProperty("meta", out var meta) && meta.ValueKind == JsonValueKind.Array)
        {
            foreach (var pair in meta.EnumerateArray())
            {
                if (pair.ValueKind == JsonValueKind.Array && pair.GetArrayLength() == 2)
                {
                    var key = pair[0].GetString();
                    var value = pair[1].ValueKind == JsonValueKind.String ? pair[1].GetString() : pair[1].GetRawText();
                    if (key is not null && value is not null)
                    {
                        dict[key] = value;
                    }
                }
            }
        }

        return dict;
    }

    internal static Severity ParseSeverity(string s) => s.Trim().ToLowerInvariant() switch
    {
        "critical" => Severity.Critical,
        "high" => Severity.High,
        "medium" => Severity.Medium,
        "low" => Severity.Low,
        "info" => Severity.Info,
        _ => Severity.Medium,
    };

    internal static IEnumerable<string> EnumerateRuleFiles(string dir) =>
        Directory.EnumerateFiles(dir, "*.*", SearchOption.AllDirectories)
            .Where(f => f.EndsWith(".yar", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".yara", StringComparison.OrdinalIgnoreCase));

    private static string SourceStamp(string dir)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        foreach (var f in EnumerateRuleFiles(dir).OrderBy(f => f, StringComparer.Ordinal))
        {
            sha.AppendData(Encoding.UTF8.GetBytes(Path.GetRelativePath(dir, f)));
            sha.AppendData(File.ReadAllBytes(f));
        }

        return Convert.ToHexStringLower(sha.GetHashAndReset());
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    private static string FirstLine(string s) =>
        s.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault() ?? string.Empty;

    [GeneratedRegex(@"error:[^`\n]*`(?<path>[^`]+)`")]
    private static partial Regex ErrorPathRegex();
}
