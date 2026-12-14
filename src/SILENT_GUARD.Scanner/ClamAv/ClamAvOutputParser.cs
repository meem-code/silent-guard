// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using SilentGuard.Core.Models;

namespace SilentGuard.Scanner.ClamAv;

/// <summary>
/// Parses clamscan / clamd per-file result lines ("&lt;path&gt;: &lt;status&gt;").
/// Paths may themselves contain ": ", so a line is matched against the set of
/// paths that were actually submitted, never split blindly.
/// </summary>
public static class ClamAvOutputParser
{
    public const string EngineName = "ClamAV";

    public static bool TryMatchLine(string line, IReadOnlySet<string> submitted, out string path, out EngineResult result)
    {
        path = string.Empty;
        result = EngineResult.Unknown(EngineName, string.Empty);
        if (string.IsNullOrEmpty(line))
        {
            return false;
        }

        // Try every ": " separator from the right; the longest prefix that is a submitted path wins.
        var idx = line.LastIndexOf(": ", StringComparison.Ordinal);
        while (idx > 0)
        {
            var candidate = line[..idx];
            if (submitted.Contains(candidate))
            {
                path = candidate;
                result = ParseStatus(line[(idx + 2)..]);
                return true;
            }

            idx = line.LastIndexOf(": ", idx - 1, StringComparison.Ordinal);
        }

        return false;
    }

    public static EngineResult ParseStatus(string status)
    {
        status = status.Trim();
        if (status is "OK" or "Empty file")
        {
            return EngineResult.Clean(EngineName);
        }

        if (status.EndsWith(" FOUND", StringComparison.Ordinal))
        {
            var name = status[..^" FOUND".Length].Trim();
            return ClassifyDetection(name);
        }

        if (status.EndsWith("ERROR", StringComparison.Ordinal) ||
            status.Contains("No such file", StringComparison.OrdinalIgnoreCase) ||
            status.Contains("Can't access", StringComparison.OrdinalIgnoreCase) ||
            status.Contains("Can't open", StringComparison.OrdinalIgnoreCase) ||
            status.Contains("Access denied", StringComparison.OrdinalIgnoreCase) ||
            status.Contains("Permission denied", StringComparison.OrdinalIgnoreCase))
        {
            return EngineResult.Error(EngineName, status);
        }

        if (status.Equals("Excluded", StringComparison.OrdinalIgnoreCase) ||
            status.StartsWith("Symbolic link", StringComparison.OrdinalIgnoreCase))
        {
            return EngineResult.Unknown(EngineName, status);
        }

        return EngineResult.Unknown(EngineName, status);
    }

    /// <summary>
    /// Maps a ClamAV signature name to a verdict:
    /// limit/encryption heuristics → Unknown (could not inspect), other heuristics and PUA → Suspicious,
    /// everything else → Threat.
    /// </summary>
    public static EngineResult ClassifyDetection(string name)
    {
        if (name.StartsWith("Heuristics.Limits.Exceeded", StringComparison.OrdinalIgnoreCase) ||
            name.StartsWith("Heuristics.Encrypted", StringComparison.OrdinalIgnoreCase))
        {
            return new EngineResult(EngineName, ScanVerdict.Unknown, name, "تعذّر فحص المحتوى بالكامل (حدود الأرشيف أو تشفير)", Severity.Low);
        }

        if (name.StartsWith("Heuristics.", StringComparison.OrdinalIgnoreCase) ||
            name.StartsWith("PUA.", StringComparison.OrdinalIgnoreCase))
        {
            return new EngineResult(EngineName, ScanVerdict.Suspicious, name, "اكتشاف استدلالي يحتاج مراجعة", Severity.Medium);
        }

        var severity = name.Contains("Ransom", StringComparison.OrdinalIgnoreCase) ? Severity.Critical : Severity.High;
        if (name.Contains("Test", StringComparison.OrdinalIgnoreCase) && name.Contains("EICAR", StringComparison.OrdinalIgnoreCase))
        {
            severity = Severity.Medium;
        }

        return new EngineResult(EngineName, ScanVerdict.Threat, name, null, severity);
    }

    /// <summary>Parses "ClamAV 1.4.1/27480/Mon Dec 14 08:25:01 2026" into components.</summary>
    public static (string? EngineVersion, string? SignatureVersion, DateTimeOffset? SignatureDate) ParseVersion(string output)
    {
        var line = output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .FirstOrDefault(l => l.StartsWith("ClamAV ", StringComparison.Ordinal));
        if (line is null)
        {
            return (null, null, null);
        }

        var parts = line["ClamAV ".Length..].Split('/', 3);
        string? engine = parts.Length > 0 ? parts[0].Trim() : null;
        string? sig = parts.Length > 1 ? parts[1].Trim() : null;
        DateTimeOffset? date = null;
        if (parts.Length > 2 &&
            DateTime.TryParseExact(
                System.Text.RegularExpressions.Regex.Replace(parts[2].Trim(), @"\s+", " "),
                ["ddd MMM d HH:mm:ss yyyy", "ddd MMM dd HH:mm:ss yyyy"],
                System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal,
                out var dt))
        {
            date = new DateTimeOffset(dt, TimeSpan.Zero);
        }

        return (engine, sig, date);
    }
}
