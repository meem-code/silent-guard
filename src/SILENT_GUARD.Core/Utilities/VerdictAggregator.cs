// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using SilentGuard.Core.Models;

namespace SilentGuard.Core.Utilities;

/// <summary>
/// Combines per-engine results into one verdict.
/// Rules:
///  1. Any Threat wins. Any Suspicious beats Error/Unknown/Clean.
///  2. Error/Unknown from any engine prevents Clean.
///  3. Clean requires every required engine to have reported Clean, and at least one engine to have run.
/// </summary>
public static class VerdictAggregator
{
    public static (ScanVerdict Verdict, EngineResult? Decisive) Aggregate(
        IReadOnlyList<EngineResult> results,
        IReadOnlyCollection<string> requiredEngines)
    {
        ArgumentNullException.ThrowIfNull(results);
        ArgumentNullException.ThrowIfNull(requiredEngines);

        if (results.Count == 0)
        {
            return (ScanVerdict.Unknown, null);
        }

        var threat = results.Where(r => r.Verdict == ScanVerdict.Threat)
            .OrderByDescending(r => r.Severity).FirstOrDefault();
        if (threat is not null)
        {
            return (ScanVerdict.Threat, threat);
        }

        var suspicious = results.Where(r => r.Verdict == ScanVerdict.Suspicious)
            .OrderByDescending(r => r.Severity).FirstOrDefault();
        if (suspicious is not null)
        {
            return (ScanVerdict.Suspicious, suspicious);
        }

        var error = results.FirstOrDefault(r => r.Verdict == ScanVerdict.Error);
        if (error is not null)
        {
            return (ScanVerdict.Error, error);
        }

        var unknown = results.FirstOrDefault(r => r.Verdict == ScanVerdict.Unknown);
        if (unknown is not null)
        {
            return (ScanVerdict.Unknown, unknown);
        }

        foreach (var required in requiredEngines)
        {
            if (!results.Any(r => r.EngineName == required && r.Verdict == ScanVerdict.Clean))
            {
                return (ScanVerdict.Unknown, EngineResult.Unknown(required, "المحرك الأساسي لم يُكمل الفحص"));
            }
        }

        return (ScanVerdict.Clean, null);
    }

    public static Severity DefaultSeverity(ScanVerdict verdict) => verdict switch
    {
        ScanVerdict.Threat => Severity.High,
        ScanVerdict.Suspicious => Severity.Medium,
        ScanVerdict.Error => Severity.Low,
        ScanVerdict.Unknown => Severity.Low,
        _ => Severity.Info,
    };
}
