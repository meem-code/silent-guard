// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

namespace SilentGuard.Core.Models;

/// <summary>Result produced by a single detection engine for a single file.</summary>
public sealed record EngineResult(
    string EngineName,
    ScanVerdict Verdict,
    string? ThreatName = null,
    string? Details = null,
    Severity Severity = Severity.Info)
{
    public static EngineResult Clean(string engine) => new(engine, ScanVerdict.Clean);

    public static EngineResult Error(string engine, string details) =>
        new(engine, ScanVerdict.Error, Details: details);

    public static EngineResult Unknown(string engine, string details) =>
        new(engine, ScanVerdict.Unknown, Details: details);
}

/// <summary>Aggregated result for a file across all engines.</summary>
public sealed record FileScanResult
{
    public required string Path { get; init; }
    public ScanVerdict Verdict { get; init; }
    public string? Sha256 { get; init; }
    public long SizeBytes { get; init; }
    public string? ThreatName { get; init; }
    public string? DetectedBy { get; init; }
    public Severity Severity { get; init; }
    public string? Details { get; init; }
    public bool FromCache { get; init; }
    public IReadOnlyList<EngineResult> EngineResults { get; init; } = [];
    public DateTimeOffset ScannedAt { get; init; } = DateTimeOffset.UtcNow;
}

/// <summary>Summary of a scan session.</summary>
public sealed record ScanSummary
{
    public long SessionId { get; init; }
    public ScanKind Kind { get; init; }
    public ScanState State { get; init; }
    public IReadOnlyList<string> Targets { get; init; } = [];
    public DateTimeOffset StartedAt { get; init; }
    public DateTimeOffset? FinishedAt { get; init; }
    public long FilesScanned { get; init; }
    public long CleanCount { get; init; }
    public long ThreatCount { get; init; }
    public long SuspiciousCount { get; init; }
    public long UnknownCount { get; init; }
    public long ErrorCount { get; init; }
    public long SkippedCount { get; init; }
    public long CachedCount { get; init; }
    public string? Message { get; init; }

    public TimeSpan Duration => (FinishedAt ?? DateTimeOffset.UtcNow) - StartedAt;
}

/// <summary>Progress snapshot published by the scan orchestrator.</summary>
public sealed record ScanProgress(
    long FilesProcessed,
    long FilesDiscovered,
    bool DiscoveryComplete,
    string? CurrentFile,
    long Threats,
    long Suspicious,
    TimeSpan Elapsed,
    ScanState State)
{
    public double? Percent =>
        DiscoveryComplete && FilesDiscovered > 0
            ? Math.Min(100.0, FilesProcessed * 100.0 / FilesDiscovered)
            : null;
}
