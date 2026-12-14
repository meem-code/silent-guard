// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

namespace SilentGuard.Core.Models;

public sealed record ThreatRecord
{
    public long Id { get; init; }
    public required string ThreatName { get; init; }
    public required string FilePath { get; init; }
    public string? Sha256 { get; init; }
    public DateTimeOffset DetectedAt { get; init; } = DateTimeOffset.UtcNow;
    public required string Engine { get; init; }
    public ScanVerdict Verdict { get; init; } = ScanVerdict.Threat;
    public Severity Severity { get; init; } = Severity.High;
    public ThreatStatus Status { get; init; } = ThreatStatus.Detected;
    public long? SessionId { get; init; }
    public long? QuarantineId { get; init; }
}

public sealed record QuarantineItem
{
    public long Id { get; init; }
    public required string OriginalPath { get; init; }
    public required string VaultFileName { get; init; }
    public required string Sha256 { get; init; }
    public long SizeBytes { get; init; }
    public string? ThreatName { get; init; }
    public DateTimeOffset QuarantinedAt { get; init; } = DateTimeOffset.UtcNow;
    public bool IsDeleted { get; init; }
    public bool IsRestored { get; init; }
}

public sealed record AuditEntry(
    long Id,
    DateTimeOffset Timestamp,
    string Action,
    string? Target,
    string? Details,
    bool Success);

public sealed record UpdateRecord(
    long Id,
    DateTimeOffset Timestamp,
    string Component,
    bool Success,
    string? Version,
    string? Message);

/// <summary>Cached knowledge about a file that lets unchanged files skip re-scanning.</summary>
public sealed record FileCacheEntry(
    string Path,
    long Size,
    long LastWriteUtcTicks,
    string Sha256,
    ScanVerdict Verdict,
    string EngineFingerprint,
    DateTimeOffset CachedAt);

/// <summary>A behavioural alert. Always "Suspicious" at most; never an automatic deletion trigger.</summary>
public sealed record BehaviorAlert
{
    public required string Title { get; init; }
    public required string Description { get; init; }
    public Severity Severity { get; init; }
    public int Score { get; init; }
    public IReadOnlyList<string> Indicators { get; init; } = [];
    public int? ProcessId { get; init; }
    public string? ProcessName { get; init; }
    public IReadOnlyList<string> SamplePaths { get; init; } = [];
    public DateTimeOffset RaisedAt { get; init; } = DateTimeOffset.UtcNow;
}
