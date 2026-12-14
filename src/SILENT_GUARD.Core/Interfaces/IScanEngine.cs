// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using SilentGuard.Core.Models;

namespace SilentGuard.Core.Interfaces;

public sealed record EngineStatus(
    string EngineName,
    bool Available,
    string? EngineVersion = null,
    string? SignatureVersion = null,
    DateTimeOffset? SignatureDate = null,
    string? Message = null);

public sealed record EngineScanOptions
{
    public TimeSpan Timeout { get; init; } = TimeSpan.FromMinutes(2);
    public bool ScanArchives { get; init; } = true;
    public int MaxArchiveFileSizeMb { get; init; } = 100;
    public int MaxArchiveScanSizeMb { get; init; } = 400;
    public int MaxArchiveRecursion { get; init; } = 16;
    public int MaxArchiveFiles { get; init; } = 10000;
    public bool LowPriority { get; init; } = true;

    public static EngineScanOptions FromSettings(AppSettings s, bool lowPriority) => new()
    {
        Timeout = TimeSpan.FromSeconds(Math.Clamp(s.EngineTimeoutSeconds, 5, 3600)),
        ScanArchives = s.ScanArchives,
        MaxArchiveFileSizeMb = s.MaxArchiveFileSizeMb,
        MaxArchiveScanSizeMb = s.MaxArchiveScanSizeMb,
        MaxArchiveRecursion = s.MaxArchiveRecursion,
        MaxArchiveFiles = s.MaxArchiveFiles,
        LowPriority = lowPriority,
    };
}

/// <summary>
/// A detection engine. Implementations MUST return a result for every input path;
/// paths they could not evaluate get <see cref="ScanVerdict.Error"/> or <see cref="ScanVerdict.Unknown"/>,
/// never <see cref="ScanVerdict.Clean"/>.
/// </summary>
public interface IScanEngine
{
    string Name { get; }

    /// <summary>When true, a file can only be Clean if this engine ran and reported Clean.</summary>
    bool IsRequiredForClean { get; }

    /// <summary>Changes whenever engine or signatures change; used to invalidate the scan cache.</summary>
    string Fingerprint { get; }

    Task<EngineStatus> GetStatusAsync(CancellationToken ct = default);

    Task<IReadOnlyDictionary<string, EngineResult>> ScanBatchAsync(
        IReadOnlyList<string> paths,
        EngineScanOptions options,
        Action<string>? onFileCompleted,
        CancellationToken ct);
}
