// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

namespace SilentGuard.Monitoring.Models;

public enum FileActivityKind
{
    Created,
    Changed,
    Renamed,
    Deleted,
}

/// <summary>A file system event, optionally attributed to a process (ETW provides attribution; FileSystemWatcher does not).</summary>
public sealed record FileActivity(
    DateTimeOffset Time,
    FileActivityKind Kind,
    string Path,
    string? OldPath = null,
    int? ProcessId = null,
    string? ProcessName = null);

public sealed record ProcessStartEvent(
    DateTimeOffset Time,
    int ProcessId,
    int ParentProcessId,
    string ImagePath,
    string? CommandLine,
    string? ParentImageName);

public sealed record StartupChange(DateTimeOffset Time, string Location, string EntryName, string? Value, bool Added);

public sealed record RealTimeStats(
    bool Running,
    int QueueLength,
    long FilesScanned,
    long EventsReceived,
    long EventsCoalesced,
    long Overflows,
    long AccessErrors);

public sealed class RealTimeOptions
{
    /// <summary>Wait this long after the last change before scanning (files still being written are not scanned mid-write).</summary>
    public TimeSpan Debounce { get; set; } = TimeSpan.FromSeconds(1.5);

    public int MaxBatchSize { get; set; } = 32;
    public int MaxQueueLength { get; set; } = 20_000;

    /// <summary>A file that was scanned and has not changed (size + mtime) is not re-queued within this period.</summary>
    public TimeSpan RecentScanTtl { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>Paths under these folders are ignored (the app's own data directory, quarantine vault, etc.).</summary>
    public List<string> IgnoredFolders { get; } = [];

    /// <summary>Extensions that are never queued (transient download/lock files are scanned after rename).</summary>
    public HashSet<string> IgnoredExtensions { get; } = new(StringComparer.OrdinalIgnoreCase)
    {
        ".crdownload", ".part", ".partial", ".tmp", ".download", ".opdownload", ".!ut", ".lock", ".sgq", ".sgrestore",
        ".db-wal", ".db-shm", ".ldb", ".etl",
    };
}

public sealed class BehaviorOptions
{
    public TimeSpan Window { get; set; } = TimeSpan.FromSeconds(30);
    public int MassModifyThreshold { get; set; } = 60;
    public int MassModifyMinDirectories { get; set; } = 4;
    public int MassRenameThreshold { get; set; } = 15;
    public int SuspiciousExtensionThreshold { get; set; } = 3;
    public int RansomNoteDirectoriesThreshold { get; set; } = 2;
    public int HighEntropyFilesThreshold { get; set; } = 3;
    public double HighEntropyBitsPerByte { get; set; } = 7.5;
    public int MassDeleteThreshold { get; set; } = 80;
    public int AlertScore { get; set; } = 40;
    public int MinIndicatorsForFileAlert { get; set; } = 2;
    public TimeSpan Cooldown { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>Processes that legitimately touch many files (backup, sync, build tools). Their file scores are halved.</summary>
    public HashSet<string> TrustedProcessNames { get; } = new(StringComparer.OrdinalIgnoreCase)
    {
        "MsMpEng", "OneDrive", "Dropbox", "GoogleDriveFS", "SearchIndexer", "SearchProtocolHost", "git", "devenv",
        "MSBuild", "dotnet", "code", "7z", "7zG", "WinRAR", "robocopy", "TrustedInstaller", "TiWorker", "svchost",
        "SilentGuard", "explorer",
    };

    /// <summary>Path fragments that generate high churn by design and are ignored for mass-change heuristics.</summary>
    public List<string> NoisyPathFragments { get; } =
    [
        @"\node_modules\", @"\.git\", @"\obj\", @"\bin\", @"\Cache\", @"\Code Cache\", @"\GPUCache\",
        @"\INetCache\", @"\Mozilla\Firefox\Profiles\", @"\Google\Chrome\User Data\", @"\Microsoft\Edge\User Data\",
        "/node_modules/", "/.git/", "/obj/", "/bin/", "/.cache/",
    ];
}
