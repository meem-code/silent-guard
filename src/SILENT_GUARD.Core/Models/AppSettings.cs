// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

namespace SilentGuard.Core.Models;

/// <summary>User-configurable settings. Persisted as JSON in SQLite.</summary>
public sealed class AppSettings
{
    public bool StartWithWindows { get; set; }
    public bool RealTimeProtectionEnabled { get; set; } = true;
    public bool BehaviorMonitoringEnabled { get; set; } = true;

    /// <summary>Confirmed threats (never "Suspicious") found by real-time protection are moved to quarantine automatically.</summary>
    public bool AutoQuarantineThreats { get; set; } = true;
    public bool EtwEnabled { get; set; } = true;

    /// <summary>
    /// Also collect per-process file I/O through ETW (attributes ransomware-like activity to a PID).
    /// Off by default: on busy systems the kernel file event stream costs noticeable CPU.
    /// Without it, file behaviour is still analysed from FileSystemWatcher events.
    /// </summary>
    public bool EtwFileActivityEnabled { get; set; }
    public ResourceLevel ResourceLevel { get; set; } = ResourceLevel.Balanced;

    /// <summary>Pause background scanning when total system CPU exceeds this percentage.</summary>
    public int BackoffCpuPercent { get; set; } = 85;

    public bool ScheduledScanEnabled { get; set; }
    public ScanKind ScheduledScanKind { get; set; } = ScanKind.Quick;

    /// <summary>Day of week for scheduled scan; null means every day.</summary>
    public DayOfWeek? ScheduledScanDay { get; set; }

    public TimeSpan ScheduledScanTime { get; set; } = new(12, 0, 0);

    public List<string> ExcludedPaths { get; set; } = [];
    public List<string> ExcludedExtensions { get; set; } = [];
    public List<string> ExcludedSha256 { get; set; } = [];

    /// <summary>Folders watched by real-time protection. Empty = defaults (user profile folders).</summary>
    public List<string> MonitoredFolders { get; set; } = [];

    public bool AutoUpdateEnabled { get; set; } = true;
    public int UpdateIntervalHours { get; set; } = 6;
    public string? YaraRulesUpdateUrl { get; set; }

    /// <summary>Base64 SubjectPublicKeyInfo (ECDSA P-256) used to verify YARA rule packages.</summary>
    public string? YaraRulesPublicKey { get; set; }

    public string Language { get; set; } = "ar";
    public bool NotificationsEnabled { get; set; } = true;
    public bool NotifyOnCleanScan { get; set; }

    /// <summary>Hash-only cloud lookups. Off by default; requires explicit user consent.</summary>
    public bool CloudHashLookupConsent { get; set; }

    public bool ScanArchives { get; set; } = true;
    public int MaxArchiveFileSizeMb { get; set; } = 100;
    public int MaxArchiveScanSizeMb { get; set; } = 400;
    public int MaxArchiveRecursion { get; set; } = 16;
    public int MaxArchiveFiles { get; set; } = 10000;

    /// <summary>Files larger than this are not scanned and are reported as Unknown.</summary>
    public int MaxFileSizeMb { get; set; } = 512;

    public int EngineTimeoutSeconds { get; set; } = 120;

    /// <summary>Use a resident clamd daemon (fast, but ~1 GB RAM with full signatures).</summary>
    public bool UseClamdDaemon { get; set; }

    public bool YaraEnabled { get; set; } = true;
    public bool RecordCleanFilesInReports { get; set; } = true;
    public int HistoryRetentionDays { get; set; } = 90;

    public AppSettings Clone() =>
        System.Text.Json.JsonSerializer.Deserialize<AppSettings>(
            System.Text.Json.JsonSerializer.Serialize(this))!;
}
