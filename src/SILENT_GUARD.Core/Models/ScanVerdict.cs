// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

namespace SilentGuard.Core.Models;

/// <summary>
/// Final classification of a scanned object. Ordering is by severity so that
/// aggregation can take the "worst" verdict, with the special rule that
/// <see cref="Unknown"/> and <see cref="Error"/> are never converted to <see cref="Clean"/>.
/// </summary>
public enum ScanVerdict
{
    /// <summary>Every active engine completed and reported nothing.</summary>
    Clean = 0,

    /// <summary>The file could not be confirmed safe (e.g. archive limits exceeded, encrypted content).</summary>
    Unknown = 1,

    /// <summary>The scan itself failed (access denied, engine crash, timeout).</summary>
    Error = 2,

    /// <summary>A pattern or behaviour that needs human review. Never deleted automatically.</summary>
    Suspicious = 3,

    /// <summary>A confirmed detection from a trusted signature engine.</summary>
    Threat = 4,
}

public enum Severity
{
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

public enum ThreatStatus
{
    Detected = 0,
    Quarantined = 1,
    Restored = 2,
    Deleted = 3,
    Ignored = 4,
    Excluded = 5,
}

public enum ScanKind
{
    Quick = 0,
    Full = 1,
    Folder = 2,
    File = 3,
    Removable = 4,
    RealTime = 5,
    Scheduled = 6,
}

public enum ScanState
{
    NotStarted = 0,
    Running = 1,
    Paused = 2,
    Completed = 3,
    Cancelled = 4,
    Failed = 5,
}

public enum ResourceLevel
{
    /// <summary>One worker, idle process priority, aggressive back-off under load.</summary>
    Low = 0,

    /// <summary>Two workers, below-normal priority.</summary>
    Balanced = 1,

    /// <summary>Workers scale with CPU count, normal priority.</summary>
    High = 2,
}
