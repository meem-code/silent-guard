// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using SilentGuard.Core.Models;

namespace SilentGuard.Core.Interfaces;

public interface IHashService
{
    /// <summary>Returns the lowercase hexadecimal SHA-256 of a file, opened read-only with sharing.</summary>
    Task<string> ComputeSha256Async(string path, CancellationToken ct = default);

    string ComputeSha256(ReadOnlySpan<byte> data);
}

public interface ISystemLoadProbe
{
    /// <summary>Total system CPU usage in percent since the previous call (0-100), or null if unknown.</summary>
    double? SampleSystemCpuPercent();
}

public interface IClock
{
    DateTimeOffset UtcNow { get; }
}

public sealed class SystemClock : IClock
{
    public static readonly SystemClock Instance = new();
    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;
}

public interface INotificationSink
{
    void Notify(string title, string message, Severity severity);
}

public sealed class NullNotificationSink : INotificationSink
{
    public static readonly NullNotificationSink Instance = new();
    public void Notify(string title, string message, Severity severity) { }
}
