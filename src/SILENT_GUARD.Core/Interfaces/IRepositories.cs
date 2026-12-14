// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using SilentGuard.Core.Models;

namespace SilentGuard.Core.Interfaces;

public interface IThreatRepository
{
    Task<long> AddAsync(ThreatRecord threat, CancellationToken ct = default);
    Task UpdateStatusAsync(long id, ThreatStatus status, long? quarantineId = null, CancellationToken ct = default);
    Task<IReadOnlyList<ThreatRecord>> GetRecentAsync(int limit = 500, CancellationToken ct = default);
    Task<IReadOnlyList<ThreatRecord>> GetBySessionAsync(long sessionId, CancellationToken ct = default);
    Task<long> CountActiveAsync(CancellationToken ct = default);
}

public interface IScanHistoryRepository
{
    Task<long> StartSessionAsync(ScanKind kind, IReadOnlyList<string> targets, CancellationToken ct = default);
    Task CompleteSessionAsync(ScanSummary summary, CancellationToken ct = default);
    Task AddResultsAsync(long sessionId, IReadOnlyList<FileScanResult> results, CancellationToken ct = default);
    Task<IReadOnlyList<ScanSummary>> GetRecentSessionsAsync(int limit = 50, CancellationToken ct = default);
    Task<ScanSummary?> GetSessionAsync(long sessionId, CancellationToken ct = default);
    Task<IReadOnlyList<FileScanResult>> GetResultsAsync(long sessionId, ScanVerdict? verdict = null, int limit = 100_000, CancellationToken ct = default);
    Task<int> PurgeOlderThanAsync(DateTimeOffset cutoff, CancellationToken ct = default);
}

public interface IQuarantineRepository
{
    Task<long> AddAsync(QuarantineItem item, CancellationToken ct = default);
    Task<QuarantineItem?> GetAsync(long id, CancellationToken ct = default);
    Task<IReadOnlyList<QuarantineItem>> GetActiveAsync(CancellationToken ct = default);
    Task MarkRestoredAsync(long id, CancellationToken ct = default);
    Task MarkDeletedAsync(long id, CancellationToken ct = default);
}

public interface IAuditLog
{
    Task WriteAsync(string action, string? target, string? details, bool success, CancellationToken ct = default);
    Task<IReadOnlyList<AuditEntry>> GetRecentAsync(int limit = 200, CancellationToken ct = default);
}

public interface ISettingsStore
{
    Task<AppSettings> LoadAsync(CancellationToken ct = default);
    Task SaveAsync(AppSettings settings, CancellationToken ct = default);
    Task<string?> GetValueAsync(string key, CancellationToken ct = default);
    Task SetValueAsync(string key, string? value, CancellationToken ct = default);
}

public interface IFileCacheStore
{
    Task<FileCacheEntry?> GetAsync(string path, CancellationToken ct = default);
    Task UpsertManyAsync(IReadOnlyList<FileCacheEntry> entries, CancellationToken ct = default);
    Task InvalidateAsync(string path, CancellationToken ct = default);
    Task ClearAsync(CancellationToken ct = default);
}

public interface IUpdateHistoryRepository
{
    Task AddAsync(string component, bool success, string? version, string? message, CancellationToken ct = default);
    Task<UpdateRecord?> GetLastSuccessAsync(string component, CancellationToken ct = default);
    Task<IReadOnlyList<UpdateRecord>> GetRecentAsync(int limit = 50, CancellationToken ct = default);
}
