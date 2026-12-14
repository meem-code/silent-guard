// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Text.Json;
using Microsoft.Data.Sqlite;
using SilentGuard.Core.Interfaces;
using SilentGuard.Core.Models;
using static SilentGuard.Database.DbConvert;

namespace SilentGuard.Database.Repositories;

public sealed class QuarantineRepository(SqliteDatabase db) : IQuarantineRepository
{
    public async Task<long> AddAsync(QuarantineItem item, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(item);
        await using var conn = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO quarantine(original_path, vault_file, sha256, size_bytes, threat_name, quarantined_at)
            VALUES ($o, $v, $h, $s, $t, $q);
            SELECT last_insert_rowid();
            """;
        cmd.Parameters.AddWithValue("$o", item.OriginalPath);
        cmd.Parameters.AddWithValue("$v", item.VaultFileName);
        cmd.Parameters.AddWithValue("$h", item.Sha256);
        cmd.Parameters.AddWithValue("$s", item.SizeBytes);
        cmd.Parameters.AddWithValue("$t", Db(item.ThreatName));
        cmd.Parameters.AddWithValue("$q", Ts(item.QuarantinedAt));
        return (long)(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false))!;
    }

    public async Task<QuarantineItem?> GetAsync(long id, CancellationToken ct = default)
    {
        var list = await QueryAsync("WHERE id = $id", c => c.Parameters.AddWithValue("$id", id), ct).ConfigureAwait(false);
        return list.Count == 0 ? null : list[0];
    }

    public Task<IReadOnlyList<QuarantineItem>> GetActiveAsync(CancellationToken ct = default) =>
        QueryAsync("WHERE is_deleted = 0 AND is_restored = 0 ORDER BY quarantined_at DESC", _ => { }, ct);

    public Task MarkRestoredAsync(long id, CancellationToken ct = default) => SetFlagAsync(id, "is_restored", ct);

    public Task MarkDeletedAsync(long id, CancellationToken ct = default) => SetFlagAsync(id, "is_deleted", ct);

    private async Task SetFlagAsync(long id, string column, CancellationToken ct)
    {
        // column is a compile-time constant from this class, never user input
        await using var conn = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = column switch
        {
            "is_restored" => "UPDATE quarantine SET is_restored = 1 WHERE id = $id;",
            "is_deleted" => "UPDATE quarantine SET is_deleted = 1 WHERE id = $id;",
            _ => throw new ArgumentOutOfRangeException(nameof(column)),
        };
        cmd.Parameters.AddWithValue("$id", id);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private async Task<IReadOnlyList<QuarantineItem>> QueryAsync(string tail, Action<SqliteCommand> bind, CancellationToken ct)
    {
        await using var conn = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, original_path, vault_file, sha256, size_bytes, threat_name, quarantined_at, is_deleted, is_restored FROM quarantine " + tail + ";";
        bind(cmd);
        var list = new List<QuarantineItem>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            list.Add(new QuarantineItem
            {
                Id = r.GetInt64(0),
                OriginalPath = r.GetString(1),
                VaultFileName = r.GetString(2),
                Sha256 = r.GetString(3),
                SizeBytes = r.GetInt64(4),
                ThreatName = NullableString(r, 5),
                QuarantinedAt = ParseTs(r.GetString(6)),
                IsDeleted = r.GetInt32(7) != 0,
                IsRestored = r.GetInt32(8) != 0,
            });
        }

        return list;
    }
}

public sealed class AuditLogRepository(SqliteDatabase db) : IAuditLog
{
    public async Task WriteAsync(string action, string? target, string? details, bool success, CancellationToken ct = default)
    {
        await using var conn = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT INTO audit_log(ts, action, target, details, success) VALUES ($ts, $a, $t, $d, $s);";
        cmd.Parameters.AddWithValue("$ts", Ts(DateTimeOffset.UtcNow));
        cmd.Parameters.AddWithValue("$a", action);
        cmd.Parameters.AddWithValue("$t", Db(target));
        cmd.Parameters.AddWithValue("$d", Db(details));
        cmd.Parameters.AddWithValue("$s", success ? 1 : 0);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<AuditEntry>> GetRecentAsync(int limit = 200, CancellationToken ct = default)
    {
        await using var conn = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, ts, action, target, details, success FROM audit_log ORDER BY id DESC LIMIT $l;";
        cmd.Parameters.AddWithValue("$l", limit);
        var list = new List<AuditEntry>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            list.Add(new AuditEntry(r.GetInt64(0), ParseTs(r.GetString(1)), r.GetString(2),
                NullableString(r, 3), NullableString(r, 4), r.GetInt32(5) != 0));
        }

        return list;
    }
}

public sealed class SettingsStore(SqliteDatabase db) : ISettingsStore
{
    private const string SettingsKey = "app_settings";

    public async Task<AppSettings> LoadAsync(CancellationToken ct = default)
    {
        var json = await GetValueAsync(SettingsKey, ct).ConfigureAwait(false);
        if (string.IsNullOrEmpty(json))
        {
            return new AppSettings();
        }

        try
        {
            return JsonSerializer.Deserialize<AppSettings>(json) ?? new AppSettings();
        }
        catch (JsonException)
        {
            return new AppSettings(); // corrupt settings must never block protection
        }
    }

    public Task SaveAsync(AppSettings settings, CancellationToken ct = default) =>
        SetValueAsync(SettingsKey, JsonSerializer.Serialize(settings), ct);

    public async Task<string?> GetValueAsync(string key, CancellationToken ct = default)
    {
        await using var conn = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT value FROM settings WHERE key = $k;";
        cmd.Parameters.AddWithValue("$k", key);
        return await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) as string;
    }

    public async Task SetValueAsync(string key, string? value, CancellationToken ct = default)
    {
        await using var conn = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT INTO settings(key, value) VALUES ($k, $v) ON CONFLICT(key) DO UPDATE SET value = excluded.value;";
        cmd.Parameters.AddWithValue("$k", key);
        cmd.Parameters.AddWithValue("$v", Db(value));
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }
}

public sealed class FileCacheStore(SqliteDatabase db) : IFileCacheStore
{
    public async Task<FileCacheEntry?> GetAsync(string path, CancellationToken ct = default)
    {
        await using var conn = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT path, size, last_write_ticks, sha256, verdict, engine_fingerprint, cached_at FROM file_cache WHERE path = $p;";
        cmd.Parameters.AddWithValue("$p", Key(path));
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await r.ReadAsync(ct).ConfigureAwait(false))
        {
            return null;
        }

        return new FileCacheEntry(r.GetString(0), r.GetInt64(1), r.GetInt64(2), r.GetString(3),
            (ScanVerdict)r.GetInt32(4), r.GetString(5), ParseTs(r.GetString(6)));
    }

    public async Task UpsertManyAsync(IReadOnlyList<FileCacheEntry> entries, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(entries);
        if (entries.Count == 0)
        {
            return;
        }

        await using var conn = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO file_cache(path, size, last_write_ticks, sha256, verdict, engine_fingerprint, cached_at)
            VALUES ($p, $s, $w, $h, $v, $f, $c)
            ON CONFLICT(path) DO UPDATE SET size=excluded.size, last_write_ticks=excluded.last_write_ticks,
                sha256=excluded.sha256, verdict=excluded.verdict, engine_fingerprint=excluded.engine_fingerprint, cached_at=excluded.cached_at;
            """;
        var p = cmd.Parameters.Add("$p", SqliteType.Text);
        var s = cmd.Parameters.Add("$s", SqliteType.Integer);
        var w = cmd.Parameters.Add("$w", SqliteType.Integer);
        var h = cmd.Parameters.Add("$h", SqliteType.Text);
        var v = cmd.Parameters.Add("$v", SqliteType.Integer);
        var f = cmd.Parameters.Add("$f", SqliteType.Text);
        var c = cmd.Parameters.Add("$c", SqliteType.Text);
        foreach (var e in entries)
        {
            p.Value = Key(e.Path);
            s.Value = e.Size;
            w.Value = e.LastWriteUtcTicks;
            h.Value = e.Sha256;
            v.Value = (int)e.Verdict;
            f.Value = e.EngineFingerprint;
            c.Value = Ts(e.CachedAt);
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await tx.CommitAsync(ct).ConfigureAwait(false);
    }

    public async Task InvalidateAsync(string path, CancellationToken ct = default)
    {
        await using var conn = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM file_cache WHERE path = $p;";
        cmd.Parameters.AddWithValue("$p", Key(path));
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task ClearAsync(CancellationToken ct = default)
    {
        await using var conn = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM file_cache;";
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static string Key(string path) => OperatingSystem.IsWindows() ? path.ToUpperInvariant() : path;
}

public sealed class UpdateHistoryRepository(SqliteDatabase db) : IUpdateHistoryRepository
{
    public async Task AddAsync(string component, bool success, string? version, string? message, CancellationToken ct = default)
    {
        await using var conn = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT INTO update_history(ts, component, success, version, message) VALUES ($t, $c, $s, $v, $m);";
        cmd.Parameters.AddWithValue("$t", Ts(DateTimeOffset.UtcNow));
        cmd.Parameters.AddWithValue("$c", component);
        cmd.Parameters.AddWithValue("$s", success ? 1 : 0);
        cmd.Parameters.AddWithValue("$v", Db(version));
        cmd.Parameters.AddWithValue("$m", Db(message));
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<UpdateRecord?> GetLastSuccessAsync(string component, CancellationToken ct = default)
    {
        var list = await QueryAsync("WHERE component = $c AND success = 1 ORDER BY id DESC LIMIT 1",
            c => c.Parameters.AddWithValue("$c", component), ct).ConfigureAwait(false);
        return list.Count == 0 ? null : list[0];
    }

    public Task<IReadOnlyList<UpdateRecord>> GetRecentAsync(int limit = 50, CancellationToken ct = default) =>
        QueryAsync("ORDER BY id DESC LIMIT $l", c => c.Parameters.AddWithValue("$l", limit), ct);

    private async Task<IReadOnlyList<UpdateRecord>> QueryAsync(string tail, Action<SqliteCommand> bind, CancellationToken ct)
    {
        await using var conn = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, ts, component, success, version, message FROM update_history " + tail + ";";
        bind(cmd);
        var list = new List<UpdateRecord>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            list.Add(new UpdateRecord(r.GetInt64(0), ParseTs(r.GetString(1)), r.GetString(2), r.GetInt32(3) != 0,
                NullableString(r, 4), NullableString(r, 5)));
        }

        return list;
    }
}
