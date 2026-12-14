// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using Microsoft.Data.Sqlite;
using SilentGuard.Core.Interfaces;
using SilentGuard.Core.Models;
using static SilentGuard.Database.DbConvert;

namespace SilentGuard.Database.Repositories;

public sealed class ThreatRepository(SqliteDatabase db) : IThreatRepository
{
    public async Task<long> AddAsync(ThreatRecord t, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(t);
        await using var conn = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO threats(threat_name, file_path, sha256, detected_at, engine, verdict, severity, status, session_id, quarantine_id)
            VALUES ($n, $p, $h, $d, $e, $v, $s, $st, $sid, $q);
            SELECT last_insert_rowid();
            """;
        cmd.Parameters.AddWithValue("$n", t.ThreatName);
        cmd.Parameters.AddWithValue("$p", t.FilePath);
        cmd.Parameters.AddWithValue("$h", Db(t.Sha256));
        cmd.Parameters.AddWithValue("$d", Ts(t.DetectedAt));
        cmd.Parameters.AddWithValue("$e", t.Engine);
        cmd.Parameters.AddWithValue("$v", (int)t.Verdict);
        cmd.Parameters.AddWithValue("$s", (int)t.Severity);
        cmd.Parameters.AddWithValue("$st", (int)t.Status);
        cmd.Parameters.AddWithValue("$sid", Db(t.SessionId));
        cmd.Parameters.AddWithValue("$q", Db(t.QuarantineId));
        return (long)(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false))!;
    }

    public async Task UpdateStatusAsync(long id, ThreatStatus status, long? quarantineId = null, CancellationToken ct = default)
    {
        await using var conn = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE threats SET status=$s, quarantine_id=COALESCE($q, quarantine_id) WHERE id=$id;";
        cmd.Parameters.AddWithValue("$s", (int)status);
        cmd.Parameters.AddWithValue("$q", Db(quarantineId));
        cmd.Parameters.AddWithValue("$id", id);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public Task<IReadOnlyList<ThreatRecord>> GetRecentAsync(int limit = 500, CancellationToken ct = default) =>
        QueryAsync("ORDER BY detected_at DESC, id DESC LIMIT $l", c => c.Parameters.AddWithValue("$l", limit), ct);

    public Task<IReadOnlyList<ThreatRecord>> GetBySessionAsync(long sessionId, CancellationToken ct = default) =>
        QueryAsync("WHERE session_id = $sid ORDER BY id", c => c.Parameters.AddWithValue("$sid", sessionId), ct);

    public async Task<long> CountActiveAsync(CancellationToken ct = default)
    {
        await using var conn = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM threats WHERE status = $s;";
        cmd.Parameters.AddWithValue("$s", (int)ThreatStatus.Detected);
        return (long)(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false))!;
    }

    private async Task<IReadOnlyList<ThreatRecord>> QueryAsync(string tail, Action<SqliteCommand> bind, CancellationToken ct)
    {
        await using var conn = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, threat_name, file_path, sha256, detected_at, engine, verdict, severity, status, session_id, quarantine_id FROM threats " + tail + ";";
        bind(cmd);
        var list = new List<ThreatRecord>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            list.Add(new ThreatRecord
            {
                Id = r.GetInt64(0),
                ThreatName = r.GetString(1),
                FilePath = r.GetString(2),
                Sha256 = NullableString(r, 3),
                DetectedAt = ParseTs(r.GetString(4)),
                Engine = r.GetString(5),
                Verdict = (ScanVerdict)r.GetInt32(6),
                Severity = (Severity)r.GetInt32(7),
                Status = (ThreatStatus)r.GetInt32(8),
                SessionId = NullableLong(r, 9),
                QuarantineId = NullableLong(r, 10),
            });
        }

        return list;
    }
}
