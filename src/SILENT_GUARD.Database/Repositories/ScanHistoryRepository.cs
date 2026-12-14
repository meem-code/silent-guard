// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Text.Json;
using Microsoft.Data.Sqlite;
using SilentGuard.Core.Interfaces;
using SilentGuard.Core.Models;
using static SilentGuard.Database.DbConvert;

namespace SilentGuard.Database.Repositories;

public sealed class ScanHistoryRepository(SqliteDatabase db) : IScanHistoryRepository
{
    public async Task<long> StartSessionAsync(ScanKind kind, IReadOnlyList<string> targets, CancellationToken ct = default)
    {
        await using var conn = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO scan_sessions(kind, state, targets, started_at)
            VALUES ($k, $s, $t, $ts);
            SELECT last_insert_rowid();
            """;
        cmd.Parameters.AddWithValue("$k", (int)kind);
        cmd.Parameters.AddWithValue("$s", (int)ScanState.Running);
        cmd.Parameters.AddWithValue("$t", JsonSerializer.Serialize(targets));
        cmd.Parameters.AddWithValue("$ts", Ts(DateTimeOffset.UtcNow));
        return (long)(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false))!;
    }

    public async Task CompleteSessionAsync(ScanSummary s, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(s);
        await using var conn = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE scan_sessions SET state=$state, finished_at=$f, files_scanned=$fs, clean_count=$c,
                threat_count=$t, suspicious_count=$su, unknown_count=$u, error_count=$e,
                skipped_count=$sk, cached_count=$ca, message=$m
            WHERE id=$id;
            """;
        cmd.Parameters.AddWithValue("$state", (int)s.State);
        cmd.Parameters.AddWithValue("$f", Ts(s.FinishedAt ?? DateTimeOffset.UtcNow));
        cmd.Parameters.AddWithValue("$fs", s.FilesScanned);
        cmd.Parameters.AddWithValue("$c", s.CleanCount);
        cmd.Parameters.AddWithValue("$t", s.ThreatCount);
        cmd.Parameters.AddWithValue("$su", s.SuspiciousCount);
        cmd.Parameters.AddWithValue("$u", s.UnknownCount);
        cmd.Parameters.AddWithValue("$e", s.ErrorCount);
        cmd.Parameters.AddWithValue("$sk", s.SkippedCount);
        cmd.Parameters.AddWithValue("$ca", s.CachedCount);
        cmd.Parameters.AddWithValue("$m", Db(s.Message));
        cmd.Parameters.AddWithValue("$id", s.SessionId);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task AddResultsAsync(long sessionId, IReadOnlyList<FileScanResult> results, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(results);
        if (results.Count == 0)
        {
            return;
        }

        await using var conn = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO scan_results(session_id, path, verdict, sha256, size_bytes, threat_name, detected_by, severity, details, from_cache, scanned_at)
            VALUES ($sid, $p, $v, $h, $sz, $tn, $db, $sev, $d, $fc, $ts);
            """;
        var pSid = cmd.Parameters.Add("$sid", SqliteType.Integer);
        var pPath = cmd.Parameters.Add("$p", SqliteType.Text);
        var pV = cmd.Parameters.Add("$v", SqliteType.Integer);
        var pH = cmd.Parameters.Add("$h", SqliteType.Text);
        var pSz = cmd.Parameters.Add("$sz", SqliteType.Integer);
        var pTn = cmd.Parameters.Add("$tn", SqliteType.Text);
        var pDb = cmd.Parameters.Add("$db", SqliteType.Text);
        var pSev = cmd.Parameters.Add("$sev", SqliteType.Integer);
        var pD = cmd.Parameters.Add("$d", SqliteType.Text);
        var pFc = cmd.Parameters.Add("$fc", SqliteType.Integer);
        var pTs = cmd.Parameters.Add("$ts", SqliteType.Text);
        await cmd.PrepareAsync(ct).ConfigureAwait(false);
        foreach (var r in results)
        {
            pSid.Value = sessionId;
            pPath.Value = r.Path;
            pV.Value = (int)r.Verdict;
            pH.Value = Db(r.Sha256);
            pSz.Value = r.SizeBytes;
            pTn.Value = Db(r.ThreatName);
            pDb.Value = Db(r.DetectedBy);
            pSev.Value = (int)r.Severity;
            pD.Value = Db(r.Details);
            pFc.Value = r.FromCache ? 1 : 0;
            pTs.Value = Ts(r.ScannedAt);
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await tx.CommitAsync(ct).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<ScanSummary>> GetRecentSessionsAsync(int limit = 50, CancellationToken ct = default)
    {
        await using var conn = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = SelectSession + " ORDER BY id DESC LIMIT $l;";
        cmd.Parameters.AddWithValue("$l", limit);
        var list = new List<ScanSummary>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            list.Add(ReadSession(r));
        }

        return list;
    }

    public async Task<ScanSummary?> GetSessionAsync(long sessionId, CancellationToken ct = default)
    {
        await using var conn = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = SelectSession + " WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", sessionId);
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await r.ReadAsync(ct).ConfigureAwait(false) ? ReadSession(r) : null;
    }

    public async Task<IReadOnlyList<FileScanResult>> GetResultsAsync(long sessionId, ScanVerdict? verdict = null, int limit = 100_000, CancellationToken ct = default)
    {
        await using var conn = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT path, verdict, sha256, size_bytes, threat_name, detected_by, severity, details, from_cache, scanned_at
            FROM scan_results WHERE session_id = $sid AND ($v IS NULL OR verdict = $v)
            ORDER BY verdict DESC, id LIMIT $l;
            """;
        cmd.Parameters.AddWithValue("$sid", sessionId);
        cmd.Parameters.AddWithValue("$v", verdict is null ? DBNull.Value : (int)verdict.Value);
        cmd.Parameters.AddWithValue("$l", limit);
        var list = new List<FileScanResult>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            list.Add(new FileScanResult
            {
                Path = r.GetString(0),
                Verdict = (ScanVerdict)r.GetInt32(1),
                Sha256 = NullableString(r, 2),
                SizeBytes = r.GetInt64(3),
                ThreatName = NullableString(r, 4),
                DetectedBy = NullableString(r, 5),
                Severity = (Severity)r.GetInt32(6),
                Details = NullableString(r, 7),
                FromCache = r.GetInt32(8) != 0,
                ScannedAt = ParseTs(r.GetString(9)),
            });
        }

        return list;
    }

    public async Task<int> PurgeOlderThanAsync(DateTimeOffset cutoff, CancellationToken ct = default)
    {
        await using var conn = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM scan_sessions WHERE started_at < $c;";
        cmd.Parameters.AddWithValue("$c", Ts(cutoff));
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private const string SelectSession = """
        SELECT id, kind, state, targets, started_at, finished_at, files_scanned, clean_count, threat_count,
               suspicious_count, unknown_count, error_count, skipped_count, cached_count, message
        FROM scan_sessions
        """;

    private static ScanSummary ReadSession(SqliteDataReader r) => new()
    {
        SessionId = r.GetInt64(0),
        Kind = (ScanKind)r.GetInt32(1),
        State = (ScanState)r.GetInt32(2),
        Targets = JsonSerializer.Deserialize<List<string>>(r.GetString(3)) ?? [],
        StartedAt = ParseTs(r.GetString(4)),
        FinishedAt = r.IsDBNull(5) ? null : ParseTs(r.GetString(5)),
        FilesScanned = r.GetInt64(6),
        CleanCount = r.GetInt64(7),
        ThreatCount = r.GetInt64(8),
        SuspiciousCount = r.GetInt64(9),
        UnknownCount = r.GetInt64(10),
        ErrorCount = r.GetInt64(11),
        SkippedCount = r.GetInt64(12),
        CachedCount = r.GetInt64(13),
        Message = NullableString(r, 14),
    };
}
