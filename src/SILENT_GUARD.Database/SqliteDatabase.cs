// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using Microsoft.Data.Sqlite;

namespace SilentGuard.Database;

/// <summary>Owns the SQLite connection string and schema migrations.</summary>
public sealed class SqliteDatabase
{
    public const int SchemaVersion = 1;

    public SqliteDatabase(string databasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        DatabasePath = databasePath;
        ConnectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Private,
            Pooling = true,
            DefaultTimeout = 30,
        }.ToString();
    }

    public string DatabasePath { get; }
    public string ConnectionString { get; }

    public async Task<SqliteConnection> OpenAsync(CancellationToken ct = default)
    {
        var conn = new SqliteConnection(ConnectionString);
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;";
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        return conn;
    }

    public async Task InitializeAsync(CancellationToken ct = default)
    {
        var dir = Path.GetDirectoryName(Path.GetFullPath(DatabasePath));
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using (var wal = conn.CreateCommand())
        {
            wal.CommandText = "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;";
            await wal.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = Schema;
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);

        cmd.CommandText = "INSERT OR IGNORE INTO schema_info(id, version) VALUES (1, $v);";
        cmd.Parameters.AddWithValue("$v", SchemaVersion);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        await tx.CommitAsync(ct).ConfigureAwait(false);
    }

    private const string Schema = """
        CREATE TABLE IF NOT EXISTS schema_info (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            version INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS scan_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind INTEGER NOT NULL,
            state INTEGER NOT NULL,
            targets TEXT NOT NULL,
            started_at TEXT NOT NULL,
            finished_at TEXT NULL,
            files_scanned INTEGER NOT NULL DEFAULT 0,
            clean_count INTEGER NOT NULL DEFAULT 0,
            threat_count INTEGER NOT NULL DEFAULT 0,
            suspicious_count INTEGER NOT NULL DEFAULT 0,
            unknown_count INTEGER NOT NULL DEFAULT 0,
            error_count INTEGER NOT NULL DEFAULT 0,
            skipped_count INTEGER NOT NULL DEFAULT 0,
            cached_count INTEGER NOT NULL DEFAULT 0,
            message TEXT NULL
        );

        CREATE TABLE IF NOT EXISTS scan_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id INTEGER NOT NULL REFERENCES scan_sessions(id) ON DELETE CASCADE,
            path TEXT NOT NULL,
            verdict INTEGER NOT NULL,
            sha256 TEXT NULL,
            size_bytes INTEGER NOT NULL DEFAULT 0,
            threat_name TEXT NULL,
            detected_by TEXT NULL,
            severity INTEGER NOT NULL DEFAULT 0,
            details TEXT NULL,
            from_cache INTEGER NOT NULL DEFAULT 0,
            scanned_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS ix_scan_results_session ON scan_results(session_id, verdict);

        CREATE TABLE IF NOT EXISTS threats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            threat_name TEXT NOT NULL,
            file_path TEXT NOT NULL,
            sha256 TEXT NULL,
            detected_at TEXT NOT NULL,
            engine TEXT NOT NULL,
            verdict INTEGER NOT NULL,
            severity INTEGER NOT NULL,
            status INTEGER NOT NULL,
            session_id INTEGER NULL,
            quarantine_id INTEGER NULL
        );
        CREATE INDEX IF NOT EXISTS ix_threats_detected ON threats(detected_at DESC);
        CREATE INDEX IF NOT EXISTS ix_threats_sha ON threats(sha256);

        CREATE TABLE IF NOT EXISTS quarantine (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            original_path TEXT NOT NULL,
            vault_file TEXT NOT NULL UNIQUE,
            sha256 TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            threat_name TEXT NULL,
            quarantined_at TEXT NOT NULL,
            is_deleted INTEGER NOT NULL DEFAULT 0,
            is_restored INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS file_cache (
            path TEXT PRIMARY KEY,
            size INTEGER NOT NULL,
            last_write_ticks INTEGER NOT NULL,
            sha256 TEXT NOT NULL,
            verdict INTEGER NOT NULL,
            engine_fingerprint TEXT NOT NULL,
            cached_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT NULL,
            details TEXT NULL,
            success INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS update_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            component TEXT NOT NULL,
            success INTEGER NOT NULL,
            version TEXT NULL,
            message TEXT NULL
        );
        """;
}

internal static class DbConvert
{
    public static string Ts(DateTimeOffset t) => t.ToUniversalTime().ToString("O", System.Globalization.CultureInfo.InvariantCulture);

    public static DateTimeOffset ParseTs(string s) =>
        DateTimeOffset.Parse(s, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind);

    public static object Db(object? value) => value ?? DBNull.Value;

    public static string? NullableString(SqliteDataReader r, int i) => r.IsDBNull(i) ? null : r.GetString(i);

    public static long? NullableLong(SqliteDataReader r, int i) => r.IsDBNull(i) ? null : r.GetInt64(i);
}
