// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Security.Cryptography;
using System.Text;
using SilentGuard.Core.Models;
using SilentGuard.Database;
using SilentGuard.Database.Repositories;
using SilentGuard.Infrastructure;
using SilentGuard.Infrastructure.Services;
using SilentGuard.Scanner.ClamAv;
using SilentGuard.Scanner.Services;
using SilentGuard.Yara;

namespace SilentGuard.IntegrationTests;

/// <summary>
/// Locates the real engines used by integration tests. Override with environment variables
/// SG_CLAMSCAN, SG_CLAMD, SG_FRESHCLAM and SG_YR. Tests that need a missing tool are reported as Skipped, never as Passed.
/// </summary>
public static class TestEngines
{
    public static string? Clamscan => Find("SG_CLAMSCAN", "clamscan", "/usr/bin", @"C:\Program Files\ClamAV");
    public static string? Clamd => Find("SG_CLAMD", "clamd", "/usr/sbin", @"C:\Program Files\ClamAV");
    public static string? Freshclam => Find("SG_FRESHCLAM", "freshclam", "/usr/bin", @"C:\Program Files\ClamAV");
    public static string? Yr => Find("SG_YR", "yr", "/opt/yarax/bin", Path.Combine(RepoRoot, "engines", "yara-x"));

    /// <summary>The official EICAR test string, assembled at runtime so this assembly itself is not flagged.</summary>
    public static byte[] Eicar => Encoding.ASCII.GetBytes(@"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-" + "TEST-FILE!$H+H*");

    public const string EicarSignatureName = "SilentGuard.Test.EICAR";

    /// <summary>
    /// Creates a ClamAV signature database that detects ONLY the EICAR test file (MD5 hash signature).
    /// Used because the official databases cannot be downloaded in offline CI; the engine code path is identical.
    /// </summary>
    public static string CreateTestSignatureDatabase(string directory)
    {
        Directory.CreateDirectory(directory);
        var md5 = Convert.ToHexStringLower(MD5.HashData(Eicar));
        File.WriteAllText(Path.Combine(directory, "silentguard-test.hdb"), $"{md5}:{Eicar.Length}:{EicarSignatureName}\n");
        return directory;
    }

    public static string RepoRoot
    {
        get
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SILENT_GUARD.sln")))
            {
                dir = dir.Parent;
            }

            return dir?.FullName ?? throw new InvalidOperationException("Repository root not found.");
        }
    }

    public static string RulesDirectory => Path.Combine(RepoRoot, "rules");

    public static bool IsRoot => !OperatingSystem.IsWindows() && Environment.UserName == "root";

    private static string? Find(string env, string name, params string[] dirs)
    {
        var fromEnv = Environment.GetEnvironmentVariable(env);
        if (!string.IsNullOrEmpty(fromEnv) && File.Exists(fromEnv))
        {
            return fromEnv;
        }

        return AppPaths.FindExecutable(name, dirs);
    }
}

/// <summary>Fact that is skipped (with a reason) when a required engine is not installed.</summary>
public sealed class EngineFactAttribute : FactAttribute
{
    public EngineFactAttribute(params string[] tools)
    {
        foreach (var t in tools)
        {
            var found = t switch
            {
                "clamscan" => TestEngines.Clamscan,
                "clamd" => TestEngines.Clamd,
                "freshclam" => TestEngines.Freshclam,
                "yr" => TestEngines.Yr,
                "unix" => OperatingSystem.IsWindows() ? null : "ok",
                "nonroot" => TestEngines.IsRoot ? null : "ok",
                _ => null,
            };
            if (found is null)
            {
                Skip = $"Requires '{t}' (not available in this environment).";
                return;
            }
        }
    }
}

/// <summary>An isolated sandbox: temp directory, SQLite DB, real engines wired like the app does.</summary>
public sealed class Sandbox : IAsyncDisposable
{
    public Sandbox()
    {
        Root = Directory.CreateTempSubdirectory("sg-it-").FullName;
        Files = Directory.CreateDirectory(Path.Combine(Root, "files")).FullName;
        Paths = new AppPaths(Path.Combine(Root, "data"), Path.Combine(Root, "install"));
        Paths.EnsureCreated();
        TestEngines.CreateTestSignatureDatabase(Paths.ClamAvDatabaseDirectory);
        Db = new SqliteDatabase(Paths.DatabasePath);
        Db.InitializeAsync().GetAwaiter().GetResult();
        History = new ScanHistoryRepository(Db);
        Threats = new ThreatRepository(Db);
        Cache = new FileCacheStore(Db);
        Audit = new AuditLogRepository(Db);
        QuarantineRepo = new QuarantineRepository(Db);
        Runner = new ProcessRunner();
    }

    public string Root { get; }
    public string Files { get; }
    public AppPaths Paths { get; }
    public SqliteDatabase Db { get; }
    public ScanHistoryRepository History { get; }
    public ThreatRepository Threats { get; }
    public FileCacheStore Cache { get; }
    public AuditLogRepository Audit { get; }
    public QuarantineRepository QuarantineRepo { get; }
    public ProcessRunner Runner { get; }

    public ClamAvEngine ClamAv(string? clamscan = null, ClamdClient? clamd = null) => new(new ClamAvOptions
    {
        ClamscanPath = clamscan ?? TestEngines.Clamscan,
        DatabaseDirectory = Paths.ClamAvDatabaseDirectory,
        Clamd = clamd,
    }, Runner);

    public YaraXEngine Yara(string? rulesDir = null) => new(new YaraXOptions
    {
        YrPath = TestEngines.Yr,
        RuleDirectories = [rulesDir ?? TestEngines.RulesDirectory],
        WorkDirectory = Path.Combine(Root, "yara-work"),
    }, Runner);

    public ScanOrchestrator Orchestrator(bool withYara = true) => new(
        withYara && TestEngines.Yr is not null ? [ClamAv(), Yara()] : [ClamAv()],
        new Sha256HashService(), Cache, History, Threats, new SystemLoadProbe());

    public string Write(string relative, byte[] content)
    {
        var path = Path.GetFullPath(Path.Combine(Files, relative));
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, content);
        return path;
    }

    public string Write(string relative, string content) => Write(relative, Encoding.UTF8.GetBytes(content));

    public static AppSettings Settings(Action<AppSettings>? configure = null)
    {
        var s = new AppSettings { ResourceLevel = ResourceLevel.High, EngineTimeoutSeconds = 60 };
        configure?.Invoke(s);
        return s;
    }

    public ValueTask DisposeAsync()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        try
        {
            Directory.Delete(Root, true);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }

        return ValueTask.CompletedTask;
    }
}
