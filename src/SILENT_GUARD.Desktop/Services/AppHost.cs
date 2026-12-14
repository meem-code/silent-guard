// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Net.Http;
using Microsoft.Extensions.Logging;
using SilentGuard.Core.Interfaces;
using SilentGuard.Core.Models;
using SilentGuard.Database;
using SilentGuard.Database.Repositories;
using SilentGuard.Infrastructure;
using SilentGuard.Infrastructure.Logging;
using SilentGuard.Infrastructure.Services;
using SilentGuard.Quarantine;
using SilentGuard.Scanner.ClamAv;
using SilentGuard.Scanner.Services;
using SilentGuard.Updates.Services;
using SilentGuard.Yara;

namespace SilentGuard.Desktop.Services;

/// <summary>Composition root: builds every service once and owns their lifetime.</summary>
public sealed class AppHost : IAsyncDisposable
{
    private static readonly string[] ClamAvInstallDirs =
    [
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ClamAV"),
    ];

    private AppHost() { }

    public required AppPaths Paths { get; init; }
    public required ILoggerFactory LoggerFactory { get; init; }
    public required SqliteDatabase Database { get; init; }
    public required ISettingsStore SettingsStore { get; init; }
    public required IThreatRepository Threats { get; init; }
    public required IScanHistoryRepository History { get; init; }
    public required IQuarantineRepository QuarantineRepository { get; init; }
    public required IAuditLog Audit { get; init; }
    public required IFileCacheStore FileCache { get; init; }
    public required IUpdateHistoryRepository UpdateHistory { get; init; }
    public required ClamAvEngine ClamAv { get; init; }
    public required YaraXEngine Yara { get; init; }
    public required ScanOrchestrator Orchestrator { get; init; }
    public required QuarantineService Quarantine { get; init; }
    public required UpdateService Updates { get; init; }
    public required ProtectionCoordinator Protection { get; init; }
    public required TrayService Tray { get; init; }
    public required ClamdHost? Clamd { get; init; }
    public required HttpClient Http { get; init; }
    public required YaraRulesUpdater YaraUpdater { get; init; }
    public AppSettings Settings { get; private set; } = new();

    public static async Task<AppHost> CreateAsync()
    {
        var paths = new AppPaths();
        paths.EnsureCreated();

        var fileLogger = new FileLoggerProvider(paths.LogsDirectory);
        var loggerFactory = Microsoft.Extensions.Logging.LoggerFactory.Create(b =>
        {
            b.SetMinimumLevel(LogLevel.Information);
            b.AddProvider(fileLogger);
        });

        var db = new SqliteDatabase(paths.DatabasePath);
        await db.InitializeAsync().ConfigureAwait(false);
        var settingsStore = new SettingsStore(db);
        var settings = await settingsStore.LoadAsync().ConfigureAwait(false);

        var runner = new ProcessRunner();
        var clamscan = AppPaths.FindExecutable("clamscan", [paths.BundledClamAvDirectory, .. ClamAvInstallDirs]);
        var freshclam = AppPaths.FindExecutable("freshclam", [paths.BundledClamAvDirectory, .. ClamAvInstallDirs]);
        var clamdExe = AppPaths.FindExecutable("clamd", [paths.BundledClamAvDirectory, .. ClamAvInstallDirs]);
        var yr = AppPaths.FindExecutable("yr", Path.GetDirectoryName(paths.BundledYaraExecutable)!);

        ClamdHost? clamdHost = null;
        ClamdClient? clamdClient = null;
        if (settings.UseClamdDaemon && clamdExe is not null)
        {
            clamdHost = new ClamdHost(clamdExe, paths.ClamAvDatabaseDirectory, paths.ClamAvConfigDirectory, log: loggerFactory.CreateLogger<ClamdHost>());
            clamdClient = new ClamdClient(port: clamdHost.Port);
            _ = clamdHost.StartAsync(TimeSpan.FromMinutes(3)); // loads signatures in the background
        }

        var clam = new ClamAvEngine(new ClamAvOptions
        {
            ClamscanPath = clamscan,
            DatabaseDirectory = paths.ClamAvDatabaseDirectory,
            Clamd = clamdClient,
        }, runner, loggerFactory.CreateLogger<ClamAvEngine>());

        var yara = new YaraXEngine(new YaraXOptions
        {
            YrPath = yr,
            RuleDirectories = [paths.ActiveRulesDirectory, paths.BundledRulesDirectory],
            WorkDirectory = Path.Combine(paths.DataDirectory, "Rules", "work"),
        }, runner, loggerFactory.CreateLogger<YaraXEngine>());

        var threats = new ThreatRepository(db);
        var history = new ScanHistoryRepository(db);
        var cache = new FileCacheStore(db);
        var orchestrator = new ScanOrchestrator([clam, yara], new Sha256HashService(), cache, history, threats,
            new SystemLoadProbe(), loggerFactory.CreateLogger<ScanOrchestrator>());

        var audit = new AuditLogRepository(db);
        var quarantineRepo = new QuarantineRepository(db);
        var quarantine = new QuarantineService(paths.QuarantineDirectory, paths.QuarantineKeyPath, quarantineRepo, audit,
            loggerFactory.CreateLogger<QuarantineService>());

        var http = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("SilentGuard/0.9");
        var updateHistory = new UpdateHistoryRepository(db);
        var clamUpdater = new ClamAvUpdater(freshclam, paths.ClamAvDatabaseDirectory, paths.ClamAvConfigDirectory, runner,
            loggerFactory.CreateLogger<ClamAvUpdater>());
        var yaraUpdater = new YaraRulesUpdater(new YaraUpdaterOptions
        {
            BaseUrl = settings.YaraRulesUpdateUrl,
            PublicKey = settings.YaraRulesPublicKey,
            ActiveDirectory = paths.ActiveRulesDirectory,
            StagingDirectory = paths.RulesStagingDirectory,
            BackupDirectory = paths.RulesBackupDirectory,
        }, http, yara.ValidateRulesAsync, loggerFactory.CreateLogger<YaraRulesUpdater>());
        var updates = new UpdateService(clamUpdater, yaraUpdater, updateHistory);

        var tray = new TrayService();
        var protection = new ProtectionCoordinator(orchestrator, quarantine, threats, tray, paths, loggerFactory);

        var host = new AppHost
        {
            Paths = paths,
            LoggerFactory = loggerFactory,
            Database = db,
            SettingsStore = settingsStore,
            Threats = threats,
            History = history,
            QuarantineRepository = quarantineRepo,
            Audit = audit,
            FileCache = cache,
            UpdateHistory = updateHistory,
            ClamAv = clam,
            Yara = yara,
            Orchestrator = orchestrator,
            Quarantine = quarantine,
            Updates = updates,
            Protection = protection,
            Tray = tray,
            Clamd = clamdHost,
            Http = http,
            YaraUpdater = yaraUpdater,
        };
        host.Settings = settings;
        loggerFactory.CreateLogger<AppHost>().LogInformation(
            "SILENT GUARD started. clamscan={Clamscan} freshclam={Freshclam} yr={Yr}", clamscan ?? "-", freshclam ?? "-", yr ?? "-");
        return host;
    }

    /// <summary>Persists and applies settings to running services.</summary>
    public async Task ApplySettingsAsync(AppSettings settings)
    {
        Settings = settings;
        await SettingsStore.SaveAsync(settings).ConfigureAwait(false);
        StartupRegistration.Apply(settings.StartWithWindows);
        YaraUpdater.Configure(settings.YaraRulesUpdateUrl, settings.YaraRulesPublicKey);
        await Protection.ApplyAsync(settings).ConfigureAwait(false);
        if (settings.AutoUpdateEnabled)
        {
            Updates.StartSchedule(TimeSpan.FromHours(Math.Clamp(settings.UpdateIntervalHours, 1, 168)), TimeSpan.FromMinutes(2));
        }
        else
        {
            Updates.StopSchedule();
        }

        await Audit.WriteAsync("settings", null, "تم حفظ الإعدادات", true).ConfigureAwait(false);
    }

    public async Task StartAsync()
    {
        await Protection.ApplyAsync(Settings).ConfigureAwait(false);
        if (Settings.AutoUpdateEnabled)
        {
            Updates.StartSchedule(TimeSpan.FromHours(Math.Clamp(Settings.UpdateIntervalHours, 1, 168)), TimeSpan.FromMinutes(2));
        }

        // Housekeeping: keep history bounded.
        _ = History.PurgeOlderThanAsync(DateTimeOffset.UtcNow.AddDays(-Math.Max(7, Settings.HistoryRetentionDays)));
    }

    public async ValueTask DisposeAsync()
    {
        await Protection.DisposeAsync().ConfigureAwait(false);
        await Updates.DisposeAsync().ConfigureAwait(false);
        if (Clamd is not null)
        {
            await Clamd.DisposeAsync().ConfigureAwait(false);
        }

        Tray.Dispose();
        Http.Dispose();
        LoggerFactory.Dispose();
    }
}
