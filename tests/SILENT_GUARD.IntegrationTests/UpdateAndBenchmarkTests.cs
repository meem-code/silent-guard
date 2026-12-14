// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SilentGuard.Core.Models;
using SilentGuard.Infrastructure.Services;
using SilentGuard.Monitoring.Services;
using SilentGuard.Scanner.Services;
using SilentGuard.Updates.Models;
using SilentGuard.Updates.Services;

namespace SilentGuard.IntegrationTests;

public class UpdateIntegrationTests
{
    private const string GoodRule = "rule SG_Update_Test { meta: verdict = \"suspicious\" strings: $a = \"update-marker\" condition: $a }";

    private static YaraRulesUpdater Updater(Sandbox sb, FakeRulesServer server, string publicKey, Func<string, CancellationToken, Task<string?>>? validate = null) =>
        new(new YaraUpdaterOptions
        {
            BaseUrl = "https://rules.example.invalid/silentguard/",
            PublicKey = publicKey,
            ActiveDirectory = sb.Paths.ActiveRulesDirectory,
            StagingDirectory = sb.Paths.RulesStagingDirectory,
            BackupDirectory = sb.Paths.RulesBackupDirectory,
        }, new HttpClient(server), validate ?? ((dir, ct) => sb.Yara(dir).ValidateRulesAsync(dir, ct)));

    [EngineFact("yr")]
    public async Task Signed_package_is_verified_compiled_and_activated_then_used_for_scanning()
    {
        await using var sb = new Sandbox();
        var (server, pub, _) = FakeRulesServer.Create("2026.12.14", new Dictionary<string, string> { ["custom/update.yar"] = GoodRule });
        var updater = Updater(sb, server, pub);

        var result = await updater.UpdateAsync();
        Assert.Equal(UpdateOutcome.Updated, result.Outcome);
        Assert.Equal("2026.12.14", updater.InstalledVersion);
        Assert.True(File.Exists(Path.Combine(sb.Paths.ActiveRulesDirectory, "custom", "update.yar")));

        var again = await updater.UpdateAsync();
        Assert.Equal(UpdateOutcome.UpToDate, again.Outcome);

        var yara = sb.Yara(sb.Paths.ActiveRulesDirectory);
        var f = sb.Write("m.txt", "contains update-marker here");
        var r = await yara.ScanBatchAsync([f], new SilentGuard.Core.Interfaces.EngineScanOptions(), null, default);
        Assert.Equal(ScanVerdict.Suspicious, r[f].Verdict);
    }

    [Fact]
    public async Task Internet_loss_during_update_keeps_existing_rules()
    {
        await using var sb = new Sandbox();
        Directory.CreateDirectory(sb.Paths.ActiveRulesDirectory);
        File.WriteAllText(Path.Combine(sb.Paths.ActiveRulesDirectory, "VERSION"), "2026.01.01");
        File.WriteAllText(Path.Combine(sb.Paths.ActiveRulesDirectory, "old.yar"), GoodRule);
        var (server, pub, _) = FakeRulesServer.Create("2026.12.14", new Dictionary<string, string> { ["new.yar"] = GoodRule });

        server.Offline = true;
        var offline = await Updater(sb, server, pub, (_, _) => Task.FromResult<string?>(null)).UpdateAsync();
        Assert.Equal(UpdateOutcome.Offline, offline.Outcome);

        server.Offline = false;
        server.DropMidway = true; // manifest OK, package download fails
        var dropped = await Updater(sb, server, pub, (_, _) => Task.FromResult<string?>(null)).UpdateAsync();
        Assert.Equal(UpdateOutcome.Offline, dropped.Outcome);

        Assert.Equal("2026.01.01", File.ReadAllText(Path.Combine(sb.Paths.ActiveRulesDirectory, "VERSION")));
        Assert.True(File.Exists(Path.Combine(sb.Paths.ActiveRulesDirectory, "old.yar")));
    }

    [Fact]
    public async Task Package_with_rules_that_fail_to_compile_is_rejected_and_previous_set_kept()
    {
        await using var sb = new Sandbox();
        Directory.CreateDirectory(sb.Paths.ActiveRulesDirectory);
        File.WriteAllText(Path.Combine(sb.Paths.ActiveRulesDirectory, "VERSION"), "2026.01.01");
        var (server, pub, _) = FakeRulesServer.Create("2026.12.14", new Dictionary<string, string> { ["bad.yar"] = "rule broken {" });
        var result = await Updater(sb, server, pub, (_, _) => Task.FromResult<string?>("syntax error")).UpdateAsync();
        Assert.Equal(UpdateOutcome.Rejected, result.Outcome);
        Assert.Equal("2026.01.01", File.ReadAllText(Path.Combine(sb.Paths.ActiveRulesDirectory, "VERSION")));
        Assert.False(Directory.Exists(sb.Paths.RulesStagingDirectory));
    }

    [Fact]
    public async Task Rollback_restores_previous_rule_set()
    {
        await using var sb = new Sandbox();
        Directory.CreateDirectory(sb.Paths.ActiveRulesDirectory);
        File.WriteAllText(Path.Combine(sb.Paths.ActiveRulesDirectory, "VERSION"), "2026.01.01");
        var (server, pub, _) = FakeRulesServer.Create("2026.12.14", new Dictionary<string, string> { ["new.yar"] = GoodRule });
        var updater = Updater(sb, server, pub, (_, _) => Task.FromResult<string?>(null));
        Assert.Equal(UpdateOutcome.Updated, (await updater.UpdateAsync()).Outcome);
        Assert.True(updater.Rollback());
        Assert.Equal("2026.01.01", updater.InstalledVersion);
    }

    [EngineFact("freshclam")]
    public async Task Freshclam_unreachable_mirror_is_reported_offline_and_database_untouched()
    {
        await using var sb = new Sandbox();
        // freshclam keeps its own state file (freshclam.dat) next to the databases; only signature files matter here.
        string[] Signatures() => Directory.GetFiles(sb.Paths.ClamAvDatabaseDirectory)
            .Where(f => !Path.GetFileName(f).Equals("freshclam.dat", StringComparison.OrdinalIgnoreCase))
            .Select(f => Path.GetFileName(f) + ":" + Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(f)))).Order().ToArray();
        var before = Signatures();
        var updater = new ClamAvUpdater(TestEngines.Freshclam, sb.Paths.ClamAvDatabaseDirectory, sb.Paths.ClamAvConfigDirectory,
            sb.Runner, mirror: "127.0.0.1");
        var result = await updater.UpdateAsync();
        Assert.False(result.Success, result.Message);
        Assert.Contains(result.Outcome, new[] { UpdateOutcome.Offline, UpdateOutcome.Failed });
        var after = Signatures();
        Assert.Equal(before, after);
    }
}

/// <summary>
/// Benchmarks record real measurements to TestResults/benchmark-*.json. Assertions use generous ceilings so that
/// they catch regressions (e.g. a busy loop) without being flaky on slow CI machines.
/// </summary>
[CollectionDefinition("Benchmarks", DisableParallelization = true)]
public sealed class BenchmarkCollection;

[Trait("Category", "Benchmark")]
[Collection("Benchmarks")]
public class BenchmarkTests
{
    private static readonly string ResultsDir = Path.Combine(TestEngines.RepoRoot, "TestResults");

    [Fact]
    public async Task Idle_real_time_monitor_uses_negligible_cpu()
    {
        await using var sb = new Sandbox();
        var baseline = await MeasureCpuAsync(TimeSpan.FromSeconds(8)); // test host alone

        var analyzer = new BehaviorAnalyzer();
        await using var monitor = new RealTimeMonitor([sb.Files], (_, _) => Task.CompletedTask);
        monitor.Activity += (_, a) => analyzer.Observe(a);
        monitor.Start();
        await Task.Delay(1000);
        var withMonitor = await MeasureCpuAsync(TimeSpan.FromSeconds(8));
        var monitorCost = Math.Max(0, withMonitor - baseline);
        var managedMb = GC.GetTotalMemory(forceFullCollection: true) / 1048576.0;

        Save("idle", new
        {
            hostBaselineCpuPercent = baseline,
            withMonitorCpuPercent = withMonitor,
            monitorIdleCpuPercent = monitorCost,
            managedMb,
            workingSetMb = Process.GetCurrentProcess().WorkingSet64 / 1048576.0,
            note = "Measured inside the xUnit test host; the desktop app's own idle footprint must be measured on Windows (docs/TESTING.md).",
        });
        Assert.True(monitorCost < 1.0, $"idle monitoring CPU {monitorCost:0.00}% (target < 1%)");
    }

    [EngineFact("clamscan")]
    public async Task Scan_throughput_and_memory()
    {
        await using var sb = new Sandbox();
        const int files = 400;
        for (var i = 0; i < files; i++)
        {
            sb.Write($"d{i % 20}/file{i}.bin", RandomNumberGenerator.GetBytes(16 * 1024));
        }

        var orch = sb.Orchestrator(withYara: TestEngines.Yr is not null);
        GC.Collect();
        var memBefore = GC.GetTotalMemory(true);
        var sw = Stopwatch.StartNew();
        var first = await orch.RunAsync(new ScanRequest(ScanKind.Folder, [sb.Files], Sandbox.Settings()), null, null, default);
        var coldSeconds = sw.Elapsed.TotalSeconds;
        sw.Restart();
        var second = await orch.RunAsync(new ScanRequest(ScanKind.Folder, [sb.Files], Sandbox.Settings()), null, null, default);
        var warmSeconds = sw.Elapsed.TotalSeconds;
        var memDeltaMb = (GC.GetTotalMemory(true) - memBefore) / 1048576.0;

        Save("scan", new
        {
            files,
            engines = orch.Engines.Select(e => e.Name),
            coldSeconds,
            coldFilesPerSecond = files / coldSeconds,
            warmSeconds,
            warmFilesPerSecond = files / warmSeconds,
            cachedOnSecondRun = second.CachedCount,
            managedMemoryDeltaMb = memDeltaMb,
            note = "Signature DB here is the 1-signature test DB; with official DBs clamscan start-up adds ~10-30 s per batch unless clamd mode is used.",
        });
        Assert.Equal(files, first.CleanCount);
        Assert.Equal(files, second.CachedCount);
        Assert.True(warmSeconds < coldSeconds, "verified cache must make an unchanged rescan faster");
        Assert.True(memDeltaMb < 100, $"managed memory grew by {memDeltaMb:0.0} MB");
    }

    private static async Task<double> MeasureCpuAsync(TimeSpan duration)
    {
        var proc = Process.GetCurrentProcess();
        GC.Collect();
        proc.Refresh();
        var before = proc.TotalProcessorTime;
        var sw = Stopwatch.StartNew();
        await Task.Delay(duration);
        proc.Refresh();
        return (proc.TotalProcessorTime - before).TotalMilliseconds / (sw.Elapsed.TotalMilliseconds * Environment.ProcessorCount) * 100;
    }

    private static void Save(string name, object data)
    {
        Directory.CreateDirectory(ResultsDir);
        File.WriteAllText(Path.Combine(ResultsDir, $"benchmark-{name}.json"),
            JsonSerializer.Serialize(new { machine = Environment.MachineName, os = Environment.OSVersion.ToString(), cpus = Environment.ProcessorCount, at = DateTimeOffset.Now, data },
                new JsonSerializerOptions { WriteIndented = true }));
    }
}
