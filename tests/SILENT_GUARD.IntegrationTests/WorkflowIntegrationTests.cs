// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Collections.Concurrent;
using System.Diagnostics;
using SilentGuard.Core.Models;
using SilentGuard.Infrastructure.Reporting;
using SilentGuard.Monitoring.Models;
using SilentGuard.Monitoring.Services;
using SilentGuard.Quarantine;
using SilentGuard.Scanner.Services;

namespace SilentGuard.IntegrationTests;

public class OrchestratorTests
{
    [EngineFact("clamscan")]
    public async Task Folder_scan_records_session_results_and_threats()
    {
        await using var sb = new Sandbox();
        var eicar = sb.Write("a/eicar.com", TestEngines.Eicar);
        sb.Write("a/clean1.txt", "one");
        sb.Write("b/clean2.txt", "two");
        sb.Write("b/empty.bin", Array.Empty<byte>());
        sb.Write("b/random.bin", System.Security.Cryptography.RandomNumberGenerator.GetBytes(4096));
        var orch = sb.Orchestrator();
        var progress = new ConcurrentBag<ScanProgress>();

        var summary = await orch.RunAsync(new ScanRequest(ScanKind.Folder, [sb.Files], Sandbox.Settings()), new SyncProgress<ScanProgress>(progress.Add), null, default);

        Assert.Equal(ScanState.Completed, summary.State);
        Assert.Equal(5, summary.FilesScanned);
        Assert.Equal(1, summary.ThreatCount);
        Assert.Equal(4, summary.CleanCount);
        Assert.Contains(progress, p => p.CurrentFile is not null);

        var stored = await sb.History.GetSessionAsync(summary.SessionId);
        Assert.Equal(ScanState.Completed, stored!.State);
        var results = await sb.History.GetResultsAsync(summary.SessionId);
        Assert.Equal(5, results.Count);
        var threat = Assert.Single(await sb.Threats.GetBySessionAsync(summary.SessionId));
        Assert.Equal(eicar, threat.FilePath);
        Assert.Equal(64, threat.Sha256!.Length);
    }

    [EngineFact("clamscan")]
    public async Task Unchanged_files_are_served_from_verified_cache_and_changed_files_rescanned()
    {
        await using var sb = new Sandbox();
        var a = sb.Write("a.txt", "alpha");
        sb.Write("b.txt", "beta");
        var orch = sb.Orchestrator(withYara: false);
        var settings = Sandbox.Settings();

        var first = await orch.RunAsync(new ScanRequest(ScanKind.Folder, [sb.Files], settings), null, null, default);
        Assert.Equal(0, first.CachedCount);

        var second = await orch.RunAsync(new ScanRequest(ScanKind.Folder, [sb.Files], settings), null, null, default);
        Assert.Equal(2, second.CachedCount);

        File.WriteAllBytes(a, TestEngines.Eicar); // file changes into a threat
        var third = await orch.RunAsync(new ScanRequest(ScanKind.Folder, [sb.Files], settings), null, null, default);
        Assert.Equal(1, third.CachedCount);
        Assert.Equal(1, third.ThreatCount);
    }

    [EngineFact("clamscan")]
    public async Task Oversized_files_are_unknown_and_excluded_hashes_skipped()
    {
        await using var sb = new Sandbox();
        var big = sb.Write("big.bin", new byte[2 * 1024 * 1024]);
        var eicar = sb.Write("eicar.com", TestEngines.Eicar);
        var eicarSha = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(TestEngines.Eicar));
        var settings = Sandbox.Settings(s =>
        {
            s.MaxFileSizeMb = 1;
            s.ExcludedSha256.Add(eicarSha);
        });

        var summary = await sb.Orchestrator(false).RunAsync(new ScanRequest(ScanKind.Folder, [sb.Files], settings), null, null, default);
        var results = await sb.History.GetResultsAsync(summary.SessionId);
        Assert.Equal(ScanVerdict.Unknown, results.Single(r => r.Path == big).Verdict);
        Assert.Equal(1, summary.SkippedCount);
        Assert.Equal(0, summary.ThreatCount);
        Assert.Contains(results, r => r.Path == eicar);
    }

    [EngineFact("clamscan", "unix", "nonroot")]
    public async Task Unreadable_file_is_error_and_scan_continues()
    {
        await using var sb = new Sandbox();
        var locked = sb.Write("locked.bin", "secret");
        File.SetUnixFileMode(locked, UnixFileMode.None);
        sb.Write("ok.txt", "fine");
        var summary = await sb.Orchestrator(false).RunAsync(new ScanRequest(ScanKind.Folder, [sb.Files], Sandbox.Settings()), null, null, default);
        Assert.Equal(1, summary.ErrorCount);
        Assert.Equal(1, summary.CleanCount);
    }

    [EngineFact("clamscan")]
    public async Task File_deleted_between_discovery_and_scan_is_error()
    {
        await using var sb = new Sandbox();
        var gone = sb.Write("gone.txt", "x");
        File.Delete(gone);
        var results = await sb.Orchestrator(false).ScanFilesAsync([gone, sb.Write("here.txt", "y")], Sandbox.Settings(), ScanKind.File, default);
        Assert.Single(results); // ScanFilesAsync filters missing files up-front
        var direct = await sb.Orchestrator(false).RunAsync(new ScanRequest(ScanKind.File, [gone], Sandbox.Settings()), null, null, default);
        Assert.Equal(0, direct.FilesScanned);
    }

    [EngineFact("clamscan")]
    public async Task Missing_required_engine_never_reports_clean()
    {
        await using var sb = new Sandbox();
        sb.Write("a.txt", "x");
        var noDb = new SilentGuard.Scanner.ClamAv.ClamAvEngine(new SilentGuard.Scanner.ClamAv.ClamAvOptions
        {
            ClamscanPath = TestEngines.Clamscan,
            DatabaseDirectory = Path.Combine(sb.Root, "nodb"),
        }, sb.Runner);
        var orch = new ScanOrchestrator([noDb], new SilentGuard.Infrastructure.Services.Sha256HashService(), sb.Cache, sb.History, sb.Threats);
        var summary = await orch.RunAsync(new ScanRequest(ScanKind.Folder, [sb.Files], Sandbox.Settings()), null, null, default);
        Assert.Equal(0, summary.CleanCount);
        Assert.Equal(1, summary.UnknownCount);
        Assert.Contains("ClamAV", summary.Message, StringComparison.Ordinal);
    }

    [EngineFact("clamscan")]
    public async Task Pause_resume_and_cancel()
    {
        await using var sb = new Sandbox();
        for (var i = 0; i < 300; i++)
        {
            sb.Write($"f{i}.txt", "file " + i);
        }

        var orch = sb.Orchestrator(false);
        var control = new ScanControl();
        control.Pause();
        using var cts = new CancellationTokenSource();
        var run = orch.RunAsync(new ScanRequest(ScanKind.Folder, [sb.Files], Sandbox.Settings(s => s.ResourceLevel = ResourceLevel.Low)), null, control, cts.Token);
        await Task.Delay(1500);
        Assert.False(run.IsCompleted, "scan must wait while paused");
        control.Resume();
        await Task.Delay(300);
        cts.Cancel();
        var summary = await run;
        Assert.True(summary.State is ScanState.Cancelled or ScanState.Completed);
        Assert.Equal(summary.State, (await sb.History.GetSessionAsync(summary.SessionId))!.State);
    }

    private sealed class SyncProgress<T>(Action<T> action) : IProgress<T>
    {
        public void Report(T value) => action(value);
    }
}

public class QuarantineIntegrationTests
{
    [Fact]
    public async Task Quarantine_restore_delete_lifecycle_with_integrity_checks()
    {
        await using var sb = new Sandbox();
        var q = new QuarantineService(sb.Paths.QuarantineDirectory, sb.Paths.QuarantineKeyPath, sb.QuarantineRepo, sb.Audit);
        var original = sb.Write("evil/eicar.com", TestEngines.Eicar);
        var sha = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(TestEngines.Eicar));

        var item = await q.QuarantineAsync(original, "Test.EICAR", sha);
        Assert.False(File.Exists(original));
        var vaultFile = Path.Combine(sb.Paths.QuarantineDirectory, item.VaultFileName);
        Assert.True(File.Exists(vaultFile));
        Assert.Equal(-1, File.ReadAllBytes(vaultFile).AsSpan().IndexOf("EICAR"u8));
        Assert.True(await q.VerifyIntegrityAsync(item.Id));
        Assert.Single(await q.ListAsync());

        // Conflict: a new file now exists at the original path → no silent overwrite.
        File.WriteAllText(original, "new legit content");
        await Assert.ThrowsAsync<RestoreConflictException>(() => q.RestoreAsync(item.Id));
        Assert.Equal("new legit content", File.ReadAllText(original));

        var alt = Path.Combine(sb.Files, "restored", "eicar.com");
        var restored = await q.RestoreAsync(item.Id, overwriteExisting: false, alternatePath: alt);
        Assert.Equal(alt, restored);
        Assert.Equal(TestEngines.Eicar, File.ReadAllBytes(alt));
        Assert.False(File.Exists(vaultFile));
        Assert.Empty(await q.ListAsync());

        var item2 = await q.QuarantineAsync(alt, "Test.EICAR");
        await Assert.ThrowsAsync<QuarantineException>(() => q.DeletePermanentlyAsync(item2.Id, userConfirmed: false));
        await q.DeletePermanentlyAsync(item2.Id, userConfirmed: true);
        Assert.False(File.Exists(Path.Combine(sb.Paths.QuarantineDirectory, item2.VaultFileName)));

        var audit = await sb.Audit.GetRecentAsync();
        Assert.Contains(audit, a => a.Action == "quarantine" && a.Success);
        Assert.Contains(audit, a => a.Action == "restore" && a.Success);
        Assert.Contains(audit, a => a.Action == "delete" && a.Success);
    }

    [Fact]
    public async Task Quarantine_refuses_when_file_changed_since_scan()
    {
        await using var sb = new Sandbox();
        var q = new QuarantineService(sb.Paths.QuarantineDirectory, sb.Paths.QuarantineKeyPath, sb.QuarantineRepo, sb.Audit);
        var f = sb.Write("x.bin", "changed");
        await Assert.ThrowsAsync<QuarantineException>(() => q.QuarantineAsync(f, "T", expectedSha256: new string('0', 64)));
        Assert.True(File.Exists(f), "original must remain when quarantine is refused");
        Assert.Empty(Directory.GetFiles(sb.Paths.QuarantineDirectory));
    }

    [Fact]
    public async Task Corrupted_vault_file_blocks_restore()
    {
        await using var sb = new Sandbox();
        var q = new QuarantineService(sb.Paths.QuarantineDirectory, sb.Paths.QuarantineKeyPath, sb.QuarantineRepo, sb.Audit);
        var f = sb.Write("x.bin", new byte[5000]);
        var item = await q.QuarantineAsync(f, "T");
        var vault = Path.Combine(sb.Paths.QuarantineDirectory, item.VaultFileName);
        var bytes = File.ReadAllBytes(vault);
        bytes[200] ^= 0xFF;
        File.WriteAllBytes(vault, bytes);

        Assert.False(await q.VerifyIntegrityAsync(item.Id));
        await Assert.ThrowsAsync<QuarantineException>(() => q.RestoreAsync(item.Id));
        Assert.False(File.Exists(f));
        Assert.Empty(Directory.GetFiles(sb.Files, "*.sgrestore", SearchOption.AllDirectories));
    }

    [Fact]
    public async Task Vault_directory_is_private_on_unix()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // Windows ACLs are applied via DirectorySecurity; verified manually (see docs/TESTING.md)
        }

        await using var sb = new Sandbox();
        _ = new QuarantineService(sb.Paths.QuarantineDirectory, sb.Paths.QuarantineKeyPath, sb.QuarantineRepo, sb.Audit);
        var mode = File.GetUnixFileMode(sb.Paths.QuarantineDirectory);
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, mode);
    }
}

public class RealTimeIntegrationTests
{
    [EngineFact("clamscan")]
    public async Task New_infected_file_in_watched_folder_is_detected()
    {
        await using var sb = new Sandbox();
        var orch = sb.Orchestrator(false);
        var findings = new ConcurrentBag<FileScanResult>();
        orch.FindingDetected += (_, r) => findings.Add(r);
        await using var monitor = new RealTimeMonitor([sb.Files],
            (files, ct) => orch.ScanFilesAsync(files, Sandbox.Settings(), ScanKind.RealTime, ct),
            new RealTimeOptions { Debounce = TimeSpan.FromMilliseconds(500) });
        monitor.Start();

        var dropped = Path.Combine(sb.Files, "download", "invoice.com");
        Directory.CreateDirectory(Path.GetDirectoryName(dropped)!);
        await Task.Delay(300);
        await File.WriteAllBytesAsync(dropped, TestEngines.Eicar);
        File.WriteAllText(Path.Combine(sb.Files, "download", "ok.txt"), "fine");

        var sw = Stopwatch.StartNew();
        while (findings.IsEmpty && sw.Elapsed < TimeSpan.FromSeconds(20))
        {
            await Task.Delay(100);
        }

        var f = Assert.Single(findings);
        Assert.Equal(dropped, f.Path);
        Assert.Equal(ScanVerdict.Threat, f.Verdict);
        Assert.Single(await sb.Threats.GetRecentAsync());
    }

    [Fact]
    public async Task Behaviour_analyzer_fed_by_watcher_flags_simulated_ransomware_pattern()
    {
        await using var sb = new Sandbox();
        var analyzer = new BehaviorAnalyzer(entropySampler: EntropySampler.SampleFile);
        var alerts = new ConcurrentBag<SilentGuard.Core.Models.BehaviorAlert>();
        analyzer.AlertRaised += (_, a) => alerts.Add(a);
        await using var monitor = new RealTimeMonitor([sb.Files], (_, _) => Task.CompletedTask);
        monitor.Activity += (_, a) => analyzer.Observe(a);
        monitor.Start();
        await Task.Delay(300);

        // Harmless simulation: create text files, overwrite them with random bytes and rename to ".locked",
        // and drop ransom-note named files – exactly the pattern, with no real malware involved.
        for (var d = 0; d < 5; d++)
        {
            var dir = Directory.CreateDirectory(Path.Combine(sb.Files, "docs" + d)).FullName;
            await Task.Delay(100);
            for (var i = 0; i < 5; i++)
            {
                var p = Path.Combine(dir, $"report{i}.txt");
                await File.WriteAllBytesAsync(p, System.Security.Cryptography.RandomNumberGenerator.GetBytes(8192));
                File.Move(p, p + ".locked");
            }

            await File.WriteAllTextAsync(Path.Combine(dir, "HOW_TO_DECRYPT.txt"), "note");
        }

        var sw = Stopwatch.StartNew();
        while (alerts.IsEmpty && sw.Elapsed < TimeSpan.FromSeconds(10))
        {
            await Task.Delay(100);
        }

        await Task.Delay(500);
        // One alert, possibly re-raised when severity escalates (cooldown suppresses repeats at the same level).
        Assert.InRange(alerts.Count, 1, 3);
        var top = alerts.MaxBy(a => a.Score)!;
        Assert.True(top.Indicators.Count >= 2, string.Join(" | ", top.Indicators));
        Assert.True(top.Severity >= SilentGuard.Core.Models.Severity.High);
    }
}

public class ReportTests
{
    [Fact]
    public async Task Csv_and_pdf_reports_are_generated_with_arabic_content()
    {
        await using var sb = new Sandbox();
        var summary = new ScanSummary
        {
            SessionId = 7, Kind = ScanKind.Folder, State = ScanState.Completed, StartedAt = DateTimeOffset.Now.AddMinutes(-2),
            FinishedAt = DateTimeOffset.Now, FilesScanned = 3, CleanCount = 1, ThreatCount = 1, UnknownCount = 1,
        };
        var results = new List<FileScanResult>
        {
            new() { Path = "/x/eicar.com", Verdict = ScanVerdict.Threat, ThreatName = "Test.EICAR", DetectedBy = "ClamAV", Sha256 = new string('a', 64) },
            new() { Path = "=HYPERLINK(\"x\").txt", Verdict = ScanVerdict.Clean },
            new() { Path = "/x/big.zip", Verdict = ScanVerdict.Unknown, Details = "حدود الأرشيف" },
        };
        var report = new ScanReport(summary, results, [new QuarantineItem { OriginalPath = "/x/eicar.com", VaultFileName = "v", Sha256 = "s", ThreatName = "Test.EICAR" }], DateTimeOffset.Now);

        var csv = Path.Combine(sb.Root, "r.csv");
        await CsvReportWriter.WriteAsync(report, csv);
        var bytes = await File.ReadAllBytesAsync(csv);
        Assert.Equal(new byte[] { 0xEF, 0xBB, 0xBF }, bytes[..3]);
        var text = await File.ReadAllTextAsync(csv);
        Assert.Contains("تهديد", text, StringComparison.Ordinal);
        Assert.Contains("\"'=HYPERLINK(\"\"x\"\").txt\"", text, StringComparison.Ordinal); // quoted + neutralised
        Assert.Contains("غير محسوم", text, StringComparison.Ordinal);

        var pdf = Path.Combine(sb.Root, "r.pdf");
        PdfReportWriter.Write(report, pdf);
        var head = File.ReadAllBytes(pdf)[..5];
        Assert.Equal("%PDF-"u8.ToArray(), head);

        var pdftotext = SilentGuard.Infrastructure.AppPaths.FindExecutable("pdftotext");
        if (pdftotext is not null)
        {
            var run = await new SilentGuard.Infrastructure.Services.ProcessRunner().RunAsync(new SilentGuard.Infrastructure.Services.ProcessSpec
            {
                FileName = pdftotext,
                Arguments = [pdf, "-"],
            });
            Assert.Contains("SILENT GUARD", run.StdOut, StringComparison.Ordinal);
            Assert.Contains("Test.EICAR", run.StdOut, StringComparison.Ordinal);
        }
    }
}
