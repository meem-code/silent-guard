// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using SilentGuard.Core.Interfaces;
using SilentGuard.Core.Models;
using SilentGuard.Monitoring.Models;
using SilentGuard.Monitoring.Services;

namespace SilentGuard.UnitTests;

public class BehaviorAnalyzerTests
{
    private sealed class FakeClock : IClock
    {
        public DateTimeOffset UtcNow { get; set; } = new(2026, 12, 14, 12, 0, 0, TimeSpan.Zero);
    }

    private static readonly string Root = OperatingSystem.IsWindows() ? @"C:\Users\u\Documents" : "/home/u/Documents";

    private static FileActivity Rename(FakeClock c, int i, string newExt, int? pid = 1234, string? name = "evil.exe") =>
        new(c.UtcNow, FileActivityKind.Renamed, Path.Combine(Root, "d" + (i % 6), $"f{i}.docx{newExt}"), Path.Combine(Root, "d" + (i % 6), $"f{i}.docx"), pid, name);

    [Fact]
    public void Single_indicator_does_not_raise_alert()
    {
        var clock = new FakeClock();
        var a = new BehaviorAnalyzer(clock: clock, entropySampler: _ => null);
        BehaviorAlert? alert = null;
        // Many renames to a neutral new extension: one indicator only.
        for (var i = 0; i < 30; i++)
        {
            alert ??= a.Observe(Rename(clock, i, ".bak"));
        }

        Assert.Null(alert);
    }

    [Fact]
    public void Mass_rename_to_ransom_extension_with_notes_raises_high_alert()
    {
        var clock = new FakeClock();
        var a = new BehaviorAnalyzer(clock: clock, entropySampler: _ => null);
        BehaviorAlert? alert = null;
        for (var i = 0; i < 20; i++)
        {
            alert = a.Observe(Rename(clock, i, ".locked")) ?? alert;
        }

        for (var d = 0; d < 3; d++)
        {
            alert = a.Observe(new FileActivity(clock.UtcNow, FileActivityKind.Created, Path.Combine(Root, "d" + d, "HOW_TO_DECRYPT.txt"), null, 1234, "evil.exe")) ?? alert;
        }

        Assert.NotNull(alert);
        Assert.True(alert!.Indicators.Count >= 2);
        Assert.True(alert.Severity >= Severity.High);
        Assert.Equal(1234, alert.ProcessId);
    }

    [Fact]
    public void Events_outside_window_are_forgotten()
    {
        var clock = new FakeClock();
        var a = new BehaviorAnalyzer(clock: clock, entropySampler: _ => null);
        for (var i = 0; i < 10; i++)
        {
            a.Observe(Rename(clock, i, ".locked"));
        }

        clock.UtcNow += TimeSpan.FromMinutes(5);
        BehaviorAlert? alert = null;
        for (var i = 10; i < 16; i++)
        {
            alert ??= a.Observe(Rename(clock, i, ".locked"));
        }

        Assert.Null(alert);
    }

    [Fact]
    public void High_entropy_rewrites_of_text_files_count_as_indicator()
    {
        var clock = new FakeClock();
        var a = new BehaviorAnalyzer(clock: clock, entropySampler: _ => 7.99);
        BehaviorAlert? alert = null;
        for (var i = 0; i < 70; i++)
        {
            var path = Path.Combine(Root, "d" + (i % 5), $"notes{i}.txt");
            alert = a.Observe(new FileActivity(clock.UtcNow, FileActivityKind.Changed, path, null, 77, "x.exe")) ?? alert;
        }

        Assert.NotNull(alert);
        Assert.Contains(alert!.Indicators, s => s.Contains("عشوائي", StringComparison.Ordinal));
    }

    [Fact]
    public void Trusted_process_score_is_reduced()
    {
        var clock = new FakeClock();
        var a = new BehaviorAnalyzer(clock: clock, entropySampler: _ => 7.99);
        BehaviorAlert? alert = null;
        for (var i = 0; i < 70; i++)
        {
            var path = Path.Combine(Root, "d" + (i % 5), $"notes{i}.txt");
            alert ??= a.Observe(new FileActivity(clock.UtcNow, FileActivityKind.Changed, path, null, 88, "OneDrive.exe"));
        }

        Assert.Null(alert);
    }

    [Fact]
    public void Noisy_paths_are_ignored()
    {
        var a = new BehaviorAnalyzer(entropySampler: _ => 8);
        var noisy = OperatingSystem.IsWindows() ? @"C:\src\proj\node_modules\x.js" : "/src/proj/node_modules/x.js";
        Assert.Null(a.Observe(new FileActivity(DateTimeOffset.UtcNow, FileActivityKind.Changed, noisy)));
    }

    [Fact]
    public void Cooldown_prevents_alert_storm()
    {
        var clock = new FakeClock();
        var a = new BehaviorAnalyzer(clock: clock, entropySampler: _ => null);
        var count = 0;
        a.AlertRaised += (_, _) => count++;
        for (var i = 0; i < 200; i++)
        {
            a.Observe(Rename(clock, i, ".locked"));
            if (i % 10 == 0)
            {
                a.Observe(new FileActivity(clock.UtcNow, FileActivityKind.Created, Path.Combine(Root, "d" + (i % 6), "README_DECRYPT.html"), null, 1234, "evil.exe"));
            }
        }

        Assert.InRange(count, 1, 3); // escalation may re-raise once at a higher severity, never per event
    }

    [Fact]
    public void Office_spawning_powershell_is_flagged()
    {
        var a = new BehaviorAnalyzer();
        var alert = a.ObserveProcessStart(new ProcessStartEvent(DateTimeOffset.UtcNow, 10, 5,
            @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell -nop", "WINWORD.EXE"));
        Assert.NotNull(alert);
        Assert.Equal("powershell.exe", alert!.ProcessName);
    }

    [Fact]
    public void Shadow_copy_deletion_is_flagged()
    {
        var a = new BehaviorAnalyzer();
        var alert = a.ObserveProcessStart(new ProcessStartEvent(DateTimeOffset.UtcNow, 11, 5,
            @"C:\Windows\System32\vssadmin.exe", "vssadmin.exe Delete Shadows /All /Quiet", "cmd.exe"));
        Assert.NotNull(alert);
        Assert.True(alert!.Severity >= Severity.Medium);
    }

    [Fact]
    public void Ordinary_process_start_is_not_flagged()
    {
        var a = new BehaviorAnalyzer();
        Assert.Null(a.ObserveProcessStart(new ProcessStartEvent(DateTimeOffset.UtcNow, 12, 5,
            @"C:\Program Files\App\app.exe", "app.exe --help", "explorer.exe")));
        Assert.Null(a.ObserveProcessStart(new ProcessStartEvent(DateTimeOffset.UtcNow, 13, 5,
            @"C:\Users\u\Downloads\setup.exe", "setup.exe", "explorer.exe")));
    }

    [Fact]
    public void Startup_entry_pointing_to_temp_is_medium()
    {
        var a = new BehaviorAnalyzer();
        var alert = a.ObserveStartupChange(new StartupChange(DateTimeOffset.UtcNow, "HKCU\\Run", "updater", @"C:\Users\u\AppData\Local\Temp\x.exe", true));
        Assert.Equal(Severity.Medium, alert!.Severity);
    }

    [Theory]
    [InlineData("HOW_TO_DECRYPT.txt", true)]
    [InlineData("!README!.html", true)]
    [InlineData("readme.md", false)]
    [InlineData("report.docx", false)]
    public void Ransom_note_names(string name, bool expected) =>
        Assert.Equal(expected, BehaviorAnalyzer.IsRansomNoteName(name));

    [Fact]
    public void Entropy_of_uniform_and_constant_data()
    {
        var uniform = Enumerable.Range(0, 256 * 64).Select(i => (byte)i).ToArray();
        Assert.Equal(8.0, EntropySampler.Shannon(uniform), 3);
        Assert.Equal(0.0, EntropySampler.Shannon(new byte[1000]), 3);
    }
}
