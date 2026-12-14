// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using SilentGuard.Core.Models;
using SilentGuard.Core.Utilities;
using SilentGuard.Infrastructure.Reporting;
using SilentGuard.Infrastructure.Services;

namespace SilentGuard.UnitTests;

public class VerdictAggregatorTests
{
    private static readonly string[] Required = ["ClamAV"];

    [Fact]
    public void Clean_requires_all_required_engines_clean()
    {
        var (v, _) = VerdictAggregator.Aggregate([EngineResult.Clean("ClamAV"), EngineResult.Clean("YARA-X")], Required);
        Assert.Equal(ScanVerdict.Clean, v);
    }

    [Fact]
    public void Missing_required_engine_is_unknown_not_clean()
    {
        var (v, _) = VerdictAggregator.Aggregate([EngineResult.Clean("YARA-X")], Required);
        Assert.Equal(ScanVerdict.Unknown, v);
    }

    [Fact]
    public void Empty_results_are_unknown()
    {
        Assert.Equal(ScanVerdict.Unknown, VerdictAggregator.Aggregate([], Required).Verdict);
    }

    [Fact]
    public void Error_is_never_converted_to_clean()
    {
        var (v, d) = VerdictAggregator.Aggregate([EngineResult.Error("ClamAV", "timeout"), EngineResult.Clean("YARA-X")], Required);
        Assert.Equal(ScanVerdict.Error, v);
        Assert.Equal("timeout", d!.Details);
    }

    [Fact]
    public void Unknown_is_never_converted_to_clean()
    {
        var (v, _) = VerdictAggregator.Aggregate([EngineResult.Clean("ClamAV"), EngineResult.Unknown("YARA-X", "x")], Required);
        Assert.Equal(ScanVerdict.Unknown, v);
    }

    [Fact]
    public void Threat_wins_over_everything()
    {
        var threat = new EngineResult("ClamAV", ScanVerdict.Threat, "Win.Trojan.X", Severity: Severity.High);
        var (v, d) = VerdictAggregator.Aggregate([new EngineResult("YARA-X", ScanVerdict.Suspicious, "y"), EngineResult.Error("Z", "e"), threat], Required);
        Assert.Equal(ScanVerdict.Threat, v);
        Assert.Same(threat, d);
    }

    [Fact]
    public void Suspicious_beats_error_and_clean()
    {
        var (v, _) = VerdictAggregator.Aggregate([EngineResult.Clean("ClamAV"), new EngineResult("YARA-X", ScanVerdict.Suspicious, "y")], Required);
        Assert.Equal(ScanVerdict.Suspicious, v);
    }
}

public class PathValidatorTests
{
    private static string Root => OperatingSystem.IsWindows() ? @"C:\data" : "/data";

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("relative/path.txt")]
    [InlineData("..\\..\\windows")]
    public void Rejects_invalid_or_relative_paths(string path)
    {
        Assert.Throws<ArgumentException>(() => PathValidator.NormalizeUserPath(path));
    }

    [Fact]
    public void Rejects_nul_and_device_paths()
    {
        Assert.Throws<ArgumentException>(() => PathValidator.NormalizeUserPath(Root + "/a\0b"));
        Assert.Throws<ArgumentException>(() => PathValidator.NormalizeUserPath(@"\\.\PhysicalDrive0"));
    }

    [Fact]
    public void Normalizes_dot_segments()
    {
        var p = PathValidator.NormalizeUserPath(Path.Combine(Root, "a", "..", "b", "file.txt"));
        Assert.Equal(Path.Combine(Root, "b", "file.txt"), p);
    }

    [Theory]
    [InlineData("../evil.yar")]
    [InlineData("a/../../evil.yar")]
    [InlineData("/etc/passwd")]
    public void SafeCombine_blocks_traversal(string relative)
    {
        Assert.Throws<UnauthorizedAccessException>(() => PathValidator.SafeCombine(Root, relative));
    }

    [Fact]
    public void SafeCombine_allows_nested_children()
    {
        Assert.Equal(Path.Combine(Root, "sub", "x.yar"), PathValidator.SafeCombine(Root, "sub/x.yar"));
    }

    [Fact]
    public void IsWithin_does_not_match_sibling_prefix()
    {
        Assert.False(PathValidator.IsWithin(Path.Combine(Root, "vault"), Path.Combine(Root, "vault2", "x")));
        Assert.True(PathValidator.IsWithin(Path.Combine(Root, "vault"), Path.Combine(Root, "vault", "x")));
    }
}

public class ExclusionMatcherTests
{
    [Fact]
    public void Matches_folder_extension_and_hash()
    {
        var root = Path.GetTempPath();
        var excluded = Path.Combine(root, "excluded");
        var m = new ExclusionMatcher([excluded], ["log", ".tmp2"], ["ABCDEF"]);
        Assert.True(m.IsPathExcluded(Path.Combine(excluded, "a.exe")));
        Assert.True(m.IsPathExcluded(excluded));
        Assert.False(m.IsPathExcluded(excluded + "2" + Path.DirectorySeparatorChar + "a.exe"));
        Assert.True(m.IsPathExcluded(Path.Combine(root, "x.LOG")));
        Assert.True(m.IsPathExcluded(Path.Combine(root, "x.tmp2")));
        Assert.False(m.IsPathExcluded(Path.Combine(root, "x.exe")));
        Assert.True(m.IsHashExcluded("abcdef"));
        Assert.False(m.IsHashExcluded(null));
    }

    [Fact]
    public void Invalid_folder_entries_are_ignored()
    {
        var m = new ExclusionMatcher(["relative\\folder", ""], [], []);
        Assert.False(m.IsPathExcluded(Path.Combine(Path.GetTempPath(), "relative", "folder", "a")));
    }
}

public class ScheduleCalculatorTests
{
    [Fact]
    public void Disabled_returns_null()
    {
        Assert.Null(ScheduleCalculator.NextRun(new AppSettings(), DateTimeOffset.Now, null));
    }

    [Fact]
    public void Daily_schedule_is_today_when_not_run_yet()
    {
        var s = new AppSettings { ScheduledScanEnabled = true, ScheduledScanTime = new TimeSpan(10, 0, 0) };
        var now = new DateTimeOffset(2026, 12, 14, 9, 0, 0, TimeZoneInfo.Local.GetUtcOffset(new DateTime(2026, 12, 14)));
        var next = ScheduleCalculator.NextRun(s, now, null)!.Value;
        Assert.Equal(new DateTime(2026, 12, 14, 10, 0, 0), next.LocalDateTime);
    }

    [Fact]
    public void Missed_run_is_due_immediately_and_not_repeated_same_day()
    {
        var s = new AppSettings { ScheduledScanEnabled = true, ScheduledScanTime = new TimeSpan(8, 0, 0) };
        var offset = TimeZoneInfo.Local.GetUtcOffset(new DateTime(2026, 12, 14));
        var now = new DateTimeOffset(2026, 12, 14, 15, 0, 0, offset);
        Assert.True(ScheduleCalculator.NextRun(s, now, null) <= now);
        var next = ScheduleCalculator.NextRun(s, now, now)!.Value;
        Assert.Equal(new DateTime(2026, 12, 15, 8, 0, 0), next.LocalDateTime);
    }

    [Fact]
    public void Weekly_schedule_picks_requested_day()
    {
        var s = new AppSettings { ScheduledScanEnabled = true, ScheduledScanDay = DayOfWeek.Friday, ScheduledScanTime = new TimeSpan(20, 30, 0) };
        var now = new DateTimeOffset(2026, 12, 14, 9, 0, 0, TimeZoneInfo.Local.GetUtcOffset(new DateTime(2026, 12, 14))); // Monday
        var next = ScheduleCalculator.NextRun(s, now, null)!.Value;
        Assert.Equal(DayOfWeek.Friday, next.LocalDateTime.DayOfWeek);
        Assert.Equal(new TimeSpan(20, 30, 0), next.LocalDateTime.TimeOfDay);
    }
}

public class CsvEscapeTests
{
    [Theory]
    [InlineData("plain", "plain")]
    [InlineData("a,b", "\"a,b\"")]
    [InlineData("say \"hi\"", "\"say \"\"hi\"\"\"")]
    [InlineData("=cmd|' /C calc'!A0", "'=cmd|' /C calc'!A0")]
    [InlineData("+1", "'+1")]
    [InlineData("@SUM(A1)", "'@SUM(A1)")]
    public void Escapes_and_neutralises_formulas(string input, string expected)
    {
        Assert.Equal(expected, CsvReportWriter.Escape(input));
    }
}

public class HashServiceTests
{
    [Fact]
    public async Task Computes_known_sha256()
    {
        var file = Path.GetTempFileName();
        await File.WriteAllTextAsync(file, "abc");
        try
        {
            var svc = new Sha256HashService();
            Assert.Equal("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", await svc.ComputeSha256Async(file));
            Assert.Equal("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", svc.ComputeSha256("abc"u8));
        }
        finally
        {
            File.Delete(file);
        }
    }
}
