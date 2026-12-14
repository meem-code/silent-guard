// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using SilentGuard.Core.Models;
using SilentGuard.Infrastructure.Services;
using SilentGuard.Scanner.ClamAv;
using SilentGuard.Updates.Models;
using SilentGuard.Updates.Services;
using SilentGuard.Yara;

namespace SilentGuard.UnitTests;

public class ClamAvOutputParserTests
{
    private static readonly HashSet<string> Submitted = ["/data/a.exe", "/data/odd: name.txt", "/data/odd", "/data/z.zip", "/data/missing"];

    [Fact]
    public void Parses_ok_line()
    {
        Assert.True(ClamAvOutputParser.TryMatchLine("/data/a.exe: OK", Submitted, out var p, out var r));
        Assert.Equal("/data/a.exe", p);
        Assert.Equal(ScanVerdict.Clean, r.Verdict);
    }

    [Fact]
    public void Path_containing_colon_space_is_matched_to_the_submitted_path()
    {
        Assert.True(ClamAvOutputParser.TryMatchLine("/data/odd: name.txt: Win.Trojan.Agent-1 FOUND", Submitted, out var p, out var r));
        Assert.Equal("/data/odd: name.txt", p);
        Assert.Equal(ScanVerdict.Threat, r.Verdict);
        Assert.Equal("Win.Trojan.Agent-1", r.ThreatName);
    }

    [Fact]
    public void Unknown_paths_are_ignored()
    {
        Assert.False(ClamAvOutputParser.TryMatchLine("/other/file: OK", Submitted, out _, out _));
        Assert.False(ClamAvOutputParser.TryMatchLine("LibClamAV Warning: something", Submitted, out _, out _));
    }

    [Theory]
    [InlineData("Heuristics.Limits.Exceeded.MaxFileSize", ScanVerdict.Unknown)]
    [InlineData("Heuristics.Encrypted.Zip", ScanVerdict.Unknown)]
    [InlineData("Heuristics.Phishing.Email", ScanVerdict.Suspicious)]
    [InlineData("PUA.Win.Packer.Upx", ScanVerdict.Suspicious)]
    [InlineData("Win.Ransomware.Locky-1", ScanVerdict.Threat)]
    [InlineData("Eicar-Signature", ScanVerdict.Threat)]
    public void Classifies_detection_names(string name, ScanVerdict expected)
    {
        var r = ClamAvOutputParser.ClassifyDetection(name);
        Assert.Equal(expected, r.Verdict);
    }

    [Fact]
    public void Ransomware_gets_critical_severity()
    {
        Assert.Equal(Severity.Critical, ClamAvOutputParser.ClassifyDetection("Win.Ransomware.Locky-1").Severity);
    }

    [Theory]
    [InlineData("/data/missing: No such file or directory")]
    [InlineData("/data/missing: Access denied ERROR")]
    [InlineData("/data/missing: Can't open file or directory ERROR")]
    public void Error_statuses_are_errors(string line)
    {
        Assert.True(ClamAvOutputParser.TryMatchLine(line, Submitted, out _, out var r));
        Assert.Equal(ScanVerdict.Error, r.Verdict);
    }

    [Fact]
    public void Unrecognised_status_is_unknown_never_clean()
    {
        Assert.Equal(ScanVerdict.Unknown, ClamAvOutputParser.ParseStatus("Something new").Verdict);
    }

    [Fact]
    public void Parses_version_with_signature_date()
    {
        var (engine, sig, date) = ClamAvOutputParser.ParseVersion("ClamAV 1.4.1/27480/Mon Dec 14 08:25:01 2026\n");
        Assert.Equal("1.4.1", engine);
        Assert.Equal("27480", sig);
        Assert.Equal(new DateTimeOffset(2026, 12, 14, 8, 25, 1, TimeSpan.Zero), date);
    }

    [Fact]
    public void Parses_version_without_database()
    {
        var (engine, sig, date) = ClamAvOutputParser.ParseVersion("ClamAV 1.5.5\n");
        Assert.Equal("1.5.5", engine);
        Assert.Null(sig);
        Assert.Null(date);
    }

    [Fact]
    public void Command_line_chunking_respects_limit_and_keeps_all_paths()
    {
        var paths = Enumerable.Range(0, 1000).Select(i => "/data/" + new string('x', 50) + i).ToList();
        var chunks = ClamAvEngine.ChunkByCommandLine(paths, 2000).ToList();
        Assert.True(chunks.Count > 1);
        Assert.All(chunks, c => Assert.True(c.Sum(p => p.Length + 3) <= 2000));
        Assert.Equal(paths, chunks.SelectMany(c => c));
    }
}

public class YaraXParserTests
{
    [Fact]
    public void Parses_match_with_meta_verdict_and_severity()
    {
        const string line = """{"path":"/x/a.txt","rules":[{"identifier":"Low","meta":[["severity","low"]]},{"identifier":"SG_Test_EICAR","meta":[["verdict","threat"],["severity","medium"],["description","EICAR"]]}]}""";
        Assert.True(YaraXEngine.TryParseMatch(line, out var path, out var r));
        Assert.Equal("/x/a.txt", path);
        Assert.Equal(ScanVerdict.Threat, r.Verdict);
        Assert.Equal("YARA.SG_Test_EICAR", r.ThreatName);
        Assert.Equal(Severity.Medium, r.Severity);
    }

    [Fact]
    public void Rule_without_verdict_meta_is_suspicious()
    {
        Assert.True(YaraXEngine.TryParseMatch("""{"path":"/x/b","rules":[{"identifier":"R"}]}""", out _, out var r));
        Assert.Equal(ScanVerdict.Suspicious, r.Verdict);
    }

    [Theory]
    [InlineData("")]
    [InlineData("warning: slow pattern")]
    [InlineData("{not json")]
    [InlineData("""{"path":"/x","rules":[]}""")]
    public void Non_match_lines_are_ignored(string line)
    {
        Assert.False(YaraXEngine.TryParseMatch(line, out _, out _));
    }
}

public class ClamAvUpdaterInterpretTests
{
    [Fact]
    public void Exit_zero_is_updated()
    {
        var r = ClamAvUpdater.Interpret(new ProcessResult(0, "daily.cld updated (version: 27500, sigs: 1)", "", false, false));
        Assert.Equal(UpdateOutcome.Updated, r.Outcome);
        Assert.Equal("daily 27500", r.Version);
    }

    [Fact]
    public void Exit_one_is_up_to_date()
    {
        Assert.Equal(UpdateOutcome.UpToDate, ClamAvUpdater.Interpret(new ProcessResult(1, "daily.cld database is up-to-date (version: 27499)", "", false, false)).Outcome);
    }

    [Fact]
    public void Network_failure_is_offline_and_keeps_previous_rules()
    {
        var r = ClamAvUpdater.Interpret(new ProcessResult(52, "", "ERROR: Can't connect to port 443 of host database.clamav.net", false, false));
        Assert.Equal(UpdateOutcome.Offline, r.Outcome);
        Assert.False(r.Success);
    }

    [Fact]
    public void Timeout_is_failure()
    {
        Assert.Equal(UpdateOutcome.Failed, ClamAvUpdater.Interpret(new ProcessResult(-1, "", "", true, false)).Outcome);
    }
}
