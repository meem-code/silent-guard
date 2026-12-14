// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SilentGuard.Core.Interfaces;
using SilentGuard.Core.Models;
using SilentGuard.Infrastructure.Services;
using SilentGuard.IntegrationTests;
using SilentGuard.Quarantine;
using SilentGuard.Scanner.ClamAv;
using SilentGuard.Updates.Models;
using SilentGuard.Updates.Services;

namespace SilentGuard.SecurityTests;

/// <summary>Verifies the mandatory security requirements (section 8 of the specification).</summary>
public class CommandInjectionTests
{
    [Fact]
    public async Task Process_runner_refuses_relative_or_missing_executables()
    {
        var runner = new ProcessRunner();
        await Assert.ThrowsAsync<ArgumentException>(() => runner.RunAsync(new ProcessSpec { FileName = "clamscan" }));
        await Assert.ThrowsAsync<FileNotFoundException>(() => runner.RunAsync(new ProcessSpec { FileName = Path.Combine(Path.GetTempPath(), "nope-" + Guid.NewGuid()) }));
    }

    [EngineFact("unix")]
    public async Task Shell_metacharacters_in_file_names_are_passed_literally()
    {
        await using var sb = new Sandbox();
        var canary = Path.Combine(sb.Root, "PWNED");
        // A file name crafted to inject a command if it were ever passed through a shell.
        var evil = sb.Write($"a; touch {canary}; $(touch {canary}) `touch {canary}` & echo x.txt", "data");
        var echo = Path.Combine(sb.Root, "argv-echo");
        File.WriteAllText(echo, "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done\n");
        File.SetUnixFileMode(echo, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

        var result = await sb.Runner.RunAsync(new ProcessSpec { FileName = echo, Arguments = ["--opt", evil] });
        var lines = result.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(["--opt", evil], lines);
        Assert.False(File.Exists(canary));
    }

    [EngineFact("clamscan")]
    public async Task Engine_rejects_relative_paths_so_names_cannot_become_options()
    {
        await using var sb = new Sandbox();
        await Assert.ThrowsAsync<ArgumentException>(() =>
            sb.ClamAv().ScanBatchAsync(["--remove=yes"], new EngineScanOptions(), null, default));
    }

    [EngineFact("clamscan")]
    public async Task File_named_like_an_option_is_scanned_not_interpreted()
    {
        await using var sb = new Sandbox();
        var file = sb.Write("--remove=yes", TestEngines.Eicar);
        var r = await sb.ClamAv().ScanBatchAsync([file], new EngineScanOptions(), null, default);
        Assert.Equal(ScanVerdict.Threat, r[file].Verdict);
        Assert.True(File.Exists(file), "the scanner must never delete files itself");
    }

    [Fact]
    public async Task Clamd_client_only_talks_to_loopback()
    {
        var c = new ClamdClient("10.0.0.5", 3310);
        await Assert.ThrowsAsync<InvalidOperationException>(() => c.VersionAsync());
        await Assert.ThrowsAsync<ArgumentException>(() => new ClamdClient().ScanFileAsync("relative.txt", TimeSpan.FromSeconds(1)));
        await Assert.ThrowsAsync<ArgumentException>(() => new ClamdClient().ScanFileAsync("/tmp/a\0zINSTREAM", TimeSpan.FromSeconds(1)));
    }
}

public class ScannedFilesAreNeverExecutedOrDeleted
{
    [EngineFact("clamscan", "unix")]
    public async Task Executable_script_is_scanned_without_running()
    {
        await using var sb = new Sandbox();
        var marker = Path.Combine(sb.Root, "executed");
        var script = sb.Write("run-me.sh", $"#!/bin/sh\ntouch {marker}\n");
        File.SetUnixFileMode(script, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var summary = await sb.Orchestrator().RunAsync(new SilentGuard.Scanner.Services.ScanRequest(ScanKind.Folder, [sb.Files], Sandbox.Settings()), null, null, default);
        Assert.Equal(1, summary.FilesScanned);
        Assert.False(File.Exists(marker));
    }

    [EngineFact("clamscan")]
    public async Task Detected_and_suspicious_files_remain_in_place_after_scan()
    {
        await using var sb = new Sandbox();
        var eicar = sb.Write("eicar.com", TestEngines.Eicar);
        var note = sb.Write("note.txt", "all your files are encrypted. pay bitcoin for the decryption key");
        await sb.Orchestrator().RunAsync(new SilentGuard.Scanner.Services.ScanRequest(ScanKind.Folder, [sb.Files], Sandbox.Settings()), null, null, default);
        Assert.True(File.Exists(eicar));
        Assert.True(File.Exists(note));
    }
}

public class QuarantineSecurityTests
{
    [Fact]
    public async Task Vault_content_is_encrypted_and_has_no_executable_extension()
    {
        await using var sb = new Sandbox();
        var q = new QuarantineService(sb.Paths.QuarantineDirectory, sb.Paths.QuarantineKeyPath, sb.QuarantineRepo, sb.Audit);
        var pe = new byte[4096];
        "MZ"u8.CopyTo(pe);
        Encoding.ASCII.GetBytes("This program cannot be run in DOS mode").CopyTo(pe, 78);
        var file = sb.Write("tool.exe", pe);
        var item = await q.QuarantineAsync(file, "Test");
        var vault = Path.Combine(sb.Paths.QuarantineDirectory, item.VaultFileName);
        Assert.EndsWith(".sgq", vault, StringComparison.Ordinal);
        var bytes = File.ReadAllBytes(vault);
        Assert.NotEqual((byte)'M', bytes[0]);
        Assert.Equal(-1, bytes.AsSpan().IndexOf("cannot be run"u8));
    }

    [Fact]
    public async Task Cannot_quarantine_into_or_restore_into_the_vault()
    {
        await using var sb = new Sandbox();
        var q = new QuarantineService(sb.Paths.QuarantineDirectory, sb.Paths.QuarantineKeyPath, sb.QuarantineRepo, sb.Audit);
        var inside = Path.Combine(sb.Paths.QuarantineDirectory, "x.bin");
        File.WriteAllText(inside, "x");
        await Assert.ThrowsAsync<QuarantineException>(() => q.QuarantineAsync(inside, "T"));

        var item = await q.QuarantineAsync(sb.Write("y.bin", "y"), "T");
        await Assert.ThrowsAsync<QuarantineException>(() => q.RestoreAsync(item.Id, alternatePath: Path.Combine(sb.Paths.QuarantineDirectory, "y.bin")));
    }

    [Fact]
    public async Task Tampered_database_vault_name_cannot_escape_vault()
    {
        await using var sb = new Sandbox();
        var q = new QuarantineService(sb.Paths.QuarantineDirectory, sb.Paths.QuarantineKeyPath, sb.QuarantineRepo, sb.Audit);
        var id = await sb.QuarantineRepo.AddAsync(new QuarantineItem
        {
            OriginalPath = Path.Combine(sb.Files, "z"),
            VaultFileName = "../../../../etc/passwd",
            Sha256 = new string('0', 64),
        });
        await Assert.ThrowsAnyAsync<Exception>(() => q.DeletePermanentlyAsync(id, true));
        await Assert.ThrowsAnyAsync<Exception>(() => q.RestoreAsync(id));
    }

    [Fact]
    public async Task Relative_and_device_paths_are_rejected()
    {
        await using var sb = new Sandbox();
        var q = new QuarantineService(sb.Paths.QuarantineDirectory, sb.Paths.QuarantineKeyPath, sb.QuarantineRepo, sb.Audit);
        await Assert.ThrowsAsync<ArgumentException>(() => q.QuarantineAsync("relative/file.exe", "T"));
        await Assert.ThrowsAsync<ArgumentException>(() => q.QuarantineAsync(@"\\.\PhysicalDrive0", "T"));
    }

    [Fact]
    public async Task Quarantine_key_file_is_private_on_unix()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // protected with DPAPI on Windows
        }

        await using var sb = new Sandbox();
        var q = new QuarantineService(sb.Paths.QuarantineDirectory, sb.Paths.QuarantineKeyPath, sb.QuarantineRepo, sb.Audit);
        await q.QuarantineAsync(sb.Write("k.bin", "k"), "T");
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(sb.Paths.QuarantineKeyPath));
    }

    [Fact]
    public async Task Failed_operations_are_audited()
    {
        await using var sb = new Sandbox();
        var q = new QuarantineService(sb.Paths.QuarantineDirectory, sb.Paths.QuarantineKeyPath, sb.QuarantineRepo, sb.Audit);
        await Assert.ThrowsAsync<QuarantineException>(() => q.QuarantineAsync(sb.Write("m.bin", "m"), "T", new string('f', 64)));
        Assert.Contains(await sb.Audit.GetRecentAsync(), a => a.Action == "quarantine" && !a.Success);
    }
}

public class UpdateSecurityTests
{
    private static YaraRulesUpdater Make(Sandbox sb, FakeRulesServer server, string key, string url = "https://rules.example.invalid/") =>
        new(new YaraUpdaterOptions
        {
            BaseUrl = url,
            PublicKey = key,
            ActiveDirectory = sb.Paths.ActiveRulesDirectory,
            StagingDirectory = sb.Paths.RulesStagingDirectory,
            BackupDirectory = sb.Paths.RulesBackupDirectory,
        }, new HttpClient(server), (_, _) => Task.FromResult<string?>(null));

    private const string Rule = "rule a { condition: false }";

    [Fact]
    public async Task Plain_http_source_is_rejected()
    {
        await using var sb = new Sandbox();
        var (server, key, _) = FakeRulesServer.Create("1", new Dictionary<string, string> { ["a.yar"] = Rule });
        var r = await Make(sb, server, key, "http://rules.example.invalid/").UpdateAsync();
        Assert.Equal(UpdateOutcome.Rejected, r.Outcome);
    }

    [Fact]
    public async Task Package_signed_with_another_key_is_rejected()
    {
        await using var sb = new Sandbox();
        var (server, _, _) = FakeRulesServer.Create("1", new Dictionary<string, string> { ["a.yar"] = Rule });
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var r = await Make(sb, server, Convert.ToBase64String(other.ExportSubjectPublicKeyInfo())).UpdateAsync();
        Assert.Equal(UpdateOutcome.Rejected, r.Outcome);
        Assert.False(Directory.Exists(sb.Paths.ActiveRulesDirectory));
    }

    [Fact]
    public async Task Modified_manifest_breaks_signature()
    {
        await using var sb = new Sandbox();
        var (server, key, _) = FakeRulesServer.Create("1", new Dictionary<string, string> { ["a.yar"] = Rule });
        server.Files["manifest.json"] = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(server.Files["manifest.json"]).Replace("\"1\"", "\"9\"", StringComparison.Ordinal));
        Assert.Equal(UpdateOutcome.Rejected, (await Make(sb, server, key).UpdateAsync()).Outcome);
    }

    [Fact]
    public async Task Swapped_package_fails_hash_check()
    {
        await using var sb = new Sandbox();
        var (server, key, _) = FakeRulesServer.Create("1", new Dictionary<string, string> { ["a.yar"] = Rule });
        var pkg = server.Files.Keys.Single(k => k.EndsWith(".zip", StringComparison.Ordinal));
        server.Files[pkg] = MakeZip(("a.yar", "rule evil { condition: true }"));
        Assert.Equal(UpdateOutcome.Rejected, (await Make(sb, server, key).UpdateAsync()).Outcome);
    }

    [Theory]
    [InlineData("../escape.yar")]
    [InlineData("../../Windows/System32/evil.yar")]
    public async Task Zip_slip_entries_are_rejected_even_when_signed(string entry)
    {
        await using var sb = new Sandbox();
        var manifest = new RulesManifest
        {
            Version = "2", Package = "p.zip", Sha256 = "unused",
            Files = [new RulesManifestFile(entry, Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Rule))))],
        };
        var updater = Make(sb, new FakeRulesServer(), "unused");
        var r = await updater.InstallPackageAsync(manifest, MakeZip((entry, Rule)));
        Assert.Equal(UpdateOutcome.Rejected, r.Outcome);
        Assert.False(File.Exists(Path.GetFullPath(Path.Combine(sb.Paths.RulesStagingDirectory, entry))));
    }

    [Theory]
    [InlineData("payload.exe")]
    [InlineData("helper.dll")]
    [InlineData("install.ps1")]
    [InlineData("run.bat")]
    public async Task Executable_files_in_packages_are_rejected(string name)
    {
        await using var sb = new Sandbox();
        var manifest = new RulesManifest
        {
            Version = "2", Package = "p.zip", Sha256 = "unused",
            Files = [new RulesManifestFile(name, Convert.ToHexStringLower(SHA256.HashData("MZ"u8)))],
        };
        var r = await Make(sb, new FakeRulesServer(), "unused").InstallPackageAsync(manifest, MakeZip((name, "MZ")));
        Assert.Equal(UpdateOutcome.Rejected, r.Outcome);
    }

    [Fact]
    public async Task Unlisted_files_are_rejected()
    {
        await using var sb = new Sandbox();
        var manifest = new RulesManifest
        {
            Version = "2", Package = "p.zip", Sha256 = "unused",
            Files = [new RulesManifestFile("a.yar", Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Rule))))],
        };
        var r = await Make(sb, new FakeRulesServer(), "unused").InstallPackageAsync(manifest, MakeZip(("a.yar", Rule), ("extra.yar", Rule)));
        Assert.Equal(UpdateOutcome.Rejected, r.Outcome);
    }

    [Fact]
    public async Task Package_name_with_path_is_rejected()
    {
        await using var sb = new Sandbox();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var manifest = JsonSerializer.SerializeToUtf8Bytes(new RulesManifest { Version = "3", Package = "../../evil.zip", Sha256 = "x" });
        var server = new FakeRulesServer();
        server.Files["manifest.json"] = manifest;
        server.Files["manifest.json.sig"] = Encoding.ASCII.GetBytes(Convert.ToBase64String(key.SignData(manifest, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
        var r = await Make(sb, server, Convert.ToBase64String(key.ExportSubjectPublicKeyInfo())).UpdateAsync();
        Assert.Equal(UpdateOutcome.Rejected, r.Outcome);
    }

    private static byte[] MakeZip(params (string Name, string Content)[] entries)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, content) in entries)
            {
                using var w = new StreamWriter(zip.CreateEntry(name).Open());
                w.Write(content);
            }
        }

        return ms.ToArray();
    }
}

public class PrivacyTests
{
    [Fact]
    public void Cloud_hash_sharing_is_off_by_default()
    {
        Assert.False(new AppSettings().CloudHashLookupConsent);
    }

    [Fact]
    public void Scanner_assemblies_contain_no_upload_code_paths()
    {
        // The scanning/quarantine assemblies must not reference HttpClient at all: files are never uploaded.
        foreach (var asm in new[] { typeof(ClamAvEngine).Assembly, typeof(QuarantineService).Assembly, typeof(SilentGuard.Yara.YaraXEngine).Assembly })
        {
            Assert.DoesNotContain(asm.GetReferencedAssemblies(), a => a.Name == "System.Net.Http");
        }
    }
}
