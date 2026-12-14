// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.IO.Compression;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SilentGuard.Core.Utilities;
using SilentGuard.Updates.Models;

namespace SilentGuard.Updates.Services;

public sealed record YaraUpdaterOptions
{
    /// <summary>HTTPS base URL that serves manifest.json, manifest.json.sig and the package.</summary>
    public string? BaseUrl { get; init; }

    /// <summary>Pinned ECDSA P-256 public key (base64 SubjectPublicKeyInfo).</summary>
    public string? PublicKey { get; init; }

    public required string ActiveDirectory { get; init; }
    public required string StagingDirectory { get; init; }
    public required string BackupDirectory { get; init; }

    public long MaxPackageBytes { get; init; } = 50L * 1024 * 1024;
    public long MaxExtractedBytes { get; init; } = 100L * 1024 * 1024;
    public int MaxEntries { get; init; } = 5000;
}

/// <summary>
/// Downloads and installs YARA rule packages safely:
/// HTTPS only → manifest signature (pinned ECDSA key) → package SHA-256 → safe extraction (no traversal,
/// rule/text files only, every file listed and hash-checked) → compile validation → atomic swap with backup →
/// automatic rollback on any failure. Executables are never downloaded or extracted.
/// </summary>
public sealed class YaraRulesUpdater
{
    public const string Component = "YARA-X";
    private const string VersionFile = "VERSION";
    private static readonly HashSet<string> AllowedExtensions = new(StringComparer.OrdinalIgnoreCase) { ".yar", ".yara", ".txt", ".md" };

    private YaraUpdaterOptions _options;
    private readonly HttpClient _http;
    private readonly Func<string, CancellationToken, Task<string?>> _validateRules;
    private readonly ILogger _log;

    public YaraRulesUpdater(YaraUpdaterOptions options, HttpClient http, Func<string, CancellationToken, Task<string?>> validateRules, ILogger<YaraRulesUpdater>? log = null)
    {
        _options = options;
        _http = http;
        _validateRules = validateRules;
        _log = (ILogger?)log ?? NullLogger.Instance;
    }

    /// <summary>Applies a new source URL / pinned key from Settings without restarting.</summary>
    public void Configure(string? baseUrl, string? publicKey) =>
        _options = _options with { BaseUrl = baseUrl, PublicKey = publicKey };

    public string? InstalledVersion
    {
        get
        {
            var f = Path.Combine(_options.ActiveDirectory, VersionFile);
            return File.Exists(f) ? File.ReadAllText(f).Trim() : null;
        }
    }

    public async Task<UpdateResult> UpdateAsync(CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(_options.BaseUrl) || string.IsNullOrWhiteSpace(_options.PublicKey))
        {
            return new UpdateResult(Component, UpdateOutcome.NotConfigured, "لم يُضبط مصدر تحديث قواعد YARA أو مفتاح التحقق. القواعد المضمّنة مستخدمة.");
        }

        if (!Uri.TryCreate(_options.BaseUrl.TrimEnd('/') + "/", UriKind.Absolute, out var baseUri) || baseUri.Scheme != Uri.UriSchemeHttps)
        {
            return new UpdateResult(Component, UpdateOutcome.Rejected, "يجب أن يكون مصدر التحديث عبر HTTPS.");
        }

        try
        {
            var manifestBytes = await GetBytesAsync(new Uri(baseUri, "manifest.json"), 1024 * 1024, ct).ConfigureAwait(false);
            var signatureText = System.Text.Encoding.ASCII.GetString(await GetBytesAsync(new Uri(baseUri, "manifest.json.sig"), 4096, ct).ConfigureAwait(false));
            if (!VerifySignature(manifestBytes, signatureText.Trim(), _options.PublicKey))
            {
                return new UpdateResult(Component, UpdateOutcome.Rejected, "رُفض التحديث: التوقيع الرقمي غير صالح.");
            }

            var manifest = JsonSerializer.Deserialize<RulesManifest>(manifestBytes)
                           ?? throw new InvalidDataException("manifest فارغ");
            if (InstalledVersion is { } installed && string.CompareOrdinal(manifest.Version, installed) <= 0)
            {
                return new UpdateResult(Component, UpdateOutcome.UpToDate, "قواعد YARA محدّثة بالفعل.", installed);
            }

            if (manifest.Package.Contains('/', StringComparison.Ordinal) || manifest.Package.Contains('\\', StringComparison.Ordinal) ||
                !manifest.Package.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
            {
                return new UpdateResult(Component, UpdateOutcome.Rejected, "اسم حزمة غير صالح في ملف الوصف.");
            }

            var package = await GetBytesAsync(new Uri(baseUri, Uri.EscapeDataString(manifest.Package)), _options.MaxPackageBytes, ct).ConfigureAwait(false);
            var packageSha = Convert.ToHexStringLower(SHA256.HashData(package));
            if (!packageSha.Equals(manifest.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                return new UpdateResult(Component, UpdateOutcome.Rejected, "رُفض التحديث: بصمة الحزمة لا تطابق ملف الوصف الموقّع.");
            }

            return await InstallPackageAsync(manifest, package, ct).ConfigureAwait(false);
        }
        catch (HttpRequestException ex)
        {
            _log.LogWarning(ex, "Rules update offline");
            return new UpdateResult(Component, UpdateOutcome.Offline, "تعذّر الاتصال بمصدر التحديث. بقيت القواعد الحالية فعّالة.");
        }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested)
        {
            return new UpdateResult(Component, UpdateOutcome.Offline, "انتهت مهلة الاتصال بمصدر التحديث. بقيت القواعد الحالية فعّالة.");
        }
        catch (Exception ex) when (ex is InvalidDataException or JsonException or FormatException or CryptographicException or IOException)
        {
            _log.LogWarning(ex, "Rules update rejected");
            return new UpdateResult(Component, UpdateOutcome.Rejected, "رُفض التحديث: " + ex.Message);
        }
    }

    /// <summary>Extracts, validates and atomically activates a verified package. Public for offline installs/tests.</summary>
    public async Task<UpdateResult> InstallPackageAsync(RulesManifest manifest, byte[] package, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(package);
        var staging = Path.GetFullPath(_options.StagingDirectory);
        ResetDirectory(staging);
        try
        {
            var expected = manifest.Files.ToDictionary(f => f.Path.Replace('\\', '/'), f => f.Sha256, StringComparer.Ordinal);
            using (var zip = new ZipArchive(new MemoryStream(package), ZipArchiveMode.Read))
            {
                if (zip.Entries.Count > _options.MaxEntries)
                {
                    throw new InvalidDataException("الحزمة تحتوي على عدد كبير جداً من الملفات.");
                }

                long total = 0;
                var seen = new HashSet<string>(StringComparer.Ordinal);
                foreach (var entry in zip.Entries)
                {
                    if (entry.FullName.EndsWith('/'))
                    {
                        continue; // directory entry
                    }

                    var name = entry.FullName.Replace('\\', '/');
                    if (!AllowedExtensions.Contains(Path.GetExtension(name)))
                    {
                        throw new InvalidDataException($"نوع ملف غير مسموح في الحزمة: {name}");
                    }

                    if (!expected.TryGetValue(name, out var sha))
                    {
                        throw new InvalidDataException($"ملف غير مدرج في ملف الوصف الموقّع: {name}");
                    }

                    total += entry.Length;
                    if (total > _options.MaxExtractedBytes)
                    {
                        throw new InvalidDataException("حجم الحزمة بعد الفك يتجاوز الحد المسموح.");
                    }

                    var target = PathValidator.SafeCombine(staging, name); // throws on traversal
                    Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                    await using (var src = entry.Open())
                    await using (var dst = new FileStream(target, FileMode.CreateNew, FileAccess.Write))
                    {
                        await src.CopyToAsync(dst, ct).ConfigureAwait(false);
                    }

                    var actual = Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(target, ct).ConfigureAwait(false)));
                    if (!actual.Equals(sha, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new InvalidDataException($"بصمة الملف غير مطابقة: {name}");
                    }

                    seen.Add(name);
                }

                var missing = expected.Keys.Except(seen).ToList();
                if (missing.Count > 0)
                {
                    throw new InvalidDataException("ملفات ناقصة من الحزمة: " + string.Join(", ", missing));
                }
            }

            var compileError = await _validateRules(staging, ct).ConfigureAwait(false);
            if (compileError is not null)
            {
                throw new InvalidDataException("القواعد الجديدة لا تُجمَّع بنجاح: " + compileError);
            }

            await File.WriteAllTextAsync(Path.Combine(staging, VersionFile), manifest.Version, ct).ConfigureAwait(false);
            Activate(staging);
            return new UpdateResult(Component, UpdateOutcome.Updated, "تم تحديث قواعد YARA.", manifest.Version);
        }
        catch (Exception ex) when (ex is InvalidDataException or UnauthorizedAccessException or IOException)
        {
            TryDeleteDirectory(staging);
            return new UpdateResult(Component, UpdateOutcome.Rejected, "رُفض التحديث: " + ex.Message);
        }
    }

    private void Activate(string staging)
    {
        var active = Path.GetFullPath(_options.ActiveDirectory);
        var backup = Path.GetFullPath(_options.BackupDirectory);
        TryDeleteDirectory(backup);
        Directory.CreateDirectory(Path.GetDirectoryName(active)!);
        var hadActive = Directory.Exists(active);
        if (hadActive)
        {
            Directory.Move(active, backup);
        }

        try
        {
            Directory.Move(staging, active);
        }
        catch (Exception)
        {
            // Roll back to the previous rule set.
            if (hadActive && !Directory.Exists(active))
            {
                Directory.Move(backup, active);
            }

            throw;
        }
    }

    /// <summary>Restores the previous rule set (if a backup exists).</summary>
    public bool Rollback()
    {
        var active = Path.GetFullPath(_options.ActiveDirectory);
        var backup = Path.GetFullPath(_options.BackupDirectory);
        if (!Directory.Exists(backup))
        {
            return false;
        }

        TryDeleteDirectory(active);
        Directory.Move(backup, active);
        return true;
    }

    public static bool VerifySignature(byte[] data, string base64Signature, string base64PublicKey)
    {
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(base64PublicKey), out _);
            return ecdsa.VerifyData(data, Convert.FromBase64String(base64Signature), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            return false;
        }
    }

    private async Task<byte[]> GetBytesAsync(Uri uri, long maxBytes, CancellationToken ct)
    {
        using var response = await _http.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentLength > maxBytes)
        {
            throw new InvalidDataException("الملف المُنزَّل أكبر من الحد المسموح.");
        }

        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream();
        var buffer = new byte[81920];
        int n;
        while ((n = await stream.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
        {
            ms.Write(buffer, 0, n);
            if (ms.Length > maxBytes)
            {
                throw new InvalidDataException("الملف المُنزَّل أكبر من الحد المسموح.");
            }
        }

        return ms.ToArray();
    }

    private static void ResetDirectory(string dir)
    {
        TryDeleteDirectory(dir);
        Directory.CreateDirectory(dir);
    }

    private static void TryDeleteDirectory(string dir)
    {
        try
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }
}
