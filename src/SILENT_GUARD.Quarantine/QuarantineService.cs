// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SilentGuard.Core.Interfaces;
using SilentGuard.Core.Models;
using SilentGuard.Core.Utilities;

namespace SilentGuard.Quarantine;

public sealed class QuarantineException(string message, Exception? inner = null) : Exception(message, inner);

public sealed class RestoreConflictException(string path)
    : Exception("يوجد ملف بنفس الاسم في موقع الاستعادة. يلزم تأكيد الاستبدال أو اختيار مسار آخر.")
{
    public string ExistingPath { get; } = path;
}

public interface IQuarantineService
{
    Task<QuarantineItem> QuarantineAsync(string filePath, string? threatName, string? expectedSha256 = null, CancellationToken ct = default);
    Task<string> RestoreAsync(long id, bool overwriteExisting = false, string? alternatePath = null, CancellationToken ct = default);
    Task DeletePermanentlyAsync(long id, bool userConfirmed, CancellationToken ct = default);
    Task<IReadOnlyList<QuarantineItem>> ListAsync(CancellationToken ct = default);
    Task<bool> VerifyIntegrityAsync(long id, CancellationToken ct = default);
}

/// <summary>
/// Isolates detected files in an encrypted, access-restricted vault.
/// Guarantees: original SHA-256 is recorded, the vault copy is verified by decrypting it before the
/// original is removed, restores are verified again before being written, existing files are never
/// overwritten without explicit consent, and every operation is audited.
/// </summary>
public sealed class QuarantineService : IQuarantineService
{
    private readonly string _vaultDir;
    private readonly string _keyPath;
    private readonly IQuarantineRepository _repo;
    private readonly IAuditLog _audit;
    private readonly ILogger _log;
    private readonly SemaphoreSlim _lock = new(1, 1);
    private byte[]? _key;

    public QuarantineService(string vaultDirectory, string keyPath, IQuarantineRepository repo, IAuditLog audit, ILogger<QuarantineService>? log = null)
    {
        _vaultDir = Path.GetFullPath(vaultDirectory);
        _keyPath = Path.GetFullPath(keyPath);
        _repo = repo;
        _audit = audit;
        _log = (ILogger?)log ?? NullLogger.Instance;
        Directory.CreateDirectory(_vaultDir);
        ProtectVaultDirectory(_vaultDir);
    }

    public string VaultDirectory => _vaultDir;

    public async Task<QuarantineItem> QuarantineAsync(string filePath, string? threatName, string? expectedSha256 = null, CancellationToken ct = default)
    {
        var path = PathValidator.NormalizeUserPath(filePath);
        if (PathValidator.IsWithin(_vaultDir, path))
        {
            throw new QuarantineException("لا يمكن عزل ملف موجود داخل مجلد الحجر.");
        }

        if (!File.Exists(path))
        {
            throw new QuarantineException("الملف غير موجود: " + path);
        }

        await _lock.WaitAsync(ct).ConfigureAwait(false);
        var vaultName = Guid.NewGuid().ToString("N") + ".sgq";
        var vaultPath = PathValidator.SafeCombine(_vaultDir, vaultName);
        try
        {
            var key = GetOrCreateKey();
            string originalSha;
            long size;

            // 1) Encrypt into the vault while hashing the plaintext that was actually read.
            using (var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            {
                await using (var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, FileOptions.Asynchronous | FileOptions.SequentialScan))
                await using (var output = new FileStream(vaultPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, FileOptions.Asynchronous))
                {
                    size = input.Length;
                    await VaultCipher.EncryptAsync(input, output, key, hash, ct).ConfigureAwait(false);
                    await output.FlushAsync(ct).ConfigureAwait(false);
                }

                originalSha = Convert.ToHexStringLower(hash.GetHashAndReset());
            }

            if (expectedSha256 is not null && !expectedSha256.Equals(originalSha, StringComparison.OrdinalIgnoreCase))
            {
                throw new QuarantineException("تغيّر محتوى الملف منذ فحصه (البصمة لا تطابق). أعد الفحص قبل العزل.");
            }

            // 2) Verify the vault copy decrypts to exactly the same bytes (SHA-256 after copy).
            var vaultSha = await DecryptHashAsync(vaultPath, Stream.Null, key, ct).ConfigureAwait(false);
            if (vaultSha != originalSha)
            {
                throw new QuarantineException("فشل التحقق من سلامة النسخة المعزولة؛ لم يُحذف الملف الأصلي.");
            }

            // 3) Only now remove the original.
            try
            {
                File.SetAttributes(path, FileAttributes.Normal);
                File.Delete(path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                throw new QuarantineException("تعذّر حذف الملف الأصلي (قد يكون قيد الاستخدام أو يحتاج صلاحيات). لم يتم العزل.", ex);
            }

            var item = new QuarantineItem
            {
                OriginalPath = path,
                VaultFileName = vaultName,
                Sha256 = originalSha,
                SizeBytes = size,
                ThreatName = threatName,
                QuarantinedAt = DateTimeOffset.UtcNow,
            };
            var id = await _repo.AddAsync(item, ct).ConfigureAwait(false);
            await _audit.WriteAsync("quarantine", path, $"sha256={originalSha}; threat={threatName}; vault={vaultName}", true, CancellationToken.None).ConfigureAwait(false);
            return item with { Id = id };
        }
        catch (Exception ex)
        {
            TryDelete(vaultPath);
            await _audit.WriteAsync("quarantine", path, ex.Message, false, CancellationToken.None).ConfigureAwait(false);
            if (ex is QuarantineException or OperationCanceledException)
            {
                throw;
            }

            throw new QuarantineException("فشل العزل: " + ex.Message, ex);
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task<string> RestoreAsync(long id, bool overwriteExisting = false, string? alternatePath = null, CancellationToken ct = default)
    {
        await _lock.WaitAsync(ct).ConfigureAwait(false);
        string? temp = null;
        QuarantineItem? item = null;
        try
        {
            item = await GetActiveItemAsync(id, ct).ConfigureAwait(false);
            var target = PathValidator.NormalizeUserPath(alternatePath ?? item.OriginalPath);
            if (PathValidator.IsWithin(_vaultDir, target))
            {
                throw new QuarantineException("لا يمكن الاستعادة إلى داخل مجلد الحجر.");
            }

            if (File.Exists(target) && !overwriteExisting)
            {
                throw new RestoreConflictException(target);
            }

            var dir = Path.GetDirectoryName(target)!;
            Directory.CreateDirectory(dir);
            temp = Path.Combine(dir, "." + Guid.NewGuid().ToString("N") + ".sgrestore");
            string restoredSha;
            await using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, FileOptions.Asynchronous))
            {
                restoredSha = await DecryptHashAsync(VaultPath(item), output, GetOrCreateKey(), ct).ConfigureAwait(false);
            }

            if (!restoredSha.Equals(item.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                throw new QuarantineException("فشل التحقق من سلامة الملف المستعاد (SHA-256 غير مطابق). أُلغيت الاستعادة.");
            }

            File.Move(temp, target, overwrite: overwriteExisting);
            temp = null;
            TryDelete(VaultPath(item));
            await _repo.MarkRestoredAsync(id, ct).ConfigureAwait(false);
            await _audit.WriteAsync("restore", target, $"id={id}; sha256={restoredSha}; overwrite={overwriteExisting}", true, CancellationToken.None).ConfigureAwait(false);
            return target;
        }
        catch (Exception ex) when (ex is not RestoreConflictException)
        {
            await _audit.WriteAsync("restore", item?.OriginalPath, ex.Message, false, CancellationToken.None).ConfigureAwait(false);
            if (ex is QuarantineException or OperationCanceledException or ArgumentException)
            {
                throw;
            }

            throw new QuarantineException("فشلت الاستعادة: " + ex.Message, ex);
        }
        finally
        {
            if (temp is not null)
            {
                TryDelete(temp);
            }

            _lock.Release();
        }
    }

    public async Task DeletePermanentlyAsync(long id, bool userConfirmed, CancellationToken ct = default)
    {
        if (!userConfirmed)
        {
            throw new QuarantineException("الحذف النهائي يتطلب تأكيد المستخدم.");
        }

        await _lock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var item = await GetActiveItemAsync(id, ct).ConfigureAwait(false);
            var vault = VaultPath(item);
            if (File.Exists(vault))
            {
                File.Delete(vault);
            }

            await _repo.MarkDeletedAsync(id, ct).ConfigureAwait(false);
            await _audit.WriteAsync("delete", item.OriginalPath, $"id={id}; sha256={item.Sha256}", true, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            await _audit.WriteAsync("delete", id.ToString(System.Globalization.CultureInfo.InvariantCulture), ex.Message, false, CancellationToken.None).ConfigureAwait(false);
            throw new QuarantineException("تعذّر حذف الملف المعزول: " + ex.Message, ex);
        }
        finally
        {
            _lock.Release();
        }
    }

    public Task<IReadOnlyList<QuarantineItem>> ListAsync(CancellationToken ct = default) => _repo.GetActiveAsync(ct);

    public async Task<bool> VerifyIntegrityAsync(long id, CancellationToken ct = default)
    {
        var item = await GetActiveItemAsync(id, ct).ConfigureAwait(false);
        try
        {
            var sha = await DecryptHashAsync(VaultPath(item), Stream.Null, GetOrCreateKey(), ct).ConfigureAwait(false);
            return sha.Equals(item.Sha256, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is CryptographicException or IOException)
        {
            _log.LogWarning(ex, "Vault integrity failure for item {Id}", id);
            return false;
        }
    }

    private async Task<QuarantineItem> GetActiveItemAsync(long id, CancellationToken ct)
    {
        var item = await _repo.GetAsync(id, ct).ConfigureAwait(false)
                   ?? throw new QuarantineException("العنصر غير موجود في الحجر.");
        if (item.IsDeleted || item.IsRestored)
        {
            throw new QuarantineException("العنصر لم يعد في الحجر.");
        }

        return item;
    }

    private string VaultPath(QuarantineItem item) => PathValidator.SafeCombine(_vaultDir, item.VaultFileName);

    private static async Task<string> DecryptHashAsync(string vaultPath, Stream output, byte[] key, CancellationToken ct)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        await using var input = new FileStream(vaultPath, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, FileOptions.Asynchronous | FileOptions.SequentialScan);
        await VaultCipher.DecryptAsync(input, output, key, hash, ct).ConfigureAwait(false);
        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    private byte[] GetOrCreateKey()
    {
        if (_key is not null)
        {
            return _key;
        }

        if (File.Exists(_keyPath))
        {
            var stored = File.ReadAllBytes(_keyPath);
            _key = OperatingSystem.IsWindows() ? Unprotect(stored) : stored;
        }
        else
        {
            var key = RandomNumberGenerator.GetBytes(32);
            var toStore = OperatingSystem.IsWindows() ? Protect(key) : key;
            Directory.CreateDirectory(Path.GetDirectoryName(_keyPath)!);
            File.WriteAllBytes(_keyPath, toStore);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(_keyPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            _key = key;
        }

        if (_key.Length != 32)
        {
            throw new QuarantineException("مفتاح الحجر تالف.");
        }

        return _key;
    }

    [SupportedOSPlatform("windows")]
    private static byte[] Protect(byte[] data) => ProtectedData.Protect(data, "SilentGuard.Quarantine"u8.ToArray(), DataProtectionScope.CurrentUser);

    [SupportedOSPlatform("windows")]
    private static byte[] Unprotect(byte[] data) => ProtectedData.Unprotect(data, "SilentGuard.Quarantine"u8.ToArray(), DataProtectionScope.CurrentUser);

    /// <summary>
    /// Restricts the vault to the current user, SYSTEM and Administrators (no inheritance).
    /// On Linux/macOS: mode 0700.
    /// </summary>
    internal static void ProtectVaultDirectory(string dir)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                ProtectWindows(dir);
            }
            else
            {
                File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
        }
        catch (Exception)
        {
            // Non-fatal: encryption still prevents execution of quarantined content.
        }
    }

    [SupportedOSPlatform("windows")]
    private static void ProtectWindows(string dir)
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        var user = WindowsIdentity.GetCurrent().User!;
        security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(dir).SetAccessControl(security);
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (Exception)
        {
        }
    }
}
