// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Collections.Concurrent;
using System.Security.Cryptography;
using SilentGuard.Monitoring.Models;
using SilentGuard.Monitoring.Services;
using SilentGuard.Quarantine;
using SilentGuard.Scanner.Services;

namespace SilentGuard.UnitTests;

public class VaultCipherTests
{
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(1024 * 1024)]          // exactly one chunk
    [InlineData(1024 * 1024 * 3 + 17)] // several chunks plus remainder
    public async Task Roundtrip_preserves_content_and_hash(int size)
    {
        var data = RandomNumberGenerator.GetBytes(size);
        var key = RandomNumberGenerator.GetBytes(32);
        using var encHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var cipher = new MemoryStream();
        await VaultCipher.EncryptAsync(new MemoryStream(data), cipher, key, encHash, default);

        cipher.Position = 0;
        var plain = new MemoryStream();
        using var decHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        await VaultCipher.DecryptAsync(cipher, plain, key, decHash, default);

        Assert.Equal(data, plain.ToArray());
        Assert.Equal(SHA256.HashData(data), decHash.GetHashAndReset());
        Assert.Equal(SHA256.HashData(data), encHash.GetHashAndReset());
    }

    [Fact]
    public async Task Ciphertext_does_not_contain_plaintext()
    {
        var data = "MZ this program cannot be run in DOS mode - marker 1234567890"u8.ToArray();
        var cipher = new MemoryStream();
        using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        await VaultCipher.EncryptAsync(new MemoryStream(data), cipher, RandomNumberGenerator.GetBytes(32), h, default);
        var bytes = cipher.ToArray();
        Assert.Equal("SGQ1"u8.ToArray(), bytes[..4]);
        Assert.Equal(-1, bytes.AsSpan().IndexOf("cannot be run"u8));
    }

    [Fact]
    public async Task Tampered_or_truncated_vault_is_rejected()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var cipher = new MemoryStream();
        using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        await VaultCipher.EncryptAsync(new MemoryStream(RandomNumberGenerator.GetBytes(3000)), cipher, key, h, default);
        var bytes = cipher.ToArray();

        var flipped = (byte[])bytes.Clone();
        flipped[100] ^= 0x01;
        await Assert.ThrowsAnyAsync<CryptographicException>(() => Decrypt(flipped, key));
        await Assert.ThrowsAnyAsync<CryptographicException>(() => Decrypt(bytes[..^5], key));
        await Assert.ThrowsAnyAsync<CryptographicException>(() => Decrypt(bytes, RandomNumberGenerator.GetBytes(32)));
    }

    private static async Task Decrypt(byte[] data, byte[] key)
    {
        using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        await VaultCipher.DecryptAsync(new MemoryStream(data), Stream.Null, key, h, default);
    }
}

public class ScanControlTests
{
    [Fact]
    public async Task Pause_blocks_until_resume()
    {
        var c = new ScanControl();
        await c.WaitIfPausedAsync(default).WaitAsync(TimeSpan.FromSeconds(1));
        c.Pause();
        var wait = c.WaitIfPausedAsync(default);
        await Task.Delay(100);
        Assert.False(wait.IsCompleted);
        c.Resume();
        await wait.WaitAsync(TimeSpan.FromSeconds(1));
    }

    [Fact]
    public async Task Cancellation_releases_paused_wait()
    {
        var c = new ScanControl();
        c.Pause();
        using var cts = new CancellationTokenSource(100);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => c.WaitIfPausedAsync(cts.Token));
    }
}

public sealed class RealTimeMonitorTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("sg-rt-").FullName;

    [Fact]
    public async Task Repeated_changes_are_debounced_into_one_scan()
    {
        var scanned = new ConcurrentBag<string>();
        await using var m = new RealTimeMonitor([_dir], (files, _) =>
        {
            foreach (var f in files)
            {
                scanned.Add(f);
            }

            return Task.CompletedTask;
        }, new RealTimeOptions { Debounce = TimeSpan.FromMilliseconds(400) });
        m.Start();

        var file = Path.Combine(_dir, "doc.txt");
        for (var i = 0; i < 10; i++)
        {
            await File.AppendAllTextAsync(file, "line " + i + Environment.NewLine);
            m.Enqueue(file);
            await Task.Delay(30);
        }

        await WaitUntil(() => !scanned.IsEmpty, TimeSpan.FromSeconds(10));
        await Task.Delay(1200);
        Assert.Single(scanned, f => f == file);
        Assert.True(m.Stats.EventsCoalesced > 0);
    }

    [Fact]
    public async Task Unchanged_file_is_not_rescanned()
    {
        var count = 0;
        await using var m = new RealTimeMonitor([_dir], (files, _) =>
        {
            Interlocked.Add(ref count, files.Count);
            return Task.CompletedTask;
        }, new RealTimeOptions { Debounce = TimeSpan.FromMilliseconds(200) });
        m.Start();
        var file = Path.Combine(_dir, "same.bin");
        await File.WriteAllBytesAsync(file, [1, 2, 3]);
        m.Enqueue(file);
        await WaitUntil(() => Volatile.Read(ref count) >= 1, TimeSpan.FromSeconds(10));
        m.Enqueue(file);
        await Task.Delay(1000);
        Assert.Equal(1, Volatile.Read(ref count));
    }

    [Fact]
    public async Task Watcher_detects_new_files_and_ignores_temp_extensions()
    {
        var scanned = new ConcurrentBag<string>();
        await using var m = new RealTimeMonitor([_dir], (files, _) =>
        {
            foreach (var f in files)
            {
                scanned.Add(f);
            }

            return Task.CompletedTask;
        }, new RealTimeOptions { Debounce = TimeSpan.FromMilliseconds(300) });
        m.Start();
        await File.WriteAllTextAsync(Path.Combine(_dir, "download.crdownload"), "partial");
        var real = Path.Combine(_dir, "sub", "new.exe");
        Directory.CreateDirectory(Path.GetDirectoryName(real)!);
        await Task.Delay(300); // let the watcher register the new subdirectory
        await File.WriteAllTextAsync(real, "content");
        await WaitUntil(() => scanned.Contains(real), TimeSpan.FromSeconds(10));
        Assert.DoesNotContain(scanned, f => f.EndsWith(".crdownload", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Handler_failure_does_not_stop_monitoring()
    {
        var calls = 0;
        var errors = new ConcurrentBag<string>();
        await using var m = new RealTimeMonitor([_dir], (_, _) =>
        {
            if (Interlocked.Increment(ref calls) == 1)
            {
                throw new IOException("engine down");
            }

            return Task.CompletedTask;
        }, new RealTimeOptions { Debounce = TimeSpan.FromMilliseconds(150) });
        m.MonitorError += (_, e) => errors.Add(e);
        m.Start();
        var a = Path.Combine(_dir, "a.txt");
        var b = Path.Combine(_dir, "b.txt");
        await File.WriteAllTextAsync(a, "a");
        m.Enqueue(a);
        await WaitUntil(() => Volatile.Read(ref calls) >= 1, TimeSpan.FromSeconds(10));
        await File.WriteAllTextAsync(b, "b");
        m.Enqueue(b);
        await WaitUntil(() => Volatile.Read(ref calls) >= 2, TimeSpan.FromSeconds(10));
        Assert.NotEmpty(errors);
    }

    private static async Task WaitUntil(Func<bool> condition, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (!condition())
        {
            if (DateTime.UtcNow > deadline)
            {
                throw new TimeoutException("condition not met");
            }

            await Task.Delay(50);
        }
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dir, true);
        }
        catch (IOException)
        {
        }
    }
}
