// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Buffers.Binary;
using System.Security.Cryptography;

namespace SilentGuard.Quarantine;

/// <summary>
/// Streaming authenticated encryption for quarantined files.
/// Format: "SGQ1" | chunkSize(int32) | baseNonce(12) | { len(int32) | ciphertext | tag(16) }*
/// Each chunk uses nonce = baseNonce XOR chunkIndex and AAD = chunkIndex | isFinal, so chunks
/// cannot be reordered, dropped or truncated without detection. Stored content is never executable.
/// </summary>
internal static class VaultCipher
{
    private static ReadOnlySpan<byte> Magic => "SGQ1"u8;
    private const int ChunkSize = 1024 * 1024;
    private const int TagSize = 16;
    private const int NonceSize = 12;

    public static async Task EncryptAsync(Stream input, Stream output, byte[] key, IncrementalHash plaintextHash, CancellationToken ct)
    {
        using var aes = new AesGcm(key, TagSize);
        var baseNonce = RandomNumberGenerator.GetBytes(NonceSize);
        var header = new byte[Magic.Length + 4 + NonceSize];
        Magic.CopyTo(header);
        BinaryPrimitives.WriteInt32LittleEndian(header.AsSpan(4), ChunkSize);
        baseNonce.CopyTo(header, 8);
        await output.WriteAsync(header, ct).ConfigureAwait(false);

        var plain = new byte[ChunkSize];
        var next = new byte[ChunkSize];
        var cipher = new byte[ChunkSize];
        var tag = new byte[TagSize];
        var lenBuf = new byte[4];
        long index = 0;

        var read = await ReadFullAsync(input, plain, ct).ConfigureAwait(false);
        while (true)
        {
            var nextRead = read == ChunkSize ? await ReadFullAsync(input, next, ct).ConfigureAwait(false) : 0;
            var isFinal = nextRead == 0;
            plaintextHash.AppendData(plain, 0, read);
            aes.Encrypt(Nonce(baseNonce, index), plain.AsSpan(0, read), cipher.AsSpan(0, read), tag, Aad(index, isFinal));
            BinaryPrimitives.WriteInt32LittleEndian(lenBuf, read);
            await output.WriteAsync(lenBuf, ct).ConfigureAwait(false);
            await output.WriteAsync(cipher.AsMemory(0, read), ct).ConfigureAwait(false);
            await output.WriteAsync(tag, ct).ConfigureAwait(false);
            if (isFinal)
            {
                break;
            }

            (plain, next) = (next, plain);
            read = nextRead;
            index++;
        }

        CryptographicOperations.ZeroMemory(plain);
        CryptographicOperations.ZeroMemory(next);
    }

    /// <summary>Decrypts to <paramref name="output"/> (may be <see cref="Stream.Null"/> for verification).</summary>
    public static async Task DecryptAsync(Stream input, Stream output, byte[] key, IncrementalHash plaintextHash, CancellationToken ct)
    {
        using var aes = new AesGcm(key, TagSize);
        var header = new byte[Magic.Length + 4 + NonceSize];
        if (await ReadFullAsync(input, header, ct).ConfigureAwait(false) != header.Length || !header.AsSpan(0, 4).SequenceEqual(Magic))
        {
            throw new CryptographicException("ملف الحجر تالف أو بتنسيق غير معروف.");
        }

        var chunkSize = BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(4));
        if (chunkSize is <= 0 or > 16 * 1024 * 1024)
        {
            throw new CryptographicException("حجم مقطع غير صالح في ملف الحجر.");
        }

        var baseNonce = header.AsSpan(8, NonceSize).ToArray();
        var lenBuf = new byte[4];
        var cipher = new byte[chunkSize];
        var plain = new byte[chunkSize];
        var tag = new byte[TagSize];
        long index = 0;
        while (true)
        {
            if (await ReadFullAsync(input, lenBuf, ct).ConfigureAwait(false) != 4)
            {
                throw new CryptographicException("ملف الحجر مقتطع.");
            }

            var len = BinaryPrimitives.ReadInt32LittleEndian(lenBuf);
            if (len < 0 || len > chunkSize)
            {
                throw new CryptographicException("طول مقطع غير صالح.");
            }

            if (await ReadFullAsync(input, cipher.AsMemory(0, len), ct).ConfigureAwait(false) != len ||
                await ReadFullAsync(input, tag, ct).ConfigureAwait(false) != TagSize)
            {
                throw new CryptographicException("ملف الحجر مقتطع.");
            }

            var isFinal = input.CanSeek ? input.Position == input.Length : len < chunkSize;
            aes.Decrypt(Nonce(baseNonce, index), cipher.AsSpan(0, len), tag, plain.AsSpan(0, len), Aad(index, isFinal));
            plaintextHash.AppendData(plain, 0, len);
            await output.WriteAsync(plain.AsMemory(0, len), ct).ConfigureAwait(false);
            if (isFinal)
            {
                break;
            }

            index++;
        }

        CryptographicOperations.ZeroMemory(plain);
    }

    private static byte[] Nonce(byte[] baseNonce, long index)
    {
        var nonce = (byte[])baseNonce.Clone();
        Span<byte> counter = stackalloc byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(counter, index);
        for (var i = 0; i < 8; i++)
        {
            nonce[NonceSize - 8 + i] ^= counter[i];
        }

        return nonce;
    }

    private static byte[] Aad(long index, bool isFinal)
    {
        var aad = new byte[9];
        BinaryPrimitives.WriteInt64LittleEndian(aad, index);
        aad[8] = isFinal ? (byte)1 : (byte)0;
        return aad;
    }

    private static Task<int> ReadFullAsync(Stream s, byte[] buffer, CancellationToken ct) => ReadFullAsync(s, buffer.AsMemory(), ct);

    private static async Task<int> ReadFullAsync(Stream s, Memory<byte> buffer, CancellationToken ct)
    {
        var total = 0;
        while (total < buffer.Length)
        {
            var n = await s.ReadAsync(buffer[total..], ct).ConfigureAwait(false);
            if (n == 0)
            {
                break;
            }

            total += n;
        }

        return total;
    }
}
