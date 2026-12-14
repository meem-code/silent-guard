// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Net.Sockets;
using System.Text;

namespace SilentGuard.Scanner.ClamAv;

/// <summary>
/// Minimal client for the clamd TCP protocol (null-terminated "z" commands).
/// Only connects to loopback; the daemon itself is started by <see cref="ClamdHost"/>.
/// </summary>
public sealed class ClamdClient(string host = "127.0.0.1", int port = 3310)
{
    public string Host { get; } = host;
    public int Port { get; } = port;

    public async Task<bool> PingAsync(CancellationToken ct = default)
    {
        try
        {
            var reply = await SendCommandAsync("zPING\0", TimeSpan.FromSeconds(3), ct).ConfigureAwait(false);
            return reply.Trim('\0', ' ', '\n') == "PONG";
        }
        catch (Exception ex) when (ex is SocketException or IOException or TimeoutException or OperationCanceledException)
        {
            return false;
        }
    }

    public async Task<string> VersionAsync(CancellationToken ct = default) =>
        (await SendCommandAsync("zVERSION\0", TimeSpan.FromSeconds(5), ct).ConfigureAwait(false)).Trim('\0', '\n');

    /// <summary>Scans one file by path (clamd must have read access). Returns the raw "path: status" reply.</summary>
    public async Task<string> ScanFileAsync(string fullPath, TimeSpan timeout, CancellationToken ct = default)
    {
        if (!Path.IsPathFullyQualified(fullPath) || fullPath.Contains('\0', StringComparison.Ordinal) || fullPath.Contains('\n', StringComparison.Ordinal))
        {
            throw new ArgumentException("Invalid path for clamd.", nameof(fullPath));
        }

        return (await SendCommandAsync("zSCAN " + fullPath + "\0", timeout, ct).ConfigureAwait(false)).Trim('\0', '\n');
    }

    private async Task<string> SendCommandAsync(string command, TimeSpan timeout, CancellationToken ct)
    {
        if (Host is not ("127.0.0.1" or "::1" or "localhost"))
        {
            throw new InvalidOperationException("clamd must be reached over loopback only.");
        }

        using var timeoutCts = new CancellationTokenSource(timeout);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, timeoutCts.Token);
        using var client = new TcpClient();
        await client.ConnectAsync(Host, Port, linked.Token).ConfigureAwait(false);
        await using var stream = client.GetStream();
        var bytes = Encoding.UTF8.GetBytes(command);
        await stream.WriteAsync(bytes, linked.Token).ConfigureAwait(false);
        await stream.FlushAsync(linked.Token).ConfigureAwait(false);

        using var ms = new MemoryStream();
        var buffer = new byte[4096];
        while (true)
        {
            var read = await stream.ReadAsync(buffer, linked.Token).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            ms.Write(buffer, 0, read);
            if (buffer[read - 1] == 0)
            {
                break; // z-commands terminate replies with NUL
            }

            if (ms.Length > 1024 * 1024)
            {
                throw new IOException("clamd reply too large.");
            }
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }
}
