// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SilentGuard.Updates.Models;

namespace SilentGuard.IntegrationTests;

/// <summary>Serves a signed rules package from memory (no network), or simulates being offline.</summary>
public sealed class FakeRulesServer : HttpMessageHandler
{
    public Dictionary<string, byte[]> Files { get; } = new(StringComparer.Ordinal);
    public bool Offline { get; set; }
    public bool DropMidway { get; set; }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var name = request.RequestUri!.Segments[^1];
        if (Offline || (DropMidway && name.EndsWith(".zip", StringComparison.Ordinal)))
        {
            throw new HttpRequestException("No such host is known.");
        }

        return Task.FromResult(Files.TryGetValue(name, out var data)
            ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(data) }
            : new HttpResponseMessage(HttpStatusCode.NotFound));
    }

    public static (FakeRulesServer Server, string PublicKey, ECDsa Key) Create(string version, IReadOnlyDictionary<string, string> rules, ECDsa? key = null)
    {
        key ??= ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var server = new FakeRulesServer();
        using var zipStream = new MemoryStream();
        using (var zip = new ZipArchive(zipStream, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (path, content) in rules)
            {
                using var w = new StreamWriter(zip.CreateEntry(path).Open(), new UTF8Encoding(false));
                w.Write(content);
            }
        }

        var package = zipStream.ToArray();
        var manifest = new RulesManifest
        {
            Version = version,
            Created = DateTimeOffset.UtcNow,
            Package = $"rules-{version}.zip",
            Sha256 = Convert.ToHexStringLower(SHA256.HashData(package)),
            Files = rules.Select(r => new RulesManifestFile(r.Key, Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(r.Value))))).ToList(),
        };
        var manifestBytes = JsonSerializer.SerializeToUtf8Bytes(manifest);
        var sig = key.SignData(manifestBytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        server.Files["manifest.json"] = manifestBytes;
        server.Files["manifest.json.sig"] = Encoding.ASCII.GetBytes(Convert.ToBase64String(sig));
        server.Files[manifest.Package] = package;
        return (server, Convert.ToBase64String(key.ExportSubjectPublicKeyInfo()), key);
    }
}

