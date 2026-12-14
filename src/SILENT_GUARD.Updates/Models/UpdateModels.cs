// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Text.Json.Serialization;

namespace SilentGuard.Updates.Models;

public enum UpdateOutcome
{
    Updated,
    UpToDate,
    Offline,
    Rejected,
    Failed,
    NotConfigured,
}

public sealed record UpdateResult(string Component, UpdateOutcome Outcome, string Message, string? Version = null)
{
    public bool Success => Outcome is UpdateOutcome.Updated or UpdateOutcome.UpToDate;
}

/// <summary>Signed description of a YARA rules package. The signature covers the exact manifest bytes.</summary>
public sealed record RulesManifest
{
    [JsonPropertyName("version")]
    public required string Version { get; init; }

    [JsonPropertyName("created")]
    public DateTimeOffset Created { get; init; }

    [JsonPropertyName("package")]
    public required string Package { get; init; }

    [JsonPropertyName("sha256")]
    public required string Sha256 { get; init; }

    [JsonPropertyName("files")]
    public IReadOnlyList<RulesManifestFile> Files { get; init; } = [];
}

public sealed record RulesManifestFile(
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("sha256")] string Sha256);
