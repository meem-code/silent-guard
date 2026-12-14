// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using SilentGuard.Core.Models;
using SilentGuard.Core.Utilities;

namespace SilentGuard.Infrastructure.Services;

/// <summary>User-defined exclusions: folder prefixes, extensions and specific hashes.</summary>
public sealed class ExclusionMatcher
{
    private readonly string[] _folders;
    private readonly HashSet<string> _extensions;
    private readonly HashSet<string> _hashes;
    private readonly StringComparison _cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    public ExclusionMatcher(IEnumerable<string> folders, IEnumerable<string> extensions, IEnumerable<string> hashes)
    {
        _folders = folders
            .Where(f => !string.IsNullOrWhiteSpace(f))
            .Select(f =>
            {
                try
                {
                    return Path.TrimEndingDirectorySeparator(PathValidator.NormalizeUserPath(f));
                }
                catch (ArgumentException)
                {
                    return null;
                }
            })
            .Where(f => f is not null)
            .Cast<string>()
            .ToArray();
        _extensions = new HashSet<string>(
            extensions.Where(e => !string.IsNullOrWhiteSpace(e))
                .Select(e => e.Trim().StartsWith('.') ? e.Trim() : "." + e.Trim()),
            StringComparer.OrdinalIgnoreCase);
        _hashes = new HashSet<string>(hashes.Where(h => !string.IsNullOrWhiteSpace(h)).Select(h => h.Trim()),
            StringComparer.OrdinalIgnoreCase);
    }

    public static ExclusionMatcher FromSettings(AppSettings s) =>
        new(s.ExcludedPaths, s.ExcludedExtensions, s.ExcludedSha256);

    public static ExclusionMatcher None { get; } = new([], [], []);

    public bool IsPathExcluded(string fullPath)
    {
        foreach (var folder in _folders)
        {
            if (fullPath.Equals(folder, _cmp) ||
                fullPath.StartsWith(folder + Path.DirectorySeparatorChar, _cmp))
            {
                return true;
            }
        }

        var ext = Path.GetExtension(fullPath);
        return ext.Length > 0 && _extensions.Contains(ext);
    }

    public bool IsHashExcluded(string? sha256) => sha256 is not null && _hashes.Contains(sha256);
}
