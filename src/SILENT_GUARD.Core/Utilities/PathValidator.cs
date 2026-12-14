// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

namespace SilentGuard.Core.Utilities;

/// <summary>Path validation helpers that defend against traversal, device paths and malformed input.</summary>
public static class PathValidator
{
    private static readonly StringComparison PathComparison =
        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    /// <summary>
    /// Normalises a user-supplied path to a full, rooted path. Throws <see cref="ArgumentException"/>
    /// for empty paths, embedded NULs, device namespaces (\\.\) or non-rooted input.
    /// </summary>
    public static string NormalizeUserPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new ArgumentException("المسار فارغ.", nameof(path));
        }

        if (path.Contains('\0', StringComparison.Ordinal))
        {
            throw new ArgumentException("المسار يحتوي على أحرف غير صالحة.", nameof(path));
        }

        var trimmed = path.Trim().Trim('"');
        if (trimmed.StartsWith(@"\\.\", StringComparison.Ordinal) ||
            trimmed.StartsWith(@"\\?\GLOBALROOT", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("مسارات الأجهزة غير مسموحة.", nameof(path));
        }

        if (!Path.IsPathFullyQualified(trimmed))
        {
            throw new ArgumentException("يجب أن يكون المسار كاملاً (مطلقاً).", nameof(path));
        }

        if (trimmed.IndexOfAny(Path.GetInvalidPathChars()) >= 0)
        {
            throw new ArgumentException("المسار يحتوي على أحرف غير صالحة.", nameof(path));
        }

        return Path.GetFullPath(trimmed);
    }

    /// <summary>Returns true when <paramref name="candidate"/> resolves inside <paramref name="root"/>.</summary>
    public static bool IsWithin(string root, string candidate)
    {
        var fullRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root)) + Path.DirectorySeparatorChar;
        var fullCandidate = Path.GetFullPath(candidate);
        return fullCandidate.StartsWith(fullRoot, PathComparison);
    }

    /// <summary>Combines <paramref name="root"/> and a relative name, rejecting anything that escapes the root.</summary>
    public static string SafeCombine(string root, string relative)
    {
        if (string.IsNullOrEmpty(relative) || Path.IsPathRooted(relative) || relative.Contains('\0', StringComparison.Ordinal))
        {
            throw new UnauthorizedAccessException($"اسم ملف غير آمن: {relative}");
        }

        var combined = Path.GetFullPath(Path.Combine(root, relative));
        if (!IsWithin(root, combined))
        {
            throw new UnauthorizedAccessException($"محاولة تجاوز المسار (Path Traversal): {relative}");
        }

        return combined;
    }

    public static bool PathEquals(string a, string b) =>
        string.Equals(Path.GetFullPath(a), Path.GetFullPath(b), PathComparison);

    public static StringComparer Comparer =>
        OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
}
