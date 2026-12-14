// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.IO.Enumeration;

namespace SilentGuard.Infrastructure.Services;

/// <summary>
/// Lazily enumerates files under scan targets. Inaccessible directories are skipped (and counted),
/// reparse points are not followed to avoid loops and double-scanning.
/// </summary>
public sealed class FileEnumerator
{
    private int _inaccessibleDirectories;

    public int InaccessibleDirectories => _inaccessibleDirectories;

    public IEnumerable<string> Enumerate(IEnumerable<string> targets, ExclusionMatcher exclusions, int maxDepth = int.MaxValue, CancellationToken ct = default)
    {
        var seen = new HashSet<string>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        foreach (var target in targets)
        {
            ct.ThrowIfCancellationRequested();
            if (File.Exists(target))
            {
                var full = Path.GetFullPath(target);
                if (!exclusions.IsPathExcluded(full) && seen.Add(full))
                {
                    yield return full;
                }

                continue;
            }

            if (!Directory.Exists(target))
            {
                continue;
            }

            foreach (var file in EnumerateDirectory(target, exclusions, maxDepth, ct))
            {
                if (seen.Add(file))
                {
                    yield return file;
                }
            }
        }
    }

    private IEnumerable<string> EnumerateDirectory(string root, ExclusionMatcher exclusions, int maxDepth, CancellationToken ct)
    {
        var options = new EnumerationOptions
        {
            RecurseSubdirectories = false,
            IgnoreInaccessible = true,
            AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.Device | FileAttributes.Offline,
            ReturnSpecialDirectories = false,
        };

        var stack = new Stack<(string Dir, int Depth)>();
        stack.Push((Path.GetFullPath(root), 0));
        while (stack.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var (dir, depth) = stack.Pop();
            if (exclusions.IsPathExcluded(dir))
            {
                continue;
            }

            List<(string Path, bool IsDir)> entries;
            try
            {
                entries = new FileSystemEnumerable<(string, bool)>(
                    dir,
                    (ref FileSystemEntry e) => (e.ToFullPath(), e.IsDirectory),
                    options).ToList();
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException)
            {
                Interlocked.Increment(ref _inaccessibleDirectories);
                continue;
            }

            foreach (var (path, isDir) in entries)
            {
                if (isDir)
                {
                    if (depth + 1 <= maxDepth)
                    {
                        stack.Push((path, depth + 1));
                    }
                }
                else if (!exclusions.IsPathExcluded(path))
                {
                    yield return path;
                }
            }
        }
    }
}
