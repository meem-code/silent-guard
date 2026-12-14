// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

namespace SilentGuard.Infrastructure.Services;

/// <summary>Builds the list of locations for the predefined scan types.</summary>
public static class ScanTargets
{
    /// <summary>Locations where malware typically lands or persists. Scanned with limited depth.</summary>
    public static IReadOnlyList<string> QuickScan()
    {
        var list = new List<string>();
        void Add(string? p)
        {
            if (!string.IsNullOrWhiteSpace(p) && Directory.Exists(p) && !list.Contains(p, StringComparer.OrdinalIgnoreCase))
            {
                list.Add(p);
            }
        }

        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        Add(Path.GetTempPath());
        Add(Path.Combine(profile, "Downloads"));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.Startup));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup));

        if (OperatingSystem.IsWindows())
        {
            var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            Add(Path.Combine(appData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"));
            Add(Path.Combine(local, "Temp"));
            Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp"));
            Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData) is { Length: > 0 } pd
                ? Path.Combine(pd, "Microsoft", "Windows", "Start Menu", "Programs", "StartUp")
                : null);
        }

        return list;
    }

    public const int QuickScanMaxDepth = 3;

    public static IReadOnlyList<string> FullScan() =>
        DriveInfo.GetDrives()
            .Where(d => d.IsReady && d.DriveType is DriveType.Fixed or DriveType.Removable)
            .Select(d => d.RootDirectory.FullName)
            .ToList();

    public static IReadOnlyList<DriveInfo> RemovableDrives() =>
        DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Removable).ToList();
}
