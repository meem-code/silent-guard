// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

namespace SilentGuard.Infrastructure;

/// <summary>
/// Central definition of every directory the application uses.
/// Install directory (read-only for users): engines and bundled rules.
/// Data directory (per user, %LocalAppData%\SilentGuard): database, quarantine vault, signatures, logs.
/// </summary>
public sealed class AppPaths
{
    public AppPaths(string? dataRoot = null, string? installRoot = null)
    {
        InstallDirectory = installRoot ?? AppContext.BaseDirectory;
        DataDirectory = dataRoot ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData,
                Environment.SpecialFolderOption.Create),
            "SilentGuard");
    }

    public string InstallDirectory { get; }
    public string DataDirectory { get; }

    public string DatabasePath => Path.Combine(DataDirectory, "silentguard.db");
    public string QuarantineDirectory => Path.Combine(DataDirectory, "Quarantine");
    public string QuarantineKeyPath => Path.Combine(DataDirectory, "quarantine.key");
    public string LogsDirectory => Path.Combine(DataDirectory, "Logs");
    public string ReportsDirectory => Path.Combine(DataDirectory, "Reports");

    /// <summary>ClamAV signature database directory (written by freshclam).</summary>
    public string ClamAvDatabaseDirectory => Path.Combine(DataDirectory, "ClamAV", "db");
    public string ClamAvConfigDirectory => Path.Combine(DataDirectory, "ClamAV", "conf");

    /// <summary>ClamAV binaries shipped with the installer.</summary>
    public string BundledClamAvDirectory => Path.Combine(InstallDirectory, "engines", "clamav");

    public string BundledYaraExecutable => Path.Combine(InstallDirectory, "engines", "yara-x",
        OperatingSystem.IsWindows() ? "yr.exe" : "yr");

    public string BundledRulesDirectory => Path.Combine(InstallDirectory, "rules");
    public string ActiveRulesDirectory => Path.Combine(DataDirectory, "Rules", "active");
    public string RulesStagingDirectory => Path.Combine(DataDirectory, "Rules", "staging");
    public string RulesBackupDirectory => Path.Combine(DataDirectory, "Rules", "backup");

    public void EnsureCreated()
    {
        foreach (var dir in new[]
                 {
                     DataDirectory, QuarantineDirectory, LogsDirectory, ReportsDirectory,
                     ClamAvDatabaseDirectory, ClamAvConfigDirectory,
                 })
        {
            Directory.CreateDirectory(dir);
        }
    }

    /// <summary>Locates an executable: bundled copy first, then well-known install locations, then PATH.</summary>
    public static string? FindExecutable(string name, params string[] preferredDirectories)
    {
        var fileName = OperatingSystem.IsWindows() && !name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            ? name + ".exe"
            : name;

        foreach (var dir in preferredDirectories)
        {
            if (string.IsNullOrEmpty(dir))
            {
                continue;
            }

            var candidate = Path.Combine(dir, fileName);
            if (File.Exists(candidate))
            {
                return Path.GetFullPath(candidate);
            }
        }

        var pathVar = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        foreach (var dir in pathVar.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            try
            {
                if (!Path.IsPathFullyQualified(dir))
                {
                    continue; // never resolve executables from relative PATH entries
                }

                var candidate = Path.Combine(dir, fileName);
                if (File.Exists(candidate))
                {
                    return Path.GetFullPath(candidate);
                }
            }
            catch (ArgumentException)
            {
                // ignore malformed PATH entries
            }
        }

        return null;
    }
}
