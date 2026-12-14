// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Diagnostics;
using System.Text;

namespace SilentGuard.Infrastructure.Services;

public sealed record ProcessSpec
{
    /// <summary>Absolute path of the executable. Never a shell; never resolved from user input.</summary>
    public required string FileName { get; init; }

    /// <summary>Arguments passed individually (no string concatenation, no shell parsing).</summary>
    public IReadOnlyList<string> Arguments { get; init; } = [];

    public TimeSpan Timeout { get; init; } = TimeSpan.FromMinutes(2);
    public bool LowPriority { get; init; }
    public string? WorkingDirectory { get; init; }
    public Action<string>? OnStdOutLine { get; init; }
    public int MaxCapturedChars { get; init; } = 4 * 1024 * 1024;
}

public sealed record ProcessResult(int ExitCode, string StdOut, string StdErr, bool TimedOut, bool Cancelled)
{
    public bool Succeeded => !TimedOut && !Cancelled && ExitCode == 0;
}

public interface IProcessRunner
{
    Task<ProcessResult> RunAsync(ProcessSpec spec, CancellationToken ct = default);
}

/// <summary>
/// Runs external engines (clamscan, freshclam, yr) safely:
/// UseShellExecute=false, ArgumentList (each argument escaped by the runtime),
/// absolute executable paths only, hard timeout with process-tree kill.
/// </summary>
public sealed class ProcessRunner : IProcessRunner
{
    public async Task<ProcessResult> RunAsync(ProcessSpec spec, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(spec);
        if (!Path.IsPathFullyQualified(spec.FileName))
        {
            throw new ArgumentException("Executable path must be absolute.", nameof(spec));
        }

        if (!File.Exists(spec.FileName))
        {
            throw new FileNotFoundException("Engine executable not found.", spec.FileName);
        }

        var psi = new ProcessStartInfo
        {
            FileName = spec.FileName,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = false,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            WorkingDirectory = spec.WorkingDirectory ?? Path.GetDirectoryName(spec.FileName)!,
        };
        foreach (var arg in spec.Arguments)
        {
            psi.ArgumentList.Add(arg);
        }

        using var process = new Process { StartInfo = psi, EnableRaisingEvents = true };
        var stdout = new StringBuilder();
        var stderr = new StringBuilder();
        var stdoutDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var stderrDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        process.OutputDataReceived += (_, e) =>
        {
            if (e.Data is null)
            {
                stdoutDone.TrySetResult();
                return;
            }

            lock (stdout)
            {
                if (stdout.Length < spec.MaxCapturedChars)
                {
                    stdout.AppendLine(e.Data);
                }
            }

            try
            {
                spec.OnStdOutLine?.Invoke(e.Data);
            }
            catch
            {
                // a faulty observer must not kill the engine run
            }
        };
        process.ErrorDataReceived += (_, e) =>
        {
            if (e.Data is null)
            {
                stderrDone.TrySetResult();
                return;
            }

            lock (stderr)
            {
                if (stderr.Length < spec.MaxCapturedChars)
                {
                    stderr.AppendLine(e.Data);
                }
            }
        };

        process.Start();
        if (spec.LowPriority)
        {
            TrySetLowPriority(process);
        }

        process.BeginOutputReadLine();
        process.BeginErrorReadLine();

        using var timeoutCts = new CancellationTokenSource(spec.Timeout);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, timeoutCts.Token);
        var timedOut = false;
        var cancelled = false;
        try
        {
            await process.WaitForExitAsync(linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            timedOut = timeoutCts.IsCancellationRequested && !ct.IsCancellationRequested;
            cancelled = ct.IsCancellationRequested;
            KillQuietly(process);
            try
            {
                await process.WaitForExitAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(10), CancellationToken.None).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                // process refused to die; we still return
            }
        }

        // Drain asynchronous readers (bounded wait).
        await Task.WhenAny(Task.WhenAll(stdoutDone.Task, stderrDone.Task), Task.Delay(TimeSpan.FromSeconds(5), CancellationToken.None)).ConfigureAwait(false);

        int exitCode;
        try
        {
            exitCode = process.HasExited ? process.ExitCode : -1;
        }
        catch (InvalidOperationException)
        {
            exitCode = -1;
        }

        string outText, errText;
        lock (stdout)
        {
            outText = stdout.ToString();
        }

        lock (stderr)
        {
            errText = stderr.ToString();
        }

        return new ProcessResult(exitCode, outText, errText, timedOut, cancelled);
    }

    private static void KillQuietly(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch (InvalidOperationException)
        {
        }
        catch (System.ComponentModel.Win32Exception)
        {
        }
    }

    private static void TrySetLowPriority(Process process)
    {
        try
        {
            process.PriorityClass = ProcessPriorityClass.BelowNormal;
        }
        catch (Exception)
        {
            // Not fatal: e.g. insufficient rights or process already exited.
        }
    }
}
