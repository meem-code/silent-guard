// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

namespace SilentGuard.Scanner.Services;

/// <summary>Pause/resume handle for a running scan. Cancellation is done through the CancellationToken.</summary>
public sealed class ScanControl
{
    private volatile TaskCompletionSource _resumeSignal = CompletedSource();
    private readonly object _gate = new();

    public bool IsPaused { get; private set; }

    public event EventHandler<bool>? PausedChanged;

    public void Pause()
    {
        lock (_gate)
        {
            if (IsPaused)
            {
                return;
            }

            IsPaused = true;
            _resumeSignal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        }

        PausedChanged?.Invoke(this, true);
    }

    public void Resume()
    {
        lock (_gate)
        {
            if (!IsPaused)
            {
                return;
            }

            IsPaused = false;
            _resumeSignal.TrySetResult();
        }

        PausedChanged?.Invoke(this, false);
    }

    public Task WaitIfPausedAsync(CancellationToken ct) => _resumeSignal.Task.WaitAsync(ct);

    private static TaskCompletionSource CompletedSource()
    {
        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        tcs.SetResult();
        return tcs;
    }
}
