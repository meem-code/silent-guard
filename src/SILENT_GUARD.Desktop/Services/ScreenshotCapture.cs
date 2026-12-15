// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using SilentGuard.Core.Models;
using SilentGuard.Desktop.ViewModels;

namespace SilentGuard.Desktop.Services;

/// <summary>
/// Documentation/marketing capture mode: <c>SilentGuard.exe --capture &lt;outDir&gt; [--capture-scan &lt;folder&gt;]</c>.
/// Drives the real app through its real features (signature update, folder scan, quarantine) and renders each page
/// to PNG at full window size. Nothing is staged or faked: the screenshots show actual results.
/// </summary>
public static class ScreenshotCapture
{
    public static async Task RunAsync(MainViewModel main, Window window, string outDir, string? scanFolder)
    {
        Directory.CreateDirectory(outDir);
        var log = new List<string>();
        window.WindowState = WindowState.Normal;
        window.Width = 1280;
        window.Height = 800;
        window.Show();

        // 1) Real signature update (freshclam).
        main.Navigate(main.Updates);
        await main.Updates.UpdateNowCommand.ExecuteAsync(null).ConfigureAwait(true);
        log.Add("update: " + main.Updates.ResultText.Replace('\n', ' '));

        // 2) Real scan of the demo folder.
        if (scanFolder is not null && Directory.Exists(scanFolder))
        {
            main.Navigate(main.Scan);
            await main.Scan.ScanFolderAsync(scanFolder).ConfigureAwait(true);
            log.Add("scan: " + main.Scan.StatusText.Replace('\n', ' '));
            await CaptureAsync(window, Path.Combine(outDir, "02-scan.png")).ConfigureAwait(true);

            // 3) Quarantine confirmed threats only (never "suspicious").
            foreach (var r in main.Scan.Findings.Where(f => f.Verdict == ScanVerdict.Threat).ToList())
            {
                try
                {
                    await main.Quarantine.QuarantineFileAsync(r.Path, r.ThreatName, r.Sha256).ConfigureAwait(true);
                    log.Add("quarantined: " + r.Path);
                }
                catch (Exception ex)
                {
                    log.Add("quarantine failed: " + ex.Message);
                }
            }
        }

        await PageAsync(main, main.Quarantine, window, outDir, "03-quarantine.png").ConfigureAwait(true);
        await PageAsync(main, main.Threats, window, outDir, "04-threats.png").ConfigureAwait(true);
        await PageAsync(main, main.Protection, window, outDir, "05-protection.png").ConfigureAwait(true);
        await PageAsync(main, main.Reports, window, outDir, "06-reports.png").ConfigureAwait(true);
        await PageAsync(main, main.Updates, window, outDir, "07-updates.png").ConfigureAwait(true);
        await PageAsync(main, main.Settings, window, outDir, "08-settings.png").ConfigureAwait(true);

        main.Navigate(main.Dashboard);
        await main.Dashboard.RefreshAsync().ConfigureAwait(true);
        await Task.Delay(TimeSpan.FromSeconds(8)).ConfigureAwait(true); // let the live charts collect a few samples
        await CaptureAsync(window, Path.Combine(outDir, "01-dashboard.png")).ConfigureAwait(true);

        await File.WriteAllLinesAsync(Path.Combine(outDir, "capture-log.txt"), log).ConfigureAwait(true);
    }

    private static async Task PageAsync(MainViewModel main, object page, Window window, string outDir, string file)
    {
        main.Navigate(page);
        if (page is IRefreshable r)
        {
            await r.RefreshAsync().ConfigureAwait(true);
        }

        await CaptureAsync(window, Path.Combine(outDir, file)).ConfigureAwait(true);
    }

    private static async Task CaptureAsync(Window window, string path)
    {
        await Task.Delay(1500).ConfigureAwait(true); // layout + data binding settle
        window.UpdateLayout();
        if (window.Content is not FrameworkElement content || content.ActualWidth < 1)
        {
            return;
        }

        // Lay the page out at a fixed 1280x800 regardless of the machine's screen size, then restore.
        var w = 1280.0;
        var h = 800.0;
        content.Measure(new Size(w, h));
        content.Arrange(new Rect(0, 0, w, h));
        content.UpdateLayout();
        await Task.Delay(500).ConfigureAwait(true);
        var dpi = VisualTreeHelper.GetDpi(window);
        var visual = new DrawingVisual();
        using (var dc = visual.RenderOpen())
        {
            dc.DrawRectangle(window.Background, null, new Rect(0, 0, w, h)); // window background is not part of Content

            // The window's right-to-left mirroring is not carried by a VisualBrush of its content: re-apply it.
            if (window.FlowDirection == FlowDirection.RightToLeft)
            {
                dc.PushTransform(new ScaleTransform(-1, 1, w / 2, 0));
            }

            dc.DrawRectangle(new VisualBrush(content), null, new Rect(0, 0, w, h));
        }

        var bmp = new RenderTargetBitmap((int)Math.Ceiling(w * dpi.DpiScaleX), (int)Math.Ceiling(h * dpi.DpiScaleY),
            dpi.PixelsPerInchX, dpi.PixelsPerInchY, PixelFormats.Pbgra32);
        bmp.Render(visual);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bmp));
        await using var fs = File.Create(path);
        encoder.Save(fs);
        content.InvalidateMeasure();
        window.UpdateLayout();
    }
}
