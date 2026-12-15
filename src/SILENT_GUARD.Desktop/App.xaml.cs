// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Windows;
using System.Windows.Threading;
using SilentGuard.Desktop.Services;
using SilentGuard.Desktop.ViewModels;

namespace SilentGuard.Desktop;

public partial class App : Application
{
    private const string MutexName = @"Local\SilentGuard.Desktop.SingleInstance";
    private Mutex? _singleInstance;
    private AppHost? _host;
    private SchedulerService? _scheduler;
    private MainWindow? _window;
    private bool _exiting;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        _singleInstance = new Mutex(initiallyOwned: true, MutexName, out var isNew);
        if (!isNew)
        {
            MessageBox.Show("SILENT GUARD يعمل بالفعل. افتحه من أيقونة شريط المهام.", "SILENT GUARD",
                MessageBoxButton.OK, MessageBoxImage.Information, MessageBoxResult.OK, MessageBoxOptions.RtlReading | MessageBoxOptions.RightAlign);
            Shutdown();
            return;
        }

        DispatcherUnhandledException += OnUnhandled;
        try
        {
            _host = await AppHost.CreateAsync().ConfigureAwait(true);
        }
        catch (Exception ex)
        {
            MessageBox.Show("تعذّر بدء SILENT GUARD:\n" + ex.Message, "SILENT GUARD", MessageBoxButton.OK, MessageBoxImage.Error,
                MessageBoxResult.OK, MessageBoxOptions.RtlReading | MessageBoxOptions.RightAlign);
            Shutdown(1);
            return;
        }

        LocalizationService.Instance.Apply(_host.Settings.Language);
        var main = new MainViewModel(_host);
        _window = new MainWindow { DataContext = main, FlowDirection = LocalizationService.Instance.Flow };
        MainWindow = _window;
        _window.Closing += (_, args) =>
        {
            if (!_exiting)
            {
                // Closing the window keeps protection running in the notification area.
                args.Cancel = true;
                _window.Hide();
            }
        };

        _host.Tray.Initialize();
        _host.Tray.OpenRequested += (_, _) => ShowMain();
        _host.Tray.QuickScanRequested += async (_, _) =>
        {
            ShowMain();
            main.Navigate(main.Scan);
            await main.Scan.StartPredefinedAsync(Core.Models.ScanKind.Quick).ConfigureAwait(true);
        };
        _host.Tray.ExitRequested += async (_, _) => await ExitAsync().ConfigureAwait(true);

        var minimized = e.Args.Contains("--minimized", StringComparer.OrdinalIgnoreCase);
        if (!minimized)
        {
            _window.Show();
        }

        await _host.StartAsync().ConfigureAwait(true);
        _scheduler = new SchedulerService(_host.SettingsStore, () => _host.Settings,
            kind => Dispatcher.InvokeAsync(() => main.StartScheduledScanAsync(kind)).Task.Unwrap());
        _scheduler.Start();
        await main.InitializeAsync().ConfigureAwait(true);

        var captureDir = ArgValue(e.Args, "--capture");
        if (captureDir is not null)
        {
            try
            {
                await ScreenshotCapture.RunAsync(main, _window, captureDir, ArgValue(e.Args, "--capture-scan")).ConfigureAwait(true);
            }
            finally
            {
                await ExitAsync().ConfigureAwait(true);
            }
        }
    }

    private static string? ArgValue(string[] args, string name)
    {
        var i = Array.FindIndex(args, a => a.Equals(name, StringComparison.OrdinalIgnoreCase));
        return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
    }

    private void ShowMain()
    {
        if (_window is null)
        {
            return;
        }

        _window.Show();
        if (_window.WindowState == WindowState.Minimized)
        {
            _window.WindowState = WindowState.Normal;
        }

        _window.Activate();
    }

    private async Task ExitAsync()
    {
        _exiting = true;
        _scheduler?.Dispose();
        if (_host is not null)
        {
            await _host.DisposeAsync().ConfigureAwait(true);
        }

        _window?.Close();
        Shutdown();
    }

    private void OnUnhandled(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        MessageBox.Show("حدث خطأ غير متوقع:\n" + e.Exception.Message, "SILENT GUARD", MessageBoxButton.OK, MessageBoxImage.Error,
            MessageBoxResult.OK, MessageBoxOptions.RtlReading | MessageBoxOptions.RightAlign);
        e.Handled = true;
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _singleInstance?.Dispose();
        base.OnExit(e);
    }
}
