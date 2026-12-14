// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using SilentGuard.Core.Interfaces;
using SilentGuard.Core.Models;
using Forms = System.Windows.Forms;

namespace SilentGuard.Desktop.Services;

/// <summary>Notification-area icon with a context menu; also the app's notification sink (balloon/toast).</summary>
public sealed class TrayService : INotificationSink, IDisposable
{
    private Forms.NotifyIcon? _icon;

    public event EventHandler? OpenRequested;
    public event EventHandler? QuickScanRequested;
    public event EventHandler? ExitRequested;

    public void Initialize()
    {
        if (_icon is not null)
        {
            return;
        }

        var menu = new Forms.ContextMenuStrip { RightToLeft = Forms.RightToLeft.Yes };
        menu.Items.Add("فتح SILENT GUARD", null, (_, _) => OpenRequested?.Invoke(this, EventArgs.Empty));
        menu.Items.Add("فحص سريع", null, (_, _) => QuickScanRequested?.Invoke(this, EventArgs.Empty));
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add("خروج", null, (_, _) => ExitRequested?.Invoke(this, EventArgs.Empty));

        using var stream = System.Windows.Application.GetResourceStream(new Uri("pack://application:,,,/Assets/silentguard.ico"))?.Stream;
        _icon = new Forms.NotifyIcon
        {
            Text = "SILENT GUARD",
            Icon = stream is null ? System.Drawing.SystemIcons.Shield : new System.Drawing.Icon(stream),
            ContextMenuStrip = menu,
            Visible = true,
        };
        _icon.DoubleClick += (_, _) => OpenRequested?.Invoke(this, EventArgs.Empty);
    }

    public void Notify(string title, string message, Severity severity)
    {
        var icon = _icon;
        if (icon is null)
        {
            return;
        }

        var tipIcon = severity >= Severity.High ? Forms.ToolTipIcon.Error
            : severity >= Severity.Medium ? Forms.ToolTipIcon.Warning
            : Forms.ToolTipIcon.Info;
        System.Windows.Application.Current?.Dispatcher.InvokeAsync(() => icon.ShowBalloonTip(5000, title, message, tipIcon));
    }

    public void Dispose()
    {
        if (_icon is not null)
        {
            _icon.Visible = false;
            _icon.Dispose();
            _icon = null;
        }
    }
}
