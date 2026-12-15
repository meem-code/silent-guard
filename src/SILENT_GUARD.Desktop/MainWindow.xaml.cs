// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Diagnostics;
using System.Windows;
using System.Windows.Navigation;

namespace SilentGuard.Desktop;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        IsVisibleChanged += (_, _) => ReportVisibility();
        StateChanged += (_, _) => ReportVisibility();
        DataContextChanged += (_, _) => ReportVisibility();
    }

    private void ReportVisibility() =>
        (DataContext as ViewModels.MainViewModel)?.SetWindowVisible(IsVisible && WindowState != WindowState.Minimized);

    private const string OwnerPage = "https://www.facebook.com/meem.code/";

    private void OnOwnerLink(object sender, RequestNavigateEventArgs e)
    {
        // Only the fixed, known HTTPS address is ever opened.
        if (e.Uri.AbsoluteUri == OwnerPage)
        {
            Process.Start(new ProcessStartInfo(OwnerPage) { UseShellExecute = true });
        }

        e.Handled = true;
    }
}
