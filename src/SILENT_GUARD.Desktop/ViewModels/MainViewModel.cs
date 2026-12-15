// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using CommunityToolkit.Mvvm.ComponentModel;
using SilentGuard.Core.Models;
using SilentGuard.Desktop.Services;

namespace SilentGuard.Desktop.ViewModels;

public sealed partial class NavItem : ObservableObject
{
    public NavItem(string titleKey, string glyph, object viewModel)
    {
        TitleKey = titleKey;
        Glyph = glyph;
        ViewModel = viewModel;
        Refresh();
    }

    public string TitleKey { get; }
    public string Glyph { get; }
    public object ViewModel { get; }

    [ObservableProperty]
    private string _title = string.Empty;

    public void Refresh() => Title = L.Get(TitleKey);
}

public sealed partial class MainViewModel : ObservableObject
{
    private readonly AppHost _host;

    public MainViewModel(AppHost host)
    {
        _host = host;
        Quarantine = new QuarantineViewModel(host);
        Threats = new ThreatsViewModel(host, Quarantine);
        Scan = new ScanViewModel(host, Quarantine, Threats);
        Dashboard = new DashboardViewModel(host, this);
        Protection = new ProtectionViewModel(host);
        Updates = new UpdatesViewModel(host);
        Reports = new ReportsViewModel(host);
        Settings = new SettingsViewModel(host);

        Items =
        [
            new NavItem("Nav.Dashboard", "", Dashboard),
            new NavItem("Nav.Scan", "", Scan),
            new NavItem("Nav.Protection", "", Protection),
            new NavItem("Nav.Quarantine", "", Quarantine),
            new NavItem("Nav.Threats", "", Threats),
            new NavItem("Nav.Updates", "", Updates),
            new NavItem("Nav.Reports", "", Reports),
            new NavItem("Nav.Settings", "", Settings),
        ];
        _selected = Items[0];
        LocalizationService.Instance.LanguageChanged += (_, _) =>
        {
            foreach (var i in Items)
            {
                i.Refresh();
            }
        };
    }

    public ObservableCollection<NavItem> Items { get; }
    public DashboardViewModel Dashboard { get; }
    public ScanViewModel Scan { get; }
    public ProtectionViewModel Protection { get; }
    public QuarantineViewModel Quarantine { get; }
    public ThreatsViewModel Threats { get; }
    public UpdatesViewModel Updates { get; }
    public ReportsViewModel Reports { get; }
    public SettingsViewModel Settings { get; }

    [ObservableProperty]
    private NavItem? _selected;

    private bool _windowVisible;

    /// <summary>Called by the window when it is shown, hidden to the tray, minimised or restored.</summary>
    public void SetWindowVisible(bool visible)
    {
        _windowVisible = visible;
        UpdateActivity();
    }

    private void UpdateActivity()
    {
        Dashboard.SetActive(_windowVisible && ReferenceEquals(Selected?.ViewModel, Dashboard));
        Protection.SetActive(_windowVisible && ReferenceEquals(Selected?.ViewModel, Protection));
    }

    partial void OnSelectedChanged(NavItem? value)
    {
        UpdateActivity();
        if (value?.ViewModel is IRefreshable r)
        {
            _ = r.RefreshAsync();
        }
    }

    public void Navigate(object viewModel) => Selected = Items.First(i => ReferenceEquals(i.ViewModel, viewModel));

    public async Task StartScheduledScanAsync(ScanKind kind)
    {
        if (Scan.IsScanning)
        {
            return;
        }

        await Scan.StartPredefinedAsync(kind == ScanKind.Full ? ScanKind.Full : ScanKind.Quick, scheduled: true).ConfigureAwait(true);
    }

    public Task InitializeAsync() => Dashboard.RefreshAsync();
}

public interface IRefreshable
{
    Task RefreshAsync();
}
