// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Windows;
using Microsoft.Win32;

namespace SilentGuard.Desktop.Services;

/// <summary>Marshals work to the UI thread.</summary>
public static class Ui
{
    public static void Post(Action action)
    {
        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is null || dispatcher.CheckAccess())
        {
            action();
        }
        else
        {
            dispatcher.InvokeAsync(action);
        }
    }
}

/// <summary>Localized string lookup (resource dictionaries Strings.ar.xaml / Strings.en.xaml).</summary>
public static class L
{
    public static string Get(string key) => Application.Current?.TryFindResource(key) as string ?? key;
}

public sealed class LocalizationService
{
    public static LocalizationService Instance { get; } = new();

    public string Language { get; private set; } = "ar";

    public event EventHandler? LanguageChanged;

    public void Apply(string language)
    {
        language = language == "en" ? "en" : "ar";
        var app = Application.Current;
        var dicts = app.Resources.MergedDictionaries;
        var old = dicts.FirstOrDefault(d => d.Source?.OriginalString.Contains("Strings.", StringComparison.Ordinal) == true);
        var fresh = new ResourceDictionary { Source = new Uri($"pack://application:,,,/Resources/Strings.{language}.xaml") };
        if (old is not null)
        {
            dicts[dicts.IndexOf(old)] = fresh;
        }
        else
        {
            dicts.Add(fresh);
        }

        Language = language;
        var flow = language == "ar" ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;
        foreach (Window w in app.Windows)
        {
            w.FlowDirection = flow;
        }

        LanguageChanged?.Invoke(this, EventArgs.Empty);
    }

    public FlowDirection Flow => Language == "ar" ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;
}

/// <summary>Dialogs with right-to-left reading order for Arabic.</summary>
public static class Dialogs
{
    private static MessageBoxOptions Options =>
        LocalizationService.Instance.Language == "ar" ? MessageBoxOptions.RtlReading | MessageBoxOptions.RightAlign : MessageBoxOptions.None;

    public static bool Confirm(string message, string title = "SILENT GUARD") =>
        MessageBox.Show(Application.Current.MainWindow!, message, title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No, Options) == MessageBoxResult.Yes;

    public static void Info(string message, string title = "SILENT GUARD") =>
        MessageBox.Show(Application.Current.MainWindow!, message, title, MessageBoxButton.OK, MessageBoxImage.Information, MessageBoxResult.OK, Options);

    public static void Error(string message, string title = "SILENT GUARD") =>
        MessageBox.Show(Application.Current.MainWindow!, message, title, MessageBoxButton.OK, MessageBoxImage.Error, MessageBoxResult.OK, Options);

    public static string? PickFolder()
    {
        var dlg = new OpenFolderDialog { Multiselect = false };
        return dlg.ShowDialog() == true ? dlg.FolderName : null;
    }

    public static string[]? PickFiles()
    {
        var dlg = new OpenFileDialog { Multiselect = true, CheckFileExists = true };
        return dlg.ShowDialog() == true ? dlg.FileNames : null;
    }

    public static string? SaveFile(string defaultName, string filter)
    {
        var dlg = new SaveFileDialog { FileName = defaultName, Filter = filter, AddExtension = true, OverwritePrompt = true };
        return dlg.ShowDialog() == true ? dlg.FileName : null;
    }
}
