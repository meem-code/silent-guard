// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using SilentGuard.Core.Models;
using SilentGuard.Infrastructure.Reporting;

namespace SilentGuard.Desktop.Converters;

public sealed class VerdictToBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        ScanVerdict.Threat => Res("DangerBrush"),
        ScanVerdict.Suspicious => Res("WarningBrush"),
        ScanVerdict.Error => Res("DangerBrush"),
        ScanVerdict.Unknown => Res("InfoBrush"),
        ScanVerdict.Clean => Res("GreenLightBrush"),
        Severity.Critical or Severity.High => Res("DangerBrush"),
        Severity.Medium => Res("WarningBrush"),
        Severity => Res("InfoBrush"),
        true => Res("GreenLightBrush"),
        false => Res("DangerBrush"),
        _ => Res("MutedBrush"),
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();

    private static object Res(string key) => Application.Current.TryFindResource(key) ?? Brushes.Gray;
}

public sealed class EnumTextConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        ScanVerdict v => VerdictText.Arabic(v),
        Severity s => VerdictText.Arabic(s),
        ScanKind k => VerdictText.Arabic(k),
        ScanState st => VerdictText.Arabic(st),
        ThreatStatus t => t switch
        {
            ThreatStatus.Detected => "بانتظار إجراء",
            ThreatStatus.Quarantined => "معزول",
            ThreatStatus.Restored => "مستعاد",
            ThreatStatus.Deleted => "محذوف",
            ThreatStatus.Ignored => "متجاهل",
            ThreatStatus.Excluded => "مستثنى",
            _ => t.ToString(),
        },
        _ => value?.ToString() ?? string.Empty,
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

public sealed class BytesConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var bytes = System.Convert.ToDouble(value, CultureInfo.InvariantCulture);
        string[] units = ["B", "KB", "MB", "GB", "TB"];
        var i = 0;
        while (bytes >= 1024 && i < units.Length - 1)
        {
            bytes /= 1024;
            i++;
        }

        return string.Create(CultureInfo.InvariantCulture, $"{bytes:0.#} {units[i]}");
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

public sealed class LocalTimeConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        DateTimeOffset d => d.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
        _ => string.Empty,
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

public sealed class BoolToVisibilityConverter : IValueConverter
{
    public bool Invert { get; set; }

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        (value is true) ^ Invert ? Visibility.Visible : Visibility.Collapsed;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

public sealed class JoinConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is IEnumerable<string> list ? string.Join(" • ", list) : string.Empty;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

public sealed class BoolMarkConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value is true ? "✓" : "✗";

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}
