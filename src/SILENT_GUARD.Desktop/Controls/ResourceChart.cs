// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
// SILENT GUARD Antivirus — proprietary software. See LICENSE. https://www.facebook.com/meem.code/

using System.Globalization;
using System.Windows;
using System.Windows.Media;

namespace SilentGuard.Desktop.Controls;

/// <summary>
/// Lightweight line chart (no third-party charting library): draws one series as a filled polyline.
/// Values are percentages (0-100) or an absolute series scaled to <see cref="Maximum"/>.
/// </summary>
public sealed class ResourceChart : FrameworkElement
{
    public static readonly DependencyProperty ValuesProperty = DependencyProperty.Register(
        nameof(Values), typeof(IReadOnlyList<double>), typeof(ResourceChart),
        new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty MaximumProperty = DependencyProperty.Register(
        nameof(Maximum), typeof(double), typeof(ResourceChart),
        new FrameworkPropertyMetadata(100.0, FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty StrokeProperty = DependencyProperty.Register(
        nameof(Stroke), typeof(Brush), typeof(ResourceChart),
        new FrameworkPropertyMetadata(Brushes.LimeGreen, FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty UnitProperty = DependencyProperty.Register(
        nameof(Unit), typeof(string), typeof(ResourceChart),
        new FrameworkPropertyMetadata("%", FrameworkPropertyMetadataOptions.AffectsRender));

    public ResourceChart()
    {
        // A time axis always runs left→right, and the value label must not be mirrored in RTL layouts.
        FlowDirection = FlowDirection.LeftToRight;
    }

    public IReadOnlyList<double>? Values
    {
        get => (IReadOnlyList<double>?)GetValue(ValuesProperty);
        set => SetValue(ValuesProperty, value);
    }

    public double Maximum
    {
        get => (double)GetValue(MaximumProperty);
        set => SetValue(MaximumProperty, value);
    }

    public Brush Stroke
    {
        get => (Brush)GetValue(StrokeProperty);
        set => SetValue(StrokeProperty, value);
    }

    public string Unit
    {
        get => (string)GetValue(UnitProperty);
        set => SetValue(UnitProperty, value);
    }

    protected override void OnRender(DrawingContext dc)
    {
        var w = ActualWidth;
        var h = ActualHeight;
        if (w <= 2 || h <= 2)
        {
            return;
        }

        var grid = new Pen(new SolidColorBrush(Color.FromArgb(40, 255, 255, 255)), 1);
        grid.Freeze();
        for (var i = 1; i < 4; i++)
        {
            var y = Math.Round(h * i / 4) + 0.5;
            dc.DrawLine(grid, new Point(0, y), new Point(w, y));
        }

        var values = Values;
        if (values is null || values.Count < 2)
        {
            return;
        }

        var max = Math.Max(Maximum, values.Max() * 1.1);
        if (max <= 0)
        {
            max = 1;
        }

        // Charts are drawn left→right (time axis) regardless of UI direction.
        var step = w / (values.Count - 1);
        var line = new StreamGeometry();
        var fill = new StreamGeometry();
        using (var ctx = line.Open())
        using (var fctx = fill.Open())
        {
            fctx.BeginFigure(new Point(0, h), true, true);
            for (var i = 0; i < values.Count; i++)
            {
                var p = new Point(i * step, h - (Math.Clamp(values[i], 0, max) / max * (h - 2)) - 1);
                if (i == 0)
                {
                    ctx.BeginFigure(p, false, false);
                }
                else
                {
                    ctx.LineTo(p, true, true);
                }

                fctx.LineTo(p, true, true);
            }

            fctx.LineTo(new Point(w, h), true, true);
        }

        line.Freeze();
        fill.Freeze();
        var fillBrush = Stroke.CloneCurrentValue();
        fillBrush.Opacity = 0.18;
        fillBrush.Freeze();
        var pen = new Pen(Stroke, 2) { LineJoin = PenLineJoin.Round };
        pen.Freeze();
        dc.DrawGeometry(fillBrush, null, fill);
        dc.DrawGeometry(null, pen, line);

        var label = new FormattedText(
            string.Create(CultureInfo.InvariantCulture, $"{values[^1]:0.#} {Unit}"),
            CultureInfo.InvariantCulture, FlowDirection.LeftToRight, new Typeface("Segoe UI"), 11,
            Brushes.White, VisualTreeHelper.GetDpi(this).PixelsPerDip);
        dc.DrawText(label, new Point(Math.Max(0, w - label.Width - 4), 2));
    }
}
