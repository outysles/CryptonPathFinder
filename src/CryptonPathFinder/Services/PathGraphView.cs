using System.Globalization;
using System.Windows;
using System.Windows.Media;
using Crypton.App.ViewModels;
using Crypton.PathFinder.Core;

namespace Crypton.App.Services;

/// <summary>Seçili saldırı yolunu soldan sağa (gerekirse satır kaydırarak) düğüm–ok zinciri olarak çizer.</summary>
public sealed class PathGraphView : FrameworkElement
{
    public static readonly DependencyProperty PathProperty = DependencyProperty.Register(
        nameof(Path), typeof(AttackPath), typeof(PathGraphView),
        new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsMeasure | FrameworkPropertyMetadataOptions.AffectsRender));

    public AttackPath? Path { get => (AttackPath?)GetValue(PathProperty); set => SetValue(PathProperty, value); }

    private const double BoxW = 150, BoxH = 58, Gap = 128, RowGap = 30, Pad = 4;
    private static readonly Typeface Ui = new("Segoe UI");
    private static readonly Typeface UiBold = new(new FontFamily("Segoe UI"), FontStyles.Normal, FontWeights.SemiBold, FontStretches.Normal);
    private static readonly Typeface Icons = new("Segoe Fluent Icons, Segoe MDL2 Assets");
    private static readonly Brush BoxBg = Frozen(Color.FromRgb(0x22, 0x24, 0x28));
    private static readonly Brush Border = Frozen(Color.FromRgb(0x40, 0x44, 0x4C));
    private static readonly Brush Text = Frozen(Color.FromRgb(0xE6, 0xE8, 0xEC));
    private static readonly Brush Dim = Frozen(Color.FromRgb(0x9C, 0xA1, 0xAA));
    private static readonly Brush Orange = Frozen(Color.FromRgb(0xFF, 0x8A, 0x3D));
    private static readonly Brush Red = Frozen(Color.FromRgb(0xFF, 0x4D, 0x4D));
    private static readonly Brush Accent = Frozen(Color.FromRgb(0xA6, 0xFF, 0x00));

    private static Brush Frozen(Color c)
    {
        var b = new SolidColorBrush(c);
        b.Freeze();
        return b;
    }

    private int PerRow(double width) => Math.Max(1, (int)((Math.Max(width, BoxW + 2 * Pad) - 2 * Pad + Gap) / (BoxW + Gap)));

    protected override Size MeasureOverride(Size available)
    {
        var count = (Path?.Steps.Count ?? -1) + 1;
        if (count <= 0) return new Size(0, 0);
        var w = double.IsInfinity(available.Width) ? count * (BoxW + Gap) : available.Width;
        var per = PerRow(w);
        var rows = (count + per - 1) / per;
        return new Size(Math.Min(w, Math.Min(count, per) * (BoxW + Gap) - Gap + 2 * Pad), rows * (BoxH + RowGap) - RowGap + 2 * Pad + 4);
    }

    protected override void OnRender(DrawingContext dc)
    {
        var p = Path;
        if (p == null) return;
        var nodes = new List<DirNode> { p.Start };
        nodes.AddRange(p.Steps.Select(s => s.To));
        var per = PerRow(ActualWidth);
        var dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;
        Point Pos(int i) => new(Pad + (i % per) * (BoxW + Gap), Pad + (i / per) * (BoxH + RowGap));

        for (var i = 0; i < p.Steps.Count; i++)
        {
            var a = Pos(i);
            var b = Pos(i + 1);
            var pen = new Pen(Dim, 1.4);
            var label = Fmt(p.Steps[i].Info.Label, 10.5, Orange, Ui, dpi, Gap - 8);
            if (Math.Abs(a.Y - b.Y) < 1)
            {
                var y = a.Y + BoxH / 2;
                var from = new Point(a.X + BoxW, y);
                var to = new Point(b.X - 2, y);
                dc.DrawLine(pen, from, to);
                Arrow(dc, to, 0);
                dc.DrawText(label, new Point(from.X + (Gap - label.Width) / 2, y - label.Height - 3));
            }
            else
            {
                // Satır sonu: aşağı inip sonraki satırın başına dön.
                var from = new Point(a.X + BoxW / 2, a.Y + BoxH);
                var midY = a.Y + BoxH + RowGap / 2;
                var to = new Point(b.X + BoxW / 2, b.Y - 2);
                var g = new StreamGeometry();
                using (var ctx = g.Open())
                {
                    ctx.BeginFigure(from, false, false);
                    ctx.LineTo(new Point(from.X, midY), true, false);
                    ctx.LineTo(new Point(to.X, midY), true, false);
                    ctx.LineTo(to, true, false);
                }
                dc.DrawGeometry(null, pen, g);
                Arrow(dc, to, 90);
                dc.DrawText(label, new Point((from.X + to.X) / 2 - label.Width / 2, midY - label.Height - 1));
            }
        }

        for (var i = 0; i < nodes.Count; i++)
        {
            var n = nodes[i];
            var o = Pos(i);
            var rect = new Rect(o.X, o.Y, BoxW, BoxH);
            var edge = i == nodes.Count - 1 ? (n.IsTier0 ? Red : Orange) : i == 0 ? Accent : Border;
            dc.DrawRoundedRectangle(BoxBg, new Pen(edge, i == 0 || i == nodes.Count - 1 ? 1.8 : 1), rect, 6, 6);
            var icon = Fmt(KindIcons.For(n.Kind), 18, edge == Border ? Dim : edge, Icons, dpi, 30);
            dc.DrawText(icon, new Point(o.X + 10, o.Y + (BoxH - icon.Height) / 2));
            var name = Fmt(n.Name, 12.5, Text, UiBold, dpi, BoxW - 46);
            dc.DrawText(name, new Point(o.X + 38, o.Y + 10));
            var sub = Fmt(n.HvtReason ?? (n.FlagsText.Length > 0 ? n.FlagsText : n.KindText), 10.5, n.IsHvt ? edge : Dim, Ui, dpi, BoxW - 46);
            dc.DrawText(sub, new Point(o.X + 38, o.Y + 31));
        }
    }

    private static FormattedText Fmt(string s, double size, Brush b, Typeface tf, double dpi, double maxWidth) => new(
        s, CultureInfo.GetCultureInfo("tr-TR"), FlowDirection.LeftToRight, tf, size, b, dpi)
    {
        MaxTextWidth = Math.Max(1, maxWidth), MaxLineCount = 1, Trimming = TextTrimming.CharacterEllipsis,
    };

    private static void Arrow(DrawingContext dc, Point tip, double angle)
    {
        var g = new StreamGeometry();
        using (var ctx = g.Open())
        {
            ctx.BeginFigure(tip, true, true);
            ctx.LineTo(new Point(tip.X - 8, tip.Y - 4.5), false, false);
            ctx.LineTo(new Point(tip.X - 8, tip.Y + 4.5), false, false);
        }
        g.Transform = new RotateTransform(angle, tip.X, tip.Y);
        dc.DrawGeometry(Dim, null, g);
    }
}
