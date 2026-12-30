// Hallow Guard 1.15 tests - the icon bar of the Hallow look (built in memory, never shown, made-up data), and that the Hallow console
// and Cyber blue themes have the family's BarLine and Rail in their own colours
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Markup;
using System.Windows.Media;

namespace HallowGuard.Tests
{
    public static class V115Tests
    {
        static Action<bool, string> Ok;
        public static void All(Action<bool, string> ok)
        {
            Ok = ok; Exception err = null;
            var t = new Thread(() => { try { RailTests(); } catch (Exception ex) { err = ex; } }); t.SetApartmentState(ApartmentState.STA); t.Start(); t.Join();
            Ok(err == null, "1.15: the icon bar checks ran" + (err == null ? "" : ": " + err));
        }
        static string Res(string name) { using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream(name)) return new StreamReader(s).ReadToEnd(); }
        static IEnumerable<T> Find<T>(DependencyObject o) where T : DependencyObject
        {
            for (int i = 0; i < VisualTreeHelper.GetChildrenCount(o); i++)
            {
                var c = VisualTreeHelper.GetChild(o, i); if (c is T) yield return (T)c;
                foreach (var x in Find<T>(c)) yield return x;
            }
        }
        static ResourceDictionary Dict(string name, bool light)
        {
            var x = Res(name).Replace("assembly=HallowGuard", "assembly=" + Assembly.GetExecutingAssembly().GetName().Name);
            return (ResourceDictionary)XamlReader.Parse(light ? Mode.LightClassic(x, Mode.TextAccent(Accent.Default)) : x);
        }
        static string Hex(object brush) { return HallowGuard.Hud.HexOf((Brush)brush); }
        static void RailTests()
        {
            var app = Application.Current ?? new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
            bool on = Snap.On, frozen = GuardSettings.Frozen, wasLight = Mode.IsLight; var look = Look.Current; Snap.On = true; GuardSettings.Frozen = true;   // as --snap: made-up data, nothing read or saved
            try
            {
                Look.Current = Look.ClassicName;
                foreach (var light in new[] { false, true })
                {
                    var n = light ? "Graphite light" : "Graphite dark";
                    Mode.IsLight = light; app.Resources.MergedDictionaries.Clear(); app.Resources.MergedDictionaries.Add(Dict("HallowGuard.Theme.xaml", light));
                    Ok(Hex(app.FindResource("Bg")) == (light ? "#F5F6F8" : "#0F1114") && Hex(app.FindResource("Panel")) == (light ? "#FFFFFF" : "#16191D") && Hex(app.FindResource("BarLine")) == (light ? "#E0E3E8" : "#22262D"), n + ": the default look's page, card and bar line colours");
                    var c = new Controller(true, true); c.LoadSnapData();
                    var w = new MainWindow(c); var el = (FrameworkElement)w.Content; w.Content = null;
                    var host = new Border { Child = el, Width = w.MinWidth - 16, Height = w.MinHeight - 39, Background = w.Background };   // without the window's frame
                    host.Measure(new Size(host.Width, host.Height)); host.Arrange(new Rect(0, 0, host.Width, host.Height)); host.UpdateLayout();
                    var rail = Find<Rail>(host).Single(); rail.Fit(); host.UpdateLayout();
                    var pages = rail.Pages.Children.OfType<RailButton>().ToList(); var end = rail.End.Children.OfType<RailButton>().ToList();
                    var names = string.Join(", ", pages.Select(b => b.Content)) + " / " + string.Join(", ", end.Select(b => b.Content));
                    Ok(names == "Overview, Scan, History, Network, Extensions, Ransomware, Hardening, Leftovers, Reports, Family phone / More, Settings", n + ": every page is in the bar, More and Settings at its bottom (" + names + ")");
                    Ok(pages.Concat(end).All(b => b.Icon != null && !string.IsNullOrEmpty(b.ToolTip as string) && AutomationProperties.GetName(b) == (string)b.Content), n + ": each has an icon, a tooltip and its name for screen readers");
                    var last = pages.Last().TranslatePoint(new Point(0, pages.Last().ActualHeight), rail).Y; var room = rail.ActualHeight - rail.End.ActualHeight;
                    Ok(last > 100 && last <= room && pages.Concat(end).All(b => b.ActualHeight >= 34), n + ": they all fit at the smallest window (" + Math.Round(last) + " of " + Math.Round(room) + ")");
                    Ok(pages[0].IsChecked == true && pages.Skip(1).Concat(end).All(b => b.IsChecked != true), n + ": the Overview is open at first");
                    foreach (var b in pages.Skip(1).Concat(new[] { end[1] }))
                    {
                        b.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent)); host.UpdateLayout();
                        var id = (string)b.Tag; var title = id == "phone" ? "Protect a family member's phone" : id == "ransomware" ? "Ransomware protection" : (string)b.Content;
                        Ok(b.IsChecked == true && pages.Concat(end).Count(x => x.IsChecked == true) == 1 && Find<TextBlock>(host).Any(t => t.FontSize == 22 && t.Text == title), n + ": " + b.Content + " opens its page");
                    }
                }
                Mode.IsLight = false;
                foreach (var kv in new[] { Tuple.Create("HallowGuard.ThemeConsole.xaml", "#14101B", "#3A3248"), Tuple.Create("HallowGuard.ThemeCyber.xaml", "#070B12", "#1A3550") })
                {
                    var d = Dict(kv.Item1, false);
                    Ok(Hex(d["Bg"]) == kv.Item2 && Hex(d["BarLine"]) == kv.Item3 && ((Style)d["Rail"]).TargetType == typeof(System.Windows.Controls.Primitives.ToggleButton), kv.Item1 + ": its own background as before, BarLine and Rail in its colours");
                }
            }
            finally { Snap.On = on; GuardSettings.Frozen = frozen; Mode.IsLight = wasLight; Look.Current = look; }
        }
    }
}
