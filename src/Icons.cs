// Hallow Guard - Font Awesome icons (path data in Icons.g.cs). Buttons get their icon from their label,
// so a label that changes ("Mute" -> "Muted") changes its icon too.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using System.Windows.Shapes;

namespace HallowGuard
{
    public static partial class Icons
    {
        static readonly Dictionary<string, Geometry> cache = new Dictionary<string, Geometry>();

        // exact label -> icon
        static readonly Dictionary<string, string> Labels = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) {
            { "Quick scan", "bolt" }, { "Full scan", "hard-drive" }, { "Choose a folder", "folder-open" }, { "Choose a file", "file" }, { "Cancel", "xmark" },
            { "Check again", "arrows-rotate" }, { "Checking...", "arrows-rotate" }, { "Scanning...", "magnifying-glass" }, { "Open settings", "arrow-up-right-from-square" },
            { "Scan now", "magnifying-glass" }, { "Check (admin)", "user-shield" }, { "Open in Windows Security", "shield-halved" }, { "Windows Security", "shield-halved" },
            { "Open file location", "folder-open" }, { "Scan with Defender", "magnifying-glass" }, { "Look up on VirusTotal", "fingerprint" }, { "Disable", "ban" },
            { "Restore", "rotate-left" }, { "Open Startup apps", "arrow-up-right-from-square" }, { "Start the hunt", "broom" }, { "Look again", "broom" }, { "Looking...", "broom" },
            { "Refresh", "arrows-rotate" }, { "Loading...", "arrows-rotate" }, { "Save key", "key" }, { "Remove key", "xmark" }, { "Get a free key", "globe" },
            { "Check for updates", "arrows-rotate" }, { "Open data folder", "folder-open" }, { "Show details", "eye" }, { "Open folder", "folder-open" }, { "OK", "check" },
            { "More", "ellipsis" }, { "Settings", "gear" },   // v1.11: the top bar's icon buttons (Tag="icon")
        };
        // v1.11: drawn here, not from Font Awesome (Icons.g.cs is generated): the More menu's three dots, in the same 448 x 512 box
        static readonly Dictionary<string, string> Own = new Dictionary<string, string> {
            { "ellipsis", "M0 0L0 0M448 512L448 512M8,256 A56,56 0 1 1 120,256 A56,56 0 1 1 8,256 Z M168,256 A56,56 0 1 1 280,256 A56,56 0 1 1 168,256 Z M328,256 A56,56 0 1 1 440,256 A56,56 0 1 1 328,256 Z" },
        };
        static readonly string[][] Prefixes = { new[] { "Update to", "download" } };
        public static string ForLabel(string label)
        {
            if (string.IsNullOrEmpty(label)) return null;
            string n; if (Labels.TryGetValue(label.Trim(), out n)) return n;
            foreach (var p in Prefixes) if (label.StartsWith(p[0], StringComparison.OrdinalIgnoreCase)) return p[1];
            return null;
        }

        public static Geometry Get(string name)
        {
            if (name == null) return null;
            Geometry g;
            if (!cache.TryGetValue(name, out g))
            {
                string d; if (!Data.TryGetValue(name, out d) && !Own.TryGetValue(name, out d)) return null;
                g = Geometry.Parse(d); g.Freeze(); cache[name] = g;
            }
            return g;
        }

        // A standalone icon (strip headers, the header bar).
        public static FrameworkElement Make(string name, double size, Brush fill)
        {
            return new Path { Data = Get(name), Fill = fill, Stretch = Stretch.Uniform, Width = size, Height = size, SnapsToDevicePixels = true };
        }
        // Icon + text for places that aren't styled buttons.
        public static FrameworkElement WithText(string name, string text, double size, Brush fill)
        {
            var sp = new StackPanel { Orientation = Orientation.Horizontal };
            var ic = Make(name, size, fill); ic.Margin = new Thickness(0, 0, 7, 0); ic.VerticalAlignment = VerticalAlignment.Center;
            sp.Children.Add(ic); sp.Children.Add(new TextBlock { Text = text, VerticalAlignment = VerticalAlignment.Center });
            return sp;
        }
    }

    // Used by the button styles in Theme.xaml.
    public class IconConv : IValueConverter
    {
        public object Convert(object v, Type t, object p, CultureInfo c) { return Icons.Get(Icons.ForLabel(v as string)); }
        public object ConvertBack(object v, Type t, object p, CultureInfo c) { throw new NotSupportedException(); }
    }
    public class IconVis : IValueConverter
    {
        public object Convert(object v, Type t, object p, CultureInfo c) { return Icons.ForLabel(v as string) != null ? Visibility.Visible : Visibility.Collapsed; }
        public object ConvertBack(object v, Type t, object p, CultureInfo c) { throw new NotSupportedException(); }
    }
    // Space between icon and text (none when the text is hidden).
    public class IconGap : IValueConverter
    {
        public object Convert(object v, Type t, object p, CultureInfo c)
        {
            var s = v as string;
            return s != null && s.Length > 1 ? new Thickness(0, 0, 7, 0) : new Thickness(0);
        }
        public object ConvertBack(object v, Type t, object p, CultureInfo c) { throw new NotSupportedException(); }
    }
    // Hides the text of one-character labels that have an icon ("+", "x").
    public class LabelVis : IValueConverter
    {
        public object Convert(object v, Type t, object p, CultureInfo c)
        {
            var s = v as string;
            return s != null && s.Length == 1 && Icons.ForLabel(s) != null ? Visibility.Collapsed : Visibility.Visible;
        }
        public object ConvertBack(object v, Type t, object p, CultureInfo c) { throw new NotSupportedException(); }
    }
}
