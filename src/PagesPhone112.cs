// Hallow Guard v1.12: the "Family phone" page - protect a family member's phone by turning on Hallow Guard for Android's Family
// protection over a USB cable (Phone112.cs does the adb work). One step at a time, each with its state and plain words, and one main
// button for what comes next. Every adb command runs only when you click, off the UI thread; --snap shows made-up phones only.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace HallowGuard
{
    public partial class MainWindow
    {
        PhoneCheck phone; bool phoneBusy; string phoneMsg;
        // --snap: a made-up phone in one of the page's states
        public void SnapPhone(PhoneCheck p) { phone = p; phoneBusy = false; phoneMsg = null; }

        static bool PhoneFake { get { return Snap.On || GuardSettings.Fake; } }
        static Func<string, string> PhoneEnv { get { return PhoneFake ? FakePhone.Env() : (Func<string, string>)Environment.GetEnvironmentVariable; } }
        static Func<string, bool> PhoneExists { get { return PhoneFake ? FakePhone.ApkThere(true) : (Func<string, bool>)File.Exists; } }
        IAdbRunner PhoneRunner()
        {
            if (PhoneFake) return FakePhone.Runner(true, false, null);
            return phone != null && phone.Adb.Found ? new ProcessAdbRunner(phone.Adb.Path) : null;
        }
        // runs one adb job in the background, then shows the page again
        void PhoneWork(string busy, Func<IAdbRunner, PhoneCheck> job)
        {
            if (phoneBusy) return;
            phoneBusy = true; phoneMsg = busy; Show("phone");
            var run = PhoneRunner();
            new Thread(() =>
            {
                PhoneCheck r = null; string err = null;
                try { r = job(run); } catch (Exception e) { err = "Something went wrong: " + e.Message; }
                Dispatcher.BeginInvoke(new Action(() => { if (r != null) phone = r; phoneBusy = false; phoneMsg = err; if (page == "phone") Show("phone"); }));
            }) { IsBackground = true }.Start();
        }
        void PhoneCheckNow()
        {
            // adb may have been put in place since: look again (only for the file - nothing runs until a phone check)
            if (!PhoneFake) phone = new PhoneCheck { Adb = AdbLocator.Real(), Devices = phone == null ? null : phone.Devices };
            if (!phone.Adb.Found) { phone.Apk = PhoneSetup.FindApk(PhoneEnv, PhoneExists); phoneMsg = "adb still isn't on this PC."; Show("phone"); return; }
            var before = phone;
            PhoneWork("Checking the phone...", run => PhoneFlow.Check(run, before, PhoneEnv, PhoneExists));
        }

        FrameworkElement PhonePage()
        {
            if (phone == null) phone = PhoneFake ? FakePhone.State("fresh") : new PhoneCheck { Adb = AdbLocator.Real(), Apk = PhoneSetup.FindApk(PhoneEnv, PhoneExists) };
            var sp = Page("Protect a family member's phone", "Turn on Hallow Guard for Android's Family protection over a USB cable, once. Then new apps wait for your guardian PIN, fake and junk apps are removed, and installs from unknown sources are blocked.");
            var next = phone.Next;
            var top = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
            Button main;
            if (phoneBusy) { main = Ui.Btn("Working...", null, true); main.IsEnabled = false; }
            else if (next == "install") main = Ui.Btn("Install Hallow Guard on the phone", () => { var p = phone; PhoneWork("Installing Hallow Guard on the phone - it can ask on its screen...", run => PhoneFlow.Install(run, p, PhoneEnv, PhoneExists)); }, true, "Runs adb install with the APK from Hallow Remote's phone apps folder");
            else if (next == "enable") main = Ui.Btn("Turn on Family protection", () => { var p = phone; PhoneWork("Turning on Family protection...", run => PhoneFlow.Enable(run, p)); }, true, "Runs: adb shell dpm set-device-owner " + PhoneSetup.Receiver);
            else main = Ui.Btn(phone.Devices == null && next != "adb" ? "Check the phone" : "Check again", PhoneCheckNow, true, "Asks adb which phone is connected, whether Hallow Guard is on it and how many accounts it has - nothing is changed");
            main.Margin = new Thickness(0, 0, 8, 8); top.Children.Add(main);
            if (!phone.Adb.Found)
            {
                var dl = Ui.Btn("Open Google's download page", () => { if (!PhoneFake && GuardSettings.TestDir == null) try { System.Diagnostics.Process.Start(AdbLocator.DownloadPage); } catch { } }, false, AdbLocator.DownloadPage);
                dl.Margin = new Thickness(0, 0, 8, 8); top.Children.Add(dl);
            }
            if (next == "enable" || next == "install") { var again = Ui.Btn("Check again", PhoneCheckNow); again.IsEnabled = !phoneBusy; again.Margin = new Thickness(0, 0, 8, 8); top.Children.Add(again); }
            sp.Children.Add(top);
            var msg = phoneMsg ?? (phone.Done ? "Done - the phone is protected." : phone.At == null ? "Nothing has been sent to a phone yet." : "Checked " + phone.At.Value.ToString("HH:mm") + ".");
            sp.Children.Add(Ui.Muted(msg, 12.5, 6));

            int n = 0;
            foreach (var s in phone.Steps()) sp.Children.Add(PhoneStepCard(++n, s));

            sp.Children.Add(Section("Good to know", null));
            sp.Children.Add(Ui.Muted("Android allows a device owner only on a phone with no accounts signed in and no other users (no guest, work profile or Secure Folder). If it was already set up as a work phone it may need a factory reset first. Some phone makers restrict it.", 11.5, 4));
            sp.Children.Add(Ui.Muted("Hallow Guard downloads nothing and changes the phone only when you click a button here. Account names are never read out or kept - only how many there are and what kind. Turning Family protection off later needs the guardian PIN, on the phone.", 11.5, 0));
            return sp;
        }

        FrameworkElement PhoneStepCard(int n, PhoneStep s)
        {
            var row = new DockPanel();
            var color = s.State == StepState.Ok ? Ui.Green : s.State == StepState.Problem ? Ui.Amber : Ui.R("Muted");
            var ic = Icons.Make(s.State == StepState.Ok ? "circle-check" : s.State == StepState.Problem ? "triangle-exclamation" : "circle-minus", 20, color);
            ic.Margin = new Thickness(0, 2, 14, 0); ic.VerticalAlignment = VerticalAlignment.Top; DockPanel.SetDock(ic, Dock.Left); row.Children.Add(ic);
            var txt = new StackPanel();
            var head = new WrapPanel { Margin = new Thickness(0, 0, 0, 2) };
            var chip = Chip(s.State == StepState.Ok ? "Done" : s.State == StepState.Problem ? "Needs you" : "Waiting", s.State == StepState.Waiting ? Ui.R("Line") : color);
            if (s.State == StepState.Waiting && (Look.IsHud || !Mode.IsLight)) { var b = chip as Border; if (b != null && b.Child is TextBlock) ((TextBlock)b.Child).Foreground = Ui.R("Muted"); }
            head.Children.Add(chip);
            var t = Ui.T(n + ". " + s.Title, 13.5, true); t.VerticalAlignment = VerticalAlignment.Center; head.Children.Add(t);
            txt.Children.Add(head);
            txt.Children.Add(Ui.Muted(s.Line, 12.5, 2));
            int g = 0;
            foreach (var line in s.Guide) { var gl = Ui.T((s.Guide.Count > 1 ? (++g) + ")  " : "") + line, 12.5, false, null, 2); gl.Margin = new Thickness(4, 4, 0, 0); txt.Children.Add(gl); }
            if (!string.IsNullOrEmpty(s.Raw)) { var m = Mono(s.Raw, Ui.R("Muted")); m.TextWrapping = TextWrapping.Wrap; m.Margin = new Thickness(0, 4, 0, 0); txt.Children.Add(m); }
            row.Children.Add(txt);
            return Card(row, 8);
        }
    }
}
