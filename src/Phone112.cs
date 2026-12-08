// Hallow Guard v1.12 - "Protect a family member's phone": sets up Hallow Guard for Android's Family protection (Android's device
// owner) over a USB cable, with Android's own USB tool (adb, from Google's platform-tools - Hallow Guard downloads nothing).
// The steps: find adb on this PC, the phone connected and allowed ("Allow USB debugging?"), Hallow Guard for Android on the phone,
// no accounts on the phone (Android refuses a device owner while any are signed in), then
//   adb shell dpm set-device-owner com.hallow.guard/.FamilyAdminReceiver
// and the answer in plain words. Every adb call goes through IAdbRunner, so the tests and --snap use FakeAdbRunner and never run adb.
// Nothing runs by itself: each adb command starts only when you click. Account names are never shown or kept - only how many there
// are and what kind (Google, Samsung account, ...).
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace HallowGuard
{
    public class AdbResult
    {
        public int Exit; public string Out = "", Err = ""; public bool TimedOut, NotStarted;
        public string All { get { return ((Out ?? "") + "\n" + (Err ?? "")).Trim(); } }
        public static AdbResult Ok(string output) { return new AdbResult { Exit = 0, Out = output ?? "" }; }
        public static AdbResult Fail(int exit, string output, string err) { return new AdbResult { Exit = exit, Out = output ?? "", Err = err ?? "" }; }
    }

    // one adb command: args are passed as separate words (never through a shell on this PC)
    public interface IAdbRunner { AdbResult Run(string[] args, int timeoutMs); }

    public class ProcessAdbRunner : IAdbRunner
    {
        readonly string exe;
        public ProcessAdbRunner(string adbPath) { exe = adbPath; }
        public static string Quote(string a)
        {
            if (a.Length > 0 && a.IndexOfAny(new[] { ' ', '\t', '"' }) < 0) return a;
            return "\"" + a.Replace("\\\"", "\\\\\"").Replace("\"", "\\\"") + "\"";
        }
        public AdbResult Run(string[] args, int timeoutMs)
        {
            var r = new AdbResult();
            try
            {
                var psi = new ProcessStartInfo(exe, string.Join(" ", args.Select(Quote))) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8 };
                using (var p = Process.Start(psi))
                {
                    var so = new StringBuilder(); var se = new StringBuilder();
                    p.OutputDataReceived += (s, e) => { if (e.Data != null) lock (so) so.AppendLine(e.Data); };
                    p.ErrorDataReceived += (s, e) => { if (e.Data != null) lock (se) se.AppendLine(e.Data); };
                    p.BeginOutputReadLine(); p.BeginErrorReadLine();
                    if (!p.WaitForExit(timeoutMs)) { r.TimedOut = true; try { p.Kill(); } catch { } p.WaitForExit(2000); }
                    else p.WaitForExit();
                    r.Exit = r.TimedOut ? -1 : p.ExitCode;
                    lock (so) r.Out = so.ToString(); lock (se) r.Err = se.ToString();
                }
            }
            catch (Exception e) { r.NotStarted = true; r.Exit = -1; r.Err = e.Message; }
            return r;
        }
    }

    // the tests' and --snap's phone: answers from a table (the joined args -> the answer), and remembers every call
    public class FakeAdbRunner : IAdbRunner
    {
        public readonly List<string> Calls = new List<string>();
        public readonly Dictionary<string, AdbResult> Answers = new Dictionary<string, AdbResult>();
        public AdbResult Run(string[] args, int timeoutMs)
        {
            var key = string.Join(" ", args); lock (Calls) Calls.Add(key);
            AdbResult a; if (Answers.TryGetValue(key, out a)) return a;
            foreach (var kv in Answers) if (kv.Key.EndsWith("*") && key.StartsWith(kv.Key.TrimEnd('*'))) return kv.Value;
            return AdbResult.Fail(1, "", "error: no devices/emulators found");
        }
    }

    // where adb.exe is: the Android SDK (Android Studio's place, then C:\Users\<you>\Android\sdk), then PATH; else nowhere
    public class AdbFind { public string Path, Where; public bool Found { get { return Path != null; } } }
    public static class AdbLocator
    {
        public const string DownloadPage = "https://developer.android.com/tools/releases/platform-tools";
        public static AdbFind Find(Func<string, string> env, Func<string, bool> exists)
        {
            var local = env("LOCALAPPDATA"); var home = env("USERPROFILE");
            var tries = new List<string[]>();
            if (!string.IsNullOrEmpty(local)) tries.Add(new[] { Path.Combine(local, @"Android\Sdk\platform-tools\adb.exe"), "sdk" });
            if (!string.IsNullOrEmpty(home)) tries.Add(new[] { Path.Combine(home, @"Android\sdk\platform-tools\adb.exe"), "android-sdk" });
            foreach (var t in tries) if (Safe(exists, t[0])) return new AdbFind { Path = t[0], Where = t[1] };
            var path = env("PATH") ?? "";
            foreach (var d in path.Split(';'))
            {
                var dir = d.Trim().Trim('"'); if (dir.Length == 0) continue;
                string f; try { f = Path.Combine(dir, "adb.exe"); } catch { continue; }
                if (Safe(exists, f)) return new AdbFind { Path = f, Where = "path" };
            }
            return new AdbFind();
        }
        static bool Safe(Func<string, bool> exists, string p) { try { return exists(p); } catch { return false; } }
        public static AdbFind Real() { return Find(Environment.GetEnvironmentVariable, File.Exists); }
        public static string WhereText(AdbFind f)
        {
            if (f == null || !f.Found) return "Not found on this PC.";
            return f.Where == "path" ? "Found on your PATH." : "Found in the Android SDK's platform-tools.";
        }
    }

    public enum StepState { Waiting, Ok, Problem }
    public class PhoneStep { public string Id, Title, Line, Raw; public StepState State; public List<string> Guide = new List<string>(); }
    public class DeviceRead { public int Ready, Unauthorized, Offline, Other; public string Error; public int Total { get { return Ready + Unauthorized + Offline + Other; } } }
    public class AccountRead { public bool Read; public int Count, Users; public List<string> Kinds = new List<string>(); }
    public class OwnerResult { public bool Success; public string Code, Plain, Raw; }

    public static class PhoneSetup
    {
        public const string Package = "com.hallow.guard";
        public const string Receiver = "com.hallow.guard/.FamilyAdminReceiver";
        public const string ApkName = "com.hallow.guard.apk";
        public const int ShortTimeout = 15000, InstallTimeout = 120000;
        public static readonly string[] DevicesArgs = { "devices" };
        public static readonly string[] PackageArgs = { "shell", "pm", "list", "packages", Package };
        public static readonly string[] AccountsArgs = { "shell", "dumpsys", "account" };
        public static readonly string[] OwnerArgs = { "shell", "dpm", "set-device-owner", Receiver };
        public static string[] InstallArgs(string apk) { return new[] { "install", "-r", apk }; }

        // "adb devices": one line per phone, "<serial>\t<state>" (serials are never shown or kept)
        public static DeviceRead Devices(AdbResult r)
        {
            var d = new DeviceRead();
            if (r == null || r.NotStarted) { d.Error = "Hallow Guard couldn't start adb" + (r == null || string.IsNullOrEmpty(r.Err) ? "." : ": " + r.Err.Trim()); return d; }
            if (r.TimedOut) { d.Error = "adb didn't answer in time. Unplug the phone, plug it in again and check again."; return d; }
            foreach (var raw in (r.Out ?? "").Split('\n'))
            {
                var line = raw.Trim();
                if (line.Length == 0 || line.StartsWith("*") || line.StartsWith("List of devices", StringComparison.OrdinalIgnoreCase) || line.StartsWith("adb ")) continue;
                var parts = line.Split(new[] { '\t', ' ' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 2) continue;
                var st = parts[1].ToLowerInvariant();
                if (st == "device") d.Ready++; else if (st == "unauthorized") d.Unauthorized++; else if (st == "offline") d.Offline++; else d.Other++;
            }
            return d;
        }
        // "pm list packages com.hallow.guard" lists every package whose name CONTAINS it - only the exact one counts
        public static bool Installed(AdbResult r)
        {
            if (r == null || r.Exit != 0) return false;
            return (r.Out ?? "").Split('\n').Any(l => l.Trim() == "package:" + Package);
        }
        // Hallow Remote's phone app folder (the Hallow Hub catalog's APKs), where Hallow Guard for Android's APK is when Remote has it
        public static string FindApk(Func<string, string> env, Func<string, bool> exists)
        {
            var places = new List<string>();
            var local = env("LOCALAPPDATA"); var roam = env("APPDATA");
            if (!string.IsNullOrEmpty(local)) places.Add(Path.Combine(local, @"Programs\Hallow Remote\android\hub\" + ApkName));
            if (!string.IsNullOrEmpty(roam)) places.Add(Path.Combine(roam, @"HallowRemote\android\hub\" + ApkName));
            foreach (var p in places) { try { if (exists(p)) return p; } catch { } }
            return null;
        }

        static readonly Regex AccountsLine = new Regex(@"^\s*Accounts:\s*(\d+)", RegexOptions.Multiline);
        static readonly Regex AccountType = new Regex(@"Account\s*\{[^}]*?type=([A-Za-z0-9_.\-]+)");
        static readonly Regex UserLine = new Regex(@"^\s*User\s+UserInfo\{", RegexOptions.Multiline);
        // "dumpsys account": how many accounts (each user's "Accounts: N") and what KIND they are - names are never read out of it
        public static AccountRead Accounts(AdbResult r)
        {
            var a = new AccountRead();
            if (r == null || r.Exit != 0 || r.TimedOut || string.IsNullOrEmpty(r.Out)) return a;
            var text = r.Out;
            var counts = AccountsLine.Matches(text).Cast<Match>().Select(m => int.Parse(m.Groups[1].Value)).ToList();
            var types = AccountType.Matches(text).Cast<Match>().Select(m => m.Groups[1].Value).ToList();
            if (counts.Count == 0 && types.Count == 0 && !text.Contains("Accounts")) return a;
            a.Read = true;
            a.Count = counts.Count > 0 ? counts.Sum() : types.Count;
            a.Users = UserLine.Matches(text).Count;
            foreach (var t in types) { var k = Kind(t); if (!a.Kinds.Contains(k)) a.Kinds.Add(k); }
            return a;
        }
        public static string Kind(string type)
        {
            var t = (type ?? "").ToLowerInvariant();
            if (t == "com.google" || t.StartsWith("com.google.")) return "Google";
            if (t == "com.osp.app.signin" || t.StartsWith("com.samsung")) return "Samsung account";
            if (t.StartsWith("com.microsoft")) return "Microsoft";
            if (t == "com.whatsapp" || t.StartsWith("com.whatsapp.")) return "WhatsApp";
            if (t.StartsWith("com.facebook")) return "Facebook";
            if (t.StartsWith("com.xiaomi")) return "Xiaomi account";
            return "another app's account";
        }
        public static string AccountsLineText(AccountRead a)
        {
            if (a == null || !a.Read) return "Couldn't read the accounts on the phone.";
            if (a.Count == 0) return "No accounts on the phone - Android will allow Family protection.";
            return (a.Count == 1 ? "1 account" : a.Count + " accounts") + " on the phone" + (a.Kinds.Count == 0 ? "" : " (" + string.Join(", ", a.Kinds) + ")") + ". Android refuses Family protection until they're removed for a moment.";
        }
        // how to take each kind off the phone for a moment (and put it back after)
        public static List<string> RemoveGuide(AccountRead a)
        {
            var g = new List<string>();
            var kinds = a == null ? new List<string>() : a.Kinds;
            if (kinds.Contains("Google")) g.Add("Google: Settings > Accounts and backup > Manage accounts (on a Pixel: Settings > Passwords & accounts), tap the Google account > Remove account. Photos, contacts and mail stay in the Google account and come back when you add it again.");
            if (kinds.Contains("Samsung account")) g.Add("Samsung account: Settings > tap the name at the top > Sign out (it asks for the Samsung account password).");
            if (kinds.Any(k => k != "Google" && k != "Samsung account")) g.Add("Other apps' accounts (" + string.Join(", ", kinds.Where(k => k != "Google" && k != "Samsung account")) + "): Settings > Accounts and backup > Manage accounts > the account > Remove account. If an app won't let go, sign out inside that app.");
            if (g.Count == 0) g.Add("Settings > Accounts and backup > Manage accounts (on a Pixel: Settings > Passwords & accounts) - remove each account.");
            g.Add("When Family protection is on, add the accounts back the same way - nothing else changes for them.");
            return g;
        }

        // the answer to "dpm set-device-owner", in plain words; the raw line is always shown under it
        public static OwnerResult Owner(AdbResult r)
        {
            var o = new OwnerResult { Raw = r == null ? "" : FirstLines(r.All) };
            var t = r == null ? "" : r.All;
            var low = t.ToLowerInvariant();
            if (r != null && !r.TimedOut && !r.NotStarted && low.Contains("success") && low.Contains("device owner set")) { o.Success = true; o.Code = "ok"; o.Plain = "Family protection is on. Hallow Guard is now this phone's device owner."; return o; }
            if (r != null && r.NotStarted) return Set(o, "adb", "Hallow Guard couldn't start adb on this PC.");
            if (r != null && r.TimedOut) return Set(o, "timeout", "The phone didn't answer in time. Check it's unlocked and connected, then try again.");
            if (low.Contains("no devices") || low.Contains("device not found")) return Set(o, "nophone", "No phone is connected. Plug it in, allow USB debugging and check again.");
            if (low.Contains("unauthorized")) return Set(o, "unauthorized", "The phone hasn't allowed this PC yet. Unlock it and tap Allow on \"Allow USB debugging?\".");
            if (low.Contains("more than one device")) return Set(o, "many", "More than one phone is connected. Unplug the others.");
            if (low.Contains("already some accounts") || low.Contains("accounts on the device")) return Set(o, "accounts", "There are still accounts on the phone. Remove them for a moment (step 4), then try again.");
            if (low.Contains("device owner is already set") || low.Contains("already has a device owner") || low.Contains("already has device owner")) return Set(o, "owner-set", "This phone already has a device owner - another app (or Hallow Guard) already manages it. If it's Hallow Guard, nothing more to do.");
            if (low.Contains("profile owner") || low.Contains("work profile") || low.Contains("managed profile")) return Set(o, "work", "The phone has a work profile. Remove the work profile first (Settings > Accounts), then try again.");
            if (low.Contains("several users") || low.Contains("multiple users") || low.Contains("more than one user")) return Set(o, "users", "The phone has more than one user (or a guest, or Samsung's Secure Folder). Remove the other users in Settings > Users first.");
            if (low.Contains("non-system user") || low.Contains("not system user") || low.Contains("secondary user")) return Set(o, "secondary", "The phone is signed in to a second user. Switch to the phone's main user and try again.");
            if (low.Contains("already provisioned") || low.Contains("already been provisioned") || low.Contains("already set-up") || low.Contains("already set up") || low.Contains("is already setup"))
                return Set(o, "provisioned", "Android only allows this on a phone with no accounts and no other users. If it still refuses, the phone needs a factory reset before Family protection can be set up - that wipes it, so back it up first.");
            if (low.Contains("unknown admin") || low.Contains("unknown package") || low.Contains("not installed")) return Set(o, "notinstalled", "Hallow Guard for Android isn't on the phone (or it's an old copy). Install it first (step 3).");
            if (low.Contains("manage_device_admins") || low.Contains("securityexception") || low.Contains("not allowed to set") && low.Contains("permission"))
                return Set(o, "oem", "The phone's maker blocks this from USB. On Xiaomi / Redmi / POCO, also turn on \"USB debugging (Security settings)\" in Developer options; on others it may not be possible.");
            return Set(o, "other", "Android didn't allow it. The exact message is below.");
        }
        static OwnerResult Set(OwnerResult o, string code, string plain) { o.Code = code; o.Plain = plain; return o; }
        public static string FirstLines(string s)
        {
            var lines = (s ?? "").Split('\n').Select(x => x.TrimEnd('\r').Trim()).Where(x => x.Length > 0 && !x.StartsWith("at ")).Take(3);
            var t = string.Join("  ", lines); return t.Length > 300 ? t.Substring(0, 300) + "..." : t;
        }
        // "adb install -r": "Success" or "Failure [INSTALL_FAILED_...]"
        public static string InstallPlain(AdbResult r)
        {
            if (r == null) return "Not installed.";
            var low = r.All.ToLowerInvariant();
            if (r.Exit == 0 && low.Contains("success")) return null;
            if (r.TimedOut) return "Installing took too long. Check the phone - it may be asking you to allow the install.";
            if (low.Contains("update_incompatible") || low.Contains("signatures do not match")) return "A different copy of Hallow Guard is on the phone, signed by someone else. Uninstall it on the phone first.";
            if (low.Contains("version_downgrade")) return "The phone already has a newer Hallow Guard. Nothing to install.";
            if (low.Contains("user_restricted") || low.Contains("rejected by user")) return "The phone refused the install. Some phones ask on screen, or need \"Install via USB\" turned on in Developer options.";
            if (low.Contains("insufficient_storage")) return "The phone is out of space.";
            return "The install didn't work: " + FirstLines(r.All);
        }
    }

    // what the page knows: filled by Check / Install / Enable (each runs only when you click) or made up for --snap
    public class PhoneCheck
    {
        public AdbFind Adb = new AdbFind();
        public DeviceRead Devices;              // null = not checked yet
        public bool? Installed; public string Apk;
        public string InstallError;
        public AccountRead Accounts;
        public OwnerResult Owner;
        public DateTime? At;

        public bool Connected { get { return Devices != null && Devices.Error == null && Devices.Ready == 1 && Devices.Total == 1; } }
        public bool Ready { get { return Connected && Installed == true && Accounts != null && Accounts.Read && Accounts.Count == 0; } }
        public bool Done { get { return Owner != null && Owner.Success; } }
        // the one main action: find / check / install / turn on / done
        public string Next
        {
            get
            {
                if (Done) return "done";
                if (!Adb.Found) return "adb";
                if (!Connected) return "check";
                if (Installed != true) return Apk != null ? "install" : "check";
                if (Accounts == null || !Accounts.Read || Accounts.Count > 0) return "check";
                return "enable";
            }
        }

        public List<PhoneStep> Steps()
        {
            var l = new List<PhoneStep>();
            var s = new PhoneStep { Id = "adb", Title = "Android's USB tool (adb) on this PC" };
            if (Adb.Found) { s.State = StepState.Ok; s.Line = AdbLocator.WhereText(Adb); s.Raw = Adb.Path; }
            else
            {
                s.State = StepState.Problem; s.Line = "Not found. It's free from Google: \"SDK Platform-Tools for Windows\". Hallow Guard doesn't download it for you.";
                s.Guide.Add("Open Google's page (the button below), download SDK Platform-Tools for Windows and accept Google's terms.");
                s.Guide.Add("Unzip it to your user folder so adb.exe ends up in Android\\sdk\\platform-tools, or add the unzipped folder to your PATH.");
                s.Guide.Add("Come back here and click Check again.");
            }
            l.Add(s);

            s = new PhoneStep { Id = "usb", Title = "USB debugging on the phone" };
            s.State = Connected || (Devices != null && Devices.Unauthorized > 0) ? StepState.Ok : StepState.Waiting;
            s.Line = s.State == StepState.Ok ? "On." : "Turn it on once - it's only needed for this setup, and you can turn it off afterwards.";
            if (s.State != StepState.Ok)
            {
                s.Guide.Add("On the phone: Settings > About phone > Software information (Samsung) > tap Build number 7 times, until it says you're a developer.");
                s.Guide.Add("Back in Settings > Developer options (Samsung: at the bottom of Settings; Pixel: System > Developer options) > turn on USB debugging.");
                s.Guide.Add("Plug the phone into this PC with a USB cable that carries data.");
            }
            l.Add(s);

            s = new PhoneStep { Id = "connect", Title = "Phone connected and allowed" };
            if (Devices == null) { s.State = StepState.Waiting; s.Line = "Not checked yet."; }
            else if (Devices.Error != null) { s.State = StepState.Problem; s.Line = Devices.Error; }
            else if (Devices.Total == 0) { s.State = StepState.Problem; s.Line = "No phone found. Check the cable (some only charge), unlock the phone and pick \"File transfer\" if it asks what the USB is for."; }
            else if (Devices.Total > 1) { s.State = StepState.Problem; s.Line = Devices.Total + " phones or devices are connected. Unplug all but the one you're setting up."; }
            else if (Devices.Unauthorized > 0) { s.State = StepState.Problem; s.Line = "The phone hasn't allowed this PC yet. Unlock it and tap Allow on \"Allow USB debugging?\" (tick Always allow from this computer)."; }
            else if (Devices.Offline > 0) { s.State = StepState.Problem; s.Line = "The phone shows as offline. Unplug it, plug it in again and unlock it."; }
            else if (Devices.Other > 0) { s.State = StepState.Problem; s.Line = "The phone is in a special mode (recovery or similar). Restart it normally."; }
            else { s.State = StepState.Ok; s.Line = "Connected and allowed."; }
            l.Add(s);

            s = new PhoneStep { Id = "app", Title = "Hallow Guard for Android on the phone" };
            if (!Connected) { s.State = StepState.Waiting; s.Line = "Checked once the phone is connected."; }
            else if (Installed == true) { s.State = StepState.Ok; s.Line = "Installed."; }
            else
            {
                s.State = StepState.Problem;
                s.Line = InstallError ?? (Apk != null ? "Not installed yet. Hallow Guard can install it from Hallow Remote's phone apps folder on this PC." : "Not installed yet, and its APK isn't in Hallow Remote's phone apps folder on this PC.");
                if (Apk != null) s.Raw = Apk;
                else s.Guide.Add("Install it on the phone from Hallow Hub (or from the Hallow folder in your OneDrive), then click Check again.");
            }
            l.Add(s);

            s = new PhoneStep { Id = "accounts", Title = "No accounts on the phone (just for a moment)" };
            if (!Connected) { s.State = StepState.Waiting; s.Line = "Checked once the phone is connected."; }
            else if (Accounts == null) { s.State = StepState.Waiting; s.Line = "Not checked yet."; }
            else if (!Accounts.Read) { s.State = StepState.Problem; s.Line = PhoneSetup.AccountsLineText(Accounts); }
            else if (Accounts.Count == 0) { s.State = StepState.Ok; s.Line = PhoneSetup.AccountsLineText(Accounts); }
            else { s.State = StepState.Problem; s.Line = PhoneSetup.AccountsLineText(Accounts); s.Guide.AddRange(PhoneSetup.RemoveGuide(Accounts)); }
            if (Accounts != null && Accounts.Users > 1) s.Line += " The phone has " + Accounts.Users + " users - remove the others too (Settings > Users).";
            l.Add(s);

            s = new PhoneStep { Id = "owner", Title = "Turn on Family protection" };
            if (Owner == null) { s.State = StepState.Waiting; s.Line = Ready ? "Ready. This makes Hallow Guard the phone's device owner, so it can hold new apps for approval and remove fake ones." : "Once the steps above are done."; }
            else if (Owner.Success) { s.State = StepState.Ok; s.Line = Owner.Plain; s.Raw = Owner.Raw; s.Guide.Add("Now open Hallow Guard on the phone and set the guardian PIN."); s.Guide.Add("Then add the accounts back (Settings > Accounts and backup > Manage accounts > Add account)."); s.Guide.Add("You can turn USB debugging off again in Developer options."); }
            else { s.State = StepState.Problem; s.Line = Owner.Plain; s.Raw = Owner.Raw; }
            l.Add(s);
            return l;
        }
    }

    // the checks, each a few adb commands (off the UI thread - the page calls these from a background thread)
    public static class PhoneFlow
    {
        public static PhoneCheck Check(IAdbRunner adb, PhoneCheck before, Func<string, string> env, Func<string, bool> exists)
        {
            var p = new PhoneCheck { Adb = before == null ? new AdbFind() : before.Adb, At = DateTime.Now };
            p.Apk = PhoneSetup.FindApk(env, exists);
            if (!p.Adb.Found || adb == null) return p;
            p.Devices = PhoneSetup.Devices(adb.Run(PhoneSetup.DevicesArgs, PhoneSetup.ShortTimeout));
            if (!p.Connected) return p;
            p.Installed = PhoneSetup.Installed(adb.Run(PhoneSetup.PackageArgs, PhoneSetup.ShortTimeout));
            p.Accounts = PhoneSetup.Accounts(adb.Run(PhoneSetup.AccountsArgs, PhoneSetup.ShortTimeout));
            return p;
        }
        public static PhoneCheck Install(IAdbRunner adb, PhoneCheck p, Func<string, string> env, Func<string, bool> exists)
        {
            if (p == null || p.Apk == null || adb == null) return p;
            var err = PhoneSetup.InstallPlain(adb.Run(PhoneSetup.InstallArgs(p.Apk), PhoneSetup.InstallTimeout));
            var n = Check(adb, p, env, exists);
            if (err != null && n.Installed != true) n.InstallError = err;
            return n;
        }
        // only when every step before it is done
        public static PhoneCheck Enable(IAdbRunner adb, PhoneCheck p)
        {
            if (p == null || !p.Ready || adb == null) return p;
            p.Owner = PhoneSetup.Owner(adb.Run(PhoneSetup.OwnerArgs, PhoneSetup.ShortTimeout));
            return p;
        }
    }

    // made-up phones for --snap and the tests
    public static class FakePhone
    {
        public const string Devices1 = "List of devices attached\nR5CT00FAKE01\tdevice\n\n";
        public const string AccountsTwo = "Accounts: 2\n  Account {name=someone@example.com, type=com.google}\n  Account {name=someone@example.com, type=com.osp.app.signin}\n";
        public const string AccountsNone = "User UserInfo{0:Owner:c13} :\n  Accounts: 0\n";
        public const string OwnerOk = "Success: Device owner set to package ComponentInfo{com.hallow.guard/com.hallow.guard.FamilyAdminReceiver}\nActive admin set to component {com.hallow.guard/com.hallow.guard.FamilyAdminReceiver}";
        public static FakeAdbRunner Runner(bool installed, bool accounts, string owner)
        {
            var f = new FakeAdbRunner();
            f.Answers["devices"] = AdbResult.Ok(Devices1);
            f.Answers[string.Join(" ", PhoneSetup.PackageArgs)] = AdbResult.Ok(installed ? "package:com.hallow.guard\n" : "");
            f.Answers[string.Join(" ", PhoneSetup.AccountsArgs)] = AdbResult.Ok(accounts ? AccountsTwo : AccountsNone);
            f.Answers[string.Join(" ", PhoneSetup.OwnerArgs)] = owner == null ? AdbResult.Ok(OwnerOk) : AdbResult.Fail(255, "", owner);
            f.Answers["install -r *"] = AdbResult.Ok("Performing Streamed Install\nSuccess\n");
            return f;
        }
        public static AdbFind Adb() { return new AdbFind { Path = @"C:\Users\Alex\AppData\Local\Android\Sdk\platform-tools\adb.exe", Where = "sdk" }; }
        public static Func<string, string> Env() { return k => k == "LOCALAPPDATA" ? @"C:\Users\Alex\AppData\Local" : k == "APPDATA" ? @"C:\Users\Alex\AppData\Roaming" : k == "USERPROFILE" ? @"C:\Users\Alex" : ""; }
        public static Func<string, bool> ApkThere(bool there) { return p => there && p.EndsWith(@"Programs\Hallow Remote\android\hub\" + PhoneSetup.ApkName); }
        // the page's states for --snap
        public static PhoneCheck State(string which)
        {
            var env = Env();
            if (which == "noadb") return new PhoneCheck();
            if (which == "fresh") return new PhoneCheck { Adb = Adb(), Apk = PhoneSetup.FindApk(env, ApkThere(true)) };
            if (which == "unauthorized") { var u = new PhoneCheck { Adb = Adb() }; u.Devices = PhoneSetup.Devices(AdbResult.Ok("List of devices attached\nR5CT00FAKE01\tunauthorized\n")); return u; }
            var p = new PhoneCheck { Adb = Adb() };
            bool installed = which != "install", accounts = which == "accounts";
            var run = Runner(installed, accounts, which == "error" ? "java.lang.IllegalStateException: Not allowed to set the device owner because the device is already provisioned" : null);
            p = PhoneFlow.Check(run, p, env, ApkThere(true));
            if (which == "done" || which == "error") p = PhoneFlow.Enable(run, p);
            return p;
        }
    }
}
