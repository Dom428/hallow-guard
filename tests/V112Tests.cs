// Hallow Guard 1.12 tests: "Protect a family member's phone". Where adb.exe is looked for (and in what order), the answers of
// adb devices / pm list packages / dumpsys account / dpm set-device-owner / adb install in plain words, finding Hallow Guard for
// Android's APK in Hallow Remote's folder, and the whole flow against FakeAdbRunner (which records every command it was given).
// Made-up phones, made-up folders and a fake file system only: no test ever starts adb or touches a real phone.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace HallowGuard.Tests
{
    public static class V112Tests
    {
        static Action<bool, string> Ok;
        public static void All(Action<bool, string> ok)
        {
            Ok = ok;
            Locator(); Devices(); Packages(); Apk(); Accounts(); Owner(); Install(); Flow(); Steps(); Page(); NeverRealAdb();
        }

        const string Lad = @"C:\Users\Alex\AppData\Local", Home = @"C:\Users\Alex", Roam = @"C:\Users\Alex\AppData\Roaming";
        static Func<string, string> Env(string path) { return k => k == "LOCALAPPDATA" ? Lad : k == "USERPROFILE" ? Home : k == "APPDATA" ? Roam : k == "PATH" ? path : null; }
        static Func<string, bool> Files(params string[] there) { var set = new HashSet<string>(there, StringComparer.OrdinalIgnoreCase); return p => set.Contains(p); }

        static void Locator()
        {
            var sdk = Lad + @"\Android\Sdk\platform-tools\adb.exe"; var home = Home + @"\Android\sdk\platform-tools\adb.exe"; var onPath = @"D:\tools\platform-tools\adb.exe";
            var f = AdbLocator.Find(Env(@"C:\Windows;D:\tools\platform-tools"), Files(sdk, home, onPath));
            Ok(f.Found && f.Path == sdk && f.Where == "sdk", "1.12 adb: Android Studio's SDK (%LOCALAPPDATA%\\Android\\Sdk) first");
            f = AdbLocator.Find(Env(@"C:\Windows;D:\tools\platform-tools"), Files(home, onPath));
            Ok(f.Path == home && f.Where == "android-sdk", "1.12 adb: then <user folder>\\Android\\sdk");
            f = AdbLocator.Find(Env(@"C:\Windows;; ""D:\tools\platform-tools"" "), Files(onPath));
            Ok(f.Path == onPath && f.Where == "path", "1.12 adb: then PATH (empty and quoted entries are fine)");
            f = AdbLocator.Find(Env(@"C:\Windows"), Files());
            Ok(!f.Found && AdbLocator.WhereText(f) == "Not found on this PC.", "1.12 adb: not found anywhere");
            f = AdbLocator.Find(k => null, p => { throw new IOException("boom"); });
            Ok(!f.Found, "1.12 adb: no environment and a failing file check: not found, no crash");
            Ok(AdbLocator.DownloadPage == "https://developer.android.com/tools/releases/platform-tools", "1.12 adb: the guide points at Google's official platform-tools page");
            var steps = new PhoneCheck().Steps();
            Ok(steps[0].State == StepState.Problem && steps[0].Guide.Count == 3 && steps[0].Line.Contains("doesn't download"), "1.12 adb missing: a guide you follow yourself - Guard downloads nothing");
        }

        static AdbResult Out(string s) { return AdbResult.Ok(s); }
        static void Devices()
        {
            var d = PhoneSetup.Devices(Out("List of devices attached\n\n"));
            Ok(d.Total == 0 && d.Error == null, "1.12 devices: none");
            d = PhoneSetup.Devices(Out("* daemon not running; starting now at tcp:5037\n* daemon started successfully\nList of devices attached\nR5CT00FAKE01\tdevice\n"));
            Ok(d.Ready == 1 && d.Total == 1, "1.12 devices: one (the daemon's start lines are skipped)");
            d = PhoneSetup.Devices(Out("List of devices attached\r\nR5CT00FAKE01\tunauthorized\r\n"));
            Ok(d.Unauthorized == 1 && d.Ready == 0, "1.12 devices: unauthorized (CRLF too)");
            d = PhoneSetup.Devices(Out("List of devices attached\nR5CT00FAKE01\toffline\n"));
            Ok(d.Offline == 1, "1.12 devices: offline");
            d = PhoneSetup.Devices(Out("List of devices attached\nR5CT00FAKE01\tdevice\nemulator-5554\tdevice\n"));
            Ok(d.Ready == 2 && d.Total == 2, "1.12 devices: two");
            d = PhoneSetup.Devices(Out("List of devices attached\nR5CT00FAKE01\trecovery\n"));
            Ok(d.Other == 1, "1.12 devices: recovery counts as another mode");
            d = PhoneSetup.Devices(new AdbResult { NotStarted = true, Exit = -1, Err = "The system cannot find the file specified" });
            Ok(d.Error != null && d.Error.Contains("couldn't start adb"), "1.12 devices: adb didn't start");
            d = PhoneSetup.Devices(new AdbResult { TimedOut = true, Exit = -1 });
            Ok(d.Error != null && d.Error.Contains("in time"), "1.12 devices: timeout");
            // the steps for each
            Func<string, PhoneStep> conn = o => { var p = new PhoneCheck { Adb = FakePhone.Adb(), Devices = PhoneSetup.Devices(Out(o)) }; return p.Steps().First(x => x.Id == "connect"); };
            Ok(conn("List of devices attached\n").Line.StartsWith("No phone found"), "1.12 step: no phone -> check the cable");
            Ok(conn("List of devices attached\na\tunauthorized\n").Line.Contains("Allow USB debugging"), "1.12 step: unauthorized -> tap Allow");
            Ok(conn("List of devices attached\na\toffline\n").Line.Contains("offline"), "1.12 step: offline");
            Ok(conn("List of devices attached\na\tdevice\nb\tdevice\n").Line.Contains("Unplug all but"), "1.12 step: two phones -> unplug the others");
            Ok(conn("List of devices attached\na\tdevice\n").State == StepState.Ok, "1.12 step: one phone -> done");
            Ok(!conn("List of devices attached\nR5CT00FAKE01\tdevice\n").Line.Contains("R5CT00FAKE01"), "1.12 step: the phone's serial is never shown");
        }

        static void Packages()
        {
            Ok(PhoneSetup.Installed(Out("package:com.hallow.guard\n")), "1.12 pm: installed");
            Ok(!PhoneSetup.Installed(Out("")), "1.12 pm: not installed");
            Ok(!PhoneSetup.Installed(Out("package:com.hallow.guardian.fake\n")), "1.12 pm: a package that only contains the name doesn't count");
            Ok(PhoneSetup.Installed(Out("package:com.hallow.guard.helper\r\npackage:com.hallow.guard\r\n")), "1.12 pm: the exact one among others (CRLF)");
            Ok(!PhoneSetup.Installed(AdbResult.Fail(1, "package:com.hallow.guard", "error")), "1.12 pm: a failed command is never 'installed'");
            Ok(string.Join(" ", PhoneSetup.PackageArgs) == "shell pm list packages com.hallow.guard", "1.12 pm: the command");
        }

        static void Apk()
        {
            var a = Lad + @"\Programs\Hallow Remote\android\hub\com.hallow.guard.apk"; var b = Roam + @"\HallowRemote\android\hub\com.hallow.guard.apk";
            Ok(PhoneSetup.FindApk(Env(""), Files(a, b)) == a, "1.12 apk: Hallow Remote's install folder first");
            Ok(PhoneSetup.FindApk(Env(""), Files(b)) == b, "1.12 apk: then %APPDATA%\\HallowRemote\\android\\hub");
            Ok(PhoneSetup.FindApk(Env(""), Files()) == null, "1.12 apk: none");
            Ok(PhoneSetup.FindApk(k => null, Files(a)) == null, "1.12 apk: no environment");
            var p = new PhoneCheck { Adb = FakePhone.Adb(), Devices = PhoneSetup.Devices(Out(FakePhone.Devices1)), Installed = false };
            Ok(p.Next == "check" && p.Steps().First(x => x.Id == "app").Guide.Any(g => g.Contains("Hallow Hub")), "1.12 apk: not on the PC -> install it from Hallow Hub");
            p.Apk = a; Ok(p.Next == "install", "1.12 apk: on the PC -> Install is the main button");
            Ok(string.Join(" ", PhoneSetup.InstallArgs(a)) == "install -r " + a, "1.12 apk: adb install -r <apk>");
            Ok(ProcessAdbRunner.Quote(a) == "\"" + a + "\"" && ProcessAdbRunner.Quote("devices") == "devices" && ProcessAdbRunner.Quote("a\"b") == "\"a\\\"b\"", "1.12 apk: a path with spaces is quoted for adb");
        }

        static void Accounts()
        {
            var two = PhoneSetup.Accounts(Out("User UserInfo{0:Owner:c13} :\n  Accounts: 2\n    Account {name=alex.private@example.com, type=com.google}\n    Account {name=alex.private@example.com, type=com.osp.app.signin}\n\n  AccountId, Action_Type, timestamp, UID, TableName, Key\n"));
            Ok(two.Read && two.Count == 2 && two.Users == 1, "1.12 accounts: two, one user");
            Ok(two.Kinds.SequenceEqual(new[] { "Google", "Samsung account" }), "1.12 accounts: kinds Google and Samsung account");
            var all = PhoneSetup.AccountsLineText(two) + string.Join(" ", PhoneSetup.RemoveGuide(two)) + string.Join(" ", two.Kinds);
            var p = new PhoneCheck { Adb = FakePhone.Adb(), Devices = PhoneSetup.Devices(Out(FakePhone.Devices1)), Installed = true, Accounts = two };
            foreach (var s in p.Steps()) all += s.Title + s.Line + s.Raw + string.Join(" ", s.Guide);
            Ok(!all.Contains("alex") && !all.Contains("@") && !all.Contains("example.com"), "1.12 accounts: no account name or address in anything shown");
            Ok(typeof(AccountRead).GetFields().All(f => f.Name != "Names" && f.Name != "Name"), "1.12 accounts: names aren't even kept");
            Ok(PhoneSetup.RemoveGuide(two).Any(g => g.StartsWith("Google:") && g.Contains("Remove account")) && PhoneSetup.RemoveGuide(two).Any(g => g.StartsWith("Samsung account:")) && PhoneSetup.RemoveGuide(two).Last().Contains("add the accounts back"), "1.12 accounts: how to remove each kind, and to add them back after");
            Ok(p.Next == "check" && p.Steps().First(x => x.Id == "accounts").State == StepState.Problem, "1.12 accounts: any account blocks the last step");
            var none = PhoneSetup.Accounts(Out(FakePhone.AccountsNone));
            Ok(none.Read && none.Count == 0, "1.12 accounts: none");
            p.Accounts = none; Ok(p.Ready && p.Next == "enable", "1.12 accounts: none -> ready to turn on");
            var users = PhoneSetup.Accounts(Out("User UserInfo{0:Owner:c13} :\n  Accounts: 0\nUser UserInfo{10:Guest:404} :\n  Accounts: 1\n    Account {name=x, type=com.whatsapp}\n"));
            Ok(users.Count == 1 && users.Users == 2 && users.Kinds.SequenceEqual(new[] { "WhatsApp" }), "1.12 accounts: counted across users");
            p.Accounts = users; Ok(p.Steps().First(x => x.Id == "accounts").Line.Contains("2 users"), "1.12 accounts: other users are mentioned");
            var other = PhoneSetup.Accounts(Out("Accounts: 1\n Account {name=x, type=org.example.mail}\n"));
            Ok(other.Kinds.SequenceEqual(new[] { "another app's account" }) && PhoneSetup.RemoveGuide(other).Any(g => g.StartsWith("Other apps' accounts")), "1.12 accounts: an unknown kind is 'another app's account'");
            Ok(!PhoneSetup.Accounts(AdbResult.Fail(1, "", "error: closed")).Read && !PhoneSetup.Accounts(Out("something else entirely")).Read, "1.12 accounts: unreadable answers aren't 'no accounts'");
            Ok(PhoneSetup.Kind("com.google.android.gm.legacyimap") == "Google" && PhoneSetup.Kind("com.microsoft.workaccount") == "Microsoft" && PhoneSetup.Kind(null) == "another app's account", "1.12 accounts: kind names");
        }

        static void Owner()
        {
            var ok = PhoneSetup.Owner(Out(FakePhone.OwnerOk));
            Ok(ok.Success && ok.Code == "ok" && ok.Raw.StartsWith("Success: Device owner set to package"), "1.12 dpm: success, with the raw line");
            Func<string, string> code = m => PhoneSetup.Owner(AdbResult.Fail(255, "", m)).Code;
            Ok(code("java.lang.IllegalStateException: Not allowed to set the device owner because there are already some accounts on the device") == "accounts", "1.12 dpm: accounts");
            Ok(code("java.lang.IllegalStateException: Not allowed to set the device owner because the device is already provisioned") == "provisioned", "1.12 dpm: already provisioned");
            Ok(code("java.lang.IllegalStateException: Cannot set the device owner if the device is already set-up") == "provisioned", "1.12 dpm: already set up");
            Ok(code("java.lang.IllegalStateException: Trying to set the device owner, but device owner is already set.") == "owner-set", "1.12 dpm: a device owner is already set");
            Ok(code("java.lang.IllegalArgumentException: Unknown admin: ComponentInfo{com.hallow.guard/com.hallow.guard.FamilyAdminReceiver}") == "notinstalled", "1.12 dpm: unknown admin (not installed)");
            Ok(code("java.lang.IllegalStateException: Not allowed to set the device owner because there are already several users on the device") == "users", "1.12 dpm: several users");
            Ok(code("java.lang.IllegalStateException: Not allowed to set the device owner because there is already a profile owner on user 10") == "work", "1.12 dpm: work profile");
            Ok(code("java.lang.IllegalStateException: User 10 is not system user") == "secondary", "1.12 dpm: secondary user");
            Ok(code("java.lang.SecurityException: Neither user 2000 nor current process has android.permission.MANAGE_DEVICE_ADMINS.") == "oem", "1.12 dpm: blocked by the phone's maker");
            Ok(code("error: no devices/emulators found") == "nophone" && code("error: device unauthorized.") == "unauthorized" && code("error: more than one device/emulator") == "many", "1.12 dpm: adb's own errors");
            Ok(code("something new") == "other", "1.12 dpm: anything else: the exact message");
            Ok(PhoneSetup.Owner(new AdbResult { TimedOut = true, Exit = -1 }).Code == "timeout" && PhoneSetup.Owner(new AdbResult { NotStarted = true }).Code == "adb", "1.12 dpm: timeout / adb didn't start");
            Ok(!PhoneSetup.Owner(AdbResult.Fail(255, "", "Error: Success is not what happened")).Success, "1.12 dpm: 'success' alone isn't success");
            var raw = PhoneSetup.Owner(AdbResult.Fail(255, "", "java.lang.IllegalStateException: Not allowed\n\tat com.android.server.Foo.bar(Foo.java:1)\n\tat x.y(z)"));
            Ok(raw.Raw == "java.lang.IllegalStateException: Not allowed", "1.12 dpm: the raw line without the stack trace");
            foreach (var m in new[] { "already some accounts", "already provisioned", "Unknown admin" })
                Ok(!string.IsNullOrEmpty(PhoneSetup.Owner(AdbResult.Fail(255, "", m)).Plain), "1.12 dpm: plain words for " + m);
            Ok(PhoneSetup.Owner(AdbResult.Fail(255, "", "already provisioned")).Plain.Contains("factory reset"), "1.12 dpm: provisioned explains the factory reset");
        }

        static void Install()
        {
            Ok(PhoneSetup.InstallPlain(Out("Performing Streamed Install\nSuccess\n")) == null, "1.12 install: success");
            Ok(PhoneSetup.InstallPlain(AdbResult.Fail(1, "", "adb: failed to install x.apk: Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE: Existing package signatures do not match]")).Contains("signed by someone else"), "1.12 install: another signer");
            Ok(PhoneSetup.InstallPlain(AdbResult.Fail(1, "", "Failure [INSTALL_FAILED_USER_RESTRICTED: Install canceled by user]")).Contains("refused"), "1.12 install: the phone refused");
            Ok(PhoneSetup.InstallPlain(AdbResult.Fail(1, "", "Failure [INSTALL_FAILED_VERSION_DOWNGRADE]")).Contains("newer"), "1.12 install: newer on the phone");
            Ok(PhoneSetup.InstallPlain(AdbResult.Fail(1, "", "Failure [WHATEVER]")).StartsWith("The install didn't work"), "1.12 install: other");
        }

        static void Flow()
        {
            var env = FakePhone.Env(); var apkThere = FakePhone.ApkThere(true);
            var run = FakePhone.Runner(false, true, null);
            var p = PhoneFlow.Check(run, new PhoneCheck { Adb = FakePhone.Adb() }, env, apkThere);
            Ok(run.Calls.SequenceEqual(new[] { "devices", "shell pm list packages com.hallow.guard", "shell dumpsys account" }), "1.12 flow: a check asks devices, the package and the accounts - nothing else");
            Ok(p.Connected && p.Installed == false && p.Apk != null && p.Next == "install", "1.12 flow: not installed -> Install");
            p = PhoneFlow.Enable(run, p);
            Ok(p.Owner == null && !run.Calls.Any(x => x.Contains("dpm")), "1.12 flow: Turn on refuses until every step is done (no dpm call)");
            p = PhoneFlow.Install(run, p, env, apkThere);
            Ok(run.Calls.Contains("install -r " + p.Apk), "1.12 flow: Install runs adb install -r with the APK");
            // the fake phone still says not installed (its answers don't change): the error isn't hidden
            Ok(p.Installed == false && p.InstallError == null, "1.12 flow: a successful install with the phone still not listing it: no made-up error");
            run = FakePhone.Runner(true, true, null); run.Calls.Clear();
            p = PhoneFlow.Check(run, new PhoneCheck { Adb = FakePhone.Adb() }, env, apkThere);
            Ok(p.Accounts.Count == 2 && p.Next == "check" && !p.Ready, "1.12 flow: accounts on the phone -> remove them, check again");
            run = FakePhone.Runner(true, false, null);
            p = PhoneFlow.Check(run, new PhoneCheck { Adb = FakePhone.Adb() }, env, apkThere);
            Ok(p.Ready && p.Next == "enable", "1.12 flow: ready");
            p = PhoneFlow.Enable(run, p);
            Ok(run.Calls.Last() == "shell dpm set-device-owner com.hallow.guard/.FamilyAdminReceiver", "1.12 flow: the exact dpm command");
            Ok(p.Done && p.Next == "done", "1.12 flow: done");
            var last = p.Steps().Last();
            Ok(last.State == StepState.Ok && last.Guide.Any(g => g.Contains("guardian PIN")) && last.Guide.Any(g => g.Contains("add the accounts back")), "1.12 flow: then set the guardian PIN and add the accounts back");
            run = FakePhone.Runner(true, false, "java.lang.IllegalStateException: Not allowed to set the device owner because there are already some accounts on the device");
            p = PhoneFlow.Enable(run, PhoneFlow.Check(run, new PhoneCheck { Adb = FakePhone.Adb() }, env, apkThere));
            Ok(!p.Done && p.Owner.Code == "accounts" && p.Steps().Last().State == StepState.Problem && p.Steps().Last().Raw.Contains("already some accounts"), "1.12 flow: refused -> plain words and the raw line");
            // no adb: nothing runs
            run = FakePhone.Runner(true, false, null);
            p = PhoneFlow.Check(run, new PhoneCheck(), env, apkThere);
            Ok(run.Calls.Count == 0 && p.Next == "adb", "1.12 flow: no adb -> nothing runs");
            Ok(PhoneFlow.Check(null, new PhoneCheck { Adb = FakePhone.Adb() }, env, apkThere).Devices == null, "1.12 flow: no runner -> nothing runs");
            // two phones: stops before asking a phone anything
            var two = new FakeAdbRunner(); two.Answers["devices"] = Out("List of devices attached\na\tdevice\nb\tdevice\n");
            p = PhoneFlow.Check(two, new PhoneCheck { Adb = FakePhone.Adb() }, env, apkThere);
            Ok(two.Calls.Count == 1 && !p.Connected, "1.12 flow: two phones -> stops after adb devices");
        }

        static void Steps()
        {
            foreach (var st in new[] { "fresh", "noadb", "unauthorized", "install", "accounts", "ready", "done", "error" })
            {
                var p = FakePhone.State(st); var s = p.Steps();
                Ok(s.Count == 6 && s.All(x => !string.IsNullOrEmpty(x.Title) && !string.IsNullOrEmpty(x.Line)), "1.12 snap state " + st + ": six steps, each with words");
            }
            Ok(FakePhone.State("done").Done && FakePhone.State("error").Owner.Code == "provisioned" && FakePhone.State("unauthorized").Steps()[1].State == StepState.Ok, "1.12 snap states");
        }

        static void Page()
        {
            Ok(new Version(Program.Version) >= new Version("1.12"), "1.12: version is 1.12 or newer (" + Program.Version + ")");
            var src = Path.Combine(SrcDir(), "MainWindow.cs");
            Ok(File.Exists(src) && File.ReadAllText(src).Contains("Tuple.Create(\"phone\", \"Family phone\", \"mobile-screen\")") && File.ReadAllText(Path.Combine(SrcDir(), "PagesCyber.cs")).Contains("Tuple.Create(\"phone\", \"Family phone\""), "1.12: the Family phone page is in both looks' page lists");
            Ok(File.ReadAllText(Path.Combine(SrcDir(), "Icons.cs")).Contains("{ \"mobile-screen\", \"M0 0L0 0M384 512L384 512M16 64"), "1.12: its icon (Font Awesome mobile-screen)");
            var page = File.ReadAllText(Path.Combine(SrcDir(), "PagesPhone112.cs")) + File.ReadAllText(Path.Combine(SrcDir(), "Phone112.cs"));
            Ok(!page.Contains("MessageBox"), "1.12: no Windows message boxes in the new code");
        }

        static string SrcDir()
        {
            var d = AppDomain.CurrentDomain.BaseDirectory;
            for (int i = 0; i < 4 && d != null; i++) { var s = Path.Combine(d, "src"); if (Directory.Exists(s)) return s; d = Path.GetDirectoryName(d.TrimEnd('\\')); }
            return Path.Combine(Directory.GetCurrentDirectory(), "src");
        }
        // the tests never start adb: no test file makes a real runner or starts a process named adb
        static void NeverRealAdb()
        {
            var tests = Path.Combine(Path.GetDirectoryName(SrcDir()), "tests");
            var bad = Directory.GetFiles(tests, "*.cs").Where(f =>
            {
                var t = File.ReadAllText(f);
                return t.Contains("new " + "ProcessAdbRunner") || t.Contains("AdbLocator." + "Real()") || System.Text.RegularExpressions.Regex.IsMatch(t, "Process\\.Start\\([^)]*adb", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            }).ToList();
            Ok(bad.Count == 0, "1.12: no test file starts a real adb" + (bad.Count == 0 ? "" : " (" + string.Join(", ", bad.Select(Path.GetFileName)) + ")"));
            var pageSrc = File.ReadAllText(Path.Combine(SrcDir(), "PagesPhone112.cs"));
            Ok(pageSrc.Contains("if (PhoneFake) return FakePhone.Runner"), "1.12: --snap and the fake test copy use the fake phone");
        }
    }
}
