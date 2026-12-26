// Hallow Guard 1.13 tests: the short threat list in status.json / the status pipe reply (`recentThreats`) for Hallow Remote's
// phone page. Made-up threat records only - nothing reads Defender, and no scan runs.
using System;
using System.Collections.Generic;
using System.Linq;

namespace HallowGuard.Tests
{
    public static class V113Tests
    {
        static Action<bool, string> Ok;
        public static void All(Action<bool, string> ok)
        {
            Ok = ok;
            Actions(); Files(); Brief();
            Ok(Program.Version == "1.14", "1.13: version");
        }

        static void Actions()
        {
            Ok(Threats.ShortAction(4, 0, true) == "removed" && Threats.ShortAction(3, 0, true) == "quarantined" && Threats.ShortAction(2, 0, true) == "cleaned", "short action: removed / quarantined / cleaned");
            Ok(Threats.ShortAction(103, 0, false) == "couldn't remove" && Threats.ShortAction(102, 0, false) == "couldn't quarantine" && Threats.ShortAction(107, 0, false) == "couldn't block", "short action: couldn't remove / quarantine / block");
            Ok(Threats.ShortAction(1, 0, true) == "waiting for you", "short action: found, nothing chosen yet -> waiting for you");
            Ok(Threats.ShortAction(1, 3, true) == "removed" && Threats.ShortAction(1, 3, false) == "couldn't remove" && Threats.ShortAction(1, 2, false) == "couldn't quarantine" && Threats.ShortAction(1, 10, true) == "blocked", "short action: an active threat with a cleaning action, worked or not");
            Ok(Threats.ShortAction(5, 6, true) == "allowed" && Threats.ShortAction(6, 0, true) == "blocked" && Threats.ShortAction(105, 0, true) == "gone", "short action: allowed / blocked / gone");
            Ok(Threats.ShortAction(0, 0, true) == "dealt with" && Threats.ShortAction(0, 0, false) == "not finished", "short action: unknown status");
        }

        static void Files()
        {
            Ok(Threats.FileOnly(new[] { @"C:\Users\Alex\Downloads\setup.exe" }) == "setup.exe", "file: a path becomes its file name");
            Ok(Threats.FileOnly(new[] { @"C:\Users\Alex\AppData\Local\Temp\" }) == null, "file: a folder gives nothing");
            Ok(Threats.FileOnly(new[] { "pid:1234,ProcessStart:1339" }) == null, "file: a process resource gives nothing");
            Ok(Threats.FileOnly(new[] { @"%userprofile%\x" , @"D:\Old games\keygen.exe" }) == "keygen.exe", "file: skips odd resources, takes the first file");
            Ok(Threats.FileOnly(null) == null && Threats.FileOnly(new string[0]) == null && Threats.FileOnly(new[] { "", null }) == null, "file: nothing -> null");
            Ok(Threats.FileOnly(new[] { @"C:\" }) == null, "file: a drive gives nothing");
            var longName = new string('a', 120) + ".exe";
            Ok(Threats.FileOnly(new[] { @"C:\x\" + longName }).Length == 80, "file: long names are cut to 80 characters");
        }

        static void Brief()
        {
            var now = DateTime.Now; var list = new List<ThreatRecord>();
            for (int i = 0; i < 14; i++) list.Add(new ThreatRecord { Id = i, Name = "Trojan:Win32/Test." + i, Severity = 4, Category = 8, StatusId = 4, When = now.AddDays(-i), Paths = { @"C:\Users\Alex\Downloads\file" + i + ".exe" } });
            list.Reverse();
            var b = Threats.Brief(list, 10);
            Ok(b.Count == 10, "brief: at most 10 (" + b.Count + ")");
            Ok((string)b[0]["name"] == "Trojan:Win32/Test.0" && (string)b[9]["name"] == "Trojan:Win32/Test.9", "brief: newest first");
            Ok((string)b[0]["when"] == Family.Time(now) && (string)b[0]["severity"] == "High" && (string)b[0]["kind"] == "Trojan" && (int)b[0]["category"] == 8 && (string)b[0]["action"] == "removed" && (string)b[0]["file"] == "file0.exe", "brief: name, when, severity, kind, category, action, file");
            var json = Family.Json(b);
            Ok(!json.Contains("Alex") && !json.Contains("Users") && !json.Contains("Downloads") && !json.Contains("\\\\"), "brief: no folders or user names in the JSON");
            var odd = Threats.Brief(new[] { new ThreatRecord { Name = null, StatusId = 1 }, new ThreatRecord { Name = "PUA:Win32/X", Severity = 1, Category = 27, StatusId = 3, When = now } }, 10);
            Ok(odd.Count == 2 && (string)odd[0]["name"] == "PUA:Win32/X" && (string)odd[1]["name"] == "Threat" && odd[1]["when"] == null && (string)odd[1]["action"] == "waiting for you" && odd[1]["file"] == null && (string)odd[1]["severity"] == "Unknown", "brief: no time sorts last, no name -> Threat, no file -> null");
            Ok(Threats.Brief(null, 10).Count == 0 && Threats.Brief(list, 0).Count == 0, "brief: nothing in, nothing out");
            Ok(Threats.Brief(FakeThreatSource.Sample(), 10).Select(x => (string)x["file"]).SequenceEqual(new[] { "free-video-converter-setup.exe", "patch_v2.exe", "keygen.exe" }), "brief: the made-up sample's file names");
        }
    }
}
