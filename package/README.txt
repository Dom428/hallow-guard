HALLOW GUARD - a friendly safety center on top of Microsoft Defender

Hallow Guard uses Microsoft Defender's engine; it is not an antivirus of its own,
and it never switches Defender off or changes its settings.

HOW TO INSTALL
1. Right-click the zip > Properties > tick "Unblock" > OK
2. Right-click the zip > Extract All
3. Double-click INSTALL.bat (no admin needed)

WHAT'S NEW IN 1.15
- A new look: neutral black or clean white, rounder corners, the pages as icons in
  a slim bar on the left (hover for the name). Hallow console and Cyber blue look
  as before.

WHAT'S NEW IN 1.14
- Switches, tabs and option buttons work for screen readers and other accessibility tools (before, they only looked switched: nothing was saved).

WHAT'S NEW IN 1.13
- Hallow Remote can show the names of the newest threats (up to 10) on your phone:
  the threat's name, when, how serious and what happened ("removed", "quarantined",
  "couldn't remove", "waiting for you"...). Only the file's name is shared - never
  a folder or your user name. Nothing on Guard's own screens changed.

WHAT'S NEW IN 1.12
- Protect a family member's phone (the new Family phone page): turns on Hallow Guard
  for Android's Family protection over a USB cable, step by step:
  1. adb (Google's free SDK Platform-Tools) on this PC - Guard finds it, or tells you
     where to get it from Google; it downloads nothing itself.
  2. USB debugging on the phone (Settings > About phone > tap Build number 7 times,
     then Developer options > USB debugging).
  3. Plug the phone in and tap Allow on "Allow USB debugging?".
  4. Hallow Guard for Android on the phone (Guard can install it from Hallow Remote's
     phone apps folder).
  5. No accounts on the phone for a moment (remove Google / Samsung accounts; add them
     back afterwards). Guard only counts them - it never shows their names.
  6. Turn on Family protection - then set the guardian PIN on the phone.
- Needs a phone with no accounts and no other users during setup; a phone already set
  up as a work phone may need a factory reset; some phone makers restrict it.

WHAT'S NEW IN 1.11.2
- Update prompts show the full version number (e.g. v1.4.1).

WHAT'S NEW IN 1.11.1
- Cleaner wording: Hallow's own names on everyday screens; the parts that power it are
  listed under Settings > About

WHAT'S NEW IN 1.11
- A cleaner, calmer look matching Hallow Hub: the pages as text tabs on top, a More
  menu (pages that don't fit, updates, data folder, Windows Security) and Settings on
  the right, quiet buttons with one accent per page, cards without frames, slim scroll
  bars and a slim status bar for scans and checks. It's the new default look; Hallow
  console and Cyber blue are still in Settings > Look. Light and dark both.
- Visual only: no check, score, scan or protection setting changed.

WHAT'S NEW IN 1.10
- Recently blocked by Ransomware protection: when Windows says "Unauthorized changes
  blocked", Guard now shows which apps Controlled folder access blocked in the last 14
  days - publisher, the folder, how often and when - read from Microsoft Defender's own
  log (no admin needed). Hallow apps and well-known signed apps are marked "Trusted
  publisher"; unknown or unsigned ones "Check before allowing".
- "Allow in Windows Security" opens Windows Security at Ransomware protection > Allow an
  app through Controlled folder access. There: Yes on the Windows prompt > Add an allowed
  app > Recently blocked apps > the + next to the app. Guard never adds apps itself.
- Optional quiet note when an app is blocked (Settings, off by default; held while you play).

WHAT'S NEW IN 1.9
- Light mode readability fixes: in light mode all small text now reads at 4.5:1 or
  better with any Hallow accent. Accent buttons with a violet (or similar) accent get a
  deeper fill with white text, status codes, scores and chips use the darker green and
  amber, lilac codes and IDs are solid, and grey chips get dark text. Dark mode and
  Cyber blue are unchanged.

WHAT'S NEW IN 1.8
- Light and dark mode. Hallow console and Hallow classic now come in a light version too.
  By default Guard follows the Hallow switch in Hallow Toolkit's settings (Light / Dark /
  Same as Windows) and changes right away, no restart. Settings > Look > Light or dark:
  Follow Hallow (default), Light or Dark just for Guard. Cyber blue is always dark.
- The title bar and the tray menu match too.

WHAT'S NEW IN 1.7
- Hallow Guard looks like a Hallow app again: the console look now uses the family's
  dark purple-black, with your Hallow accent (orange unless you picked another in
  Hallow Toolkit) as the glow, lilac secondary lines and the family's green, amber and
  red. Same radar, codes, scan console and motion.
- Settings > Look: Hallow console (default), Hallow classic, or Cyber blue (the 1.4
  cyan look). If you had "Cyber" it opens as Hallow console; Hallow classic stays.

WHAT'S NEW IN 1.6
- A new Hardening page: read-only checks of the settings that make Windows harder to
  attack - Microsoft Defender's settings (unwanted apps, cloud protection, sample
  submission, network protection, attack surface rules), Defender's exclusions (risky
  ones flagged; "Check (admin)" when Windows hides them), Remote Desktop and remote-
  access apps, old features (SMBv1, PowerShell 2.0, AutoPlay), accounts and Wi-Fi.
- Each check has a plain-English line and a status code. Buttons only open the right
  Windows page or show the steps - Hallow Guard never changes these settings, and it
  never reads Wi-Fi passwords.
- They count lightly in the family score (at most 10 points) and show on the to-do list.

WHAT'S NEW IN 1.5
- New app icon: a blue shield with a check, in the Hallow family style.

WHAT'S NEW IN 1.4
- A new "cyber" look: a security-console design with a radar safety score, status rows
  with [OK] / [WARN] / [RISK] codes, a live scan console with a timer, threat tags, a
  network connection map and a small telemetry block. Animations only run while the
  window is open and in front - never during a game or full-screen app, and not when
  Windows' "Show animations" is off.
- Settings > Look switches back to "Hallow classic" (the 1.3 look). Every feature works
  exactly as before.

WHAT'S NEW IN 1.3
- "Run a quick scan when I'm away" (Settings, off by default, daily or weekly): when you
  haven't touched the mouse or keyboard for 10 minutes, no game or full-screen app is
  running and the PC is plugged in, Microsoft Defender does a quick scan at low priority.
  It stops as soon as you come back or a game starts. Hallow Guard has to be running in
  the tray for this - turn on "Start with Windows" (off by default) if you want it daily.
- Weekly safety report: your score then and now, what got fixed, new issues, scans and
  threats - on the new Reports page and in %APPDATA%\HallowGuard\reports. One balloon
  through Hallow Hub when Hub runs and notifications are on.
- What changed since last week: new and removed startup items, tasks, services,
  extensions and programs open to the network, marked on the Leftovers page. New
  suspicious ones go to the top of the to-do list.

WHAT'S NEW IN 1.2
- Ransomware page: whether Windows' Controlled folder access is on, which folders are
  protected and which apps are allowed, in plain words - with folders worth protecting
  (Documents, Pictures, Desktop and your game saves) and a warning that it can stop games
  from saving unless you allow them. Hallow Guard only reads it; the buttons open Windows
  Security's Ransomware protection page.
- Network page: which apps are connected right now, which programs are open to the
  network (with their publisher and whether Windows Firewall lets them in on private /
  public networks), and unsigned ones running from Temp or AppData flagged as suspicious.
  Nothing is sent anywhere - names are only looked up when you click "Look up names".
- Extensions page: every extension in Chrome, Edge, Brave, Opera and Firefox rated High,
  Medium, Low or Known (Hallow Keys and Hallow Shield), with the reasons. Browsers are
  never changed.
- The Overview's score and to-do list include these (lightly).

WHAT'S NEW IN 1.1
- One family safety score: the Overview also covers your other Hallow apps - Hallow Keys'
  password health (counts only, the vault is never opened), Hallow Vault's backups,
  Hallow Shield in your browsers and Hallow Assist's unattended access - with one to-do
  list and a score for Windows and for the Hallow apps. Apps you don't have never cost points.

WHAT IT DOES
- Overview: a safety score with a plain-English line per check (Defender, firewall,
  SmartScreen, Windows Update, BitLocker, UAC, Secure Boot, Memory integrity), plus the
  Hallow apps, and the top 5 things to fix.
  "Open settings" opens the right Windows page - Hallow Guard only reads these settings.
- Scan: quick, full, a folder or a dropped file - Microsoft Defender does the scanning.
  Watch Downloads (off by default) scans each new download once it has finished.
- History: what Defender found, in plain words. Manage it in Windows Security.
- Leftovers: what starts with Windows, non-Microsoft tasks and services, unsigned
  programs running from Temp/AppData/Downloads, browser extensions and the hosts file -
  each marked Known good, Unknown or Suspicious. Disable moves one of your own startup
  entries to a backup so Restore can put it back. Nothing is ever deleted.
- VirusTotal (optional): with your own free API key, Look up sends only the file's
  SHA-256 fingerprint - never the file. Without a key it opens the VirusTotal page.

START WITH WINDOWS
- Settings > Start with Windows keeps Hallow Guard in the tray, for Watch Downloads
  and the weekly "time for a quick scan" reminder.

PRIVACY
- Nothing is sent anywhere except a file's fingerprint to VirusTotal, when you ask.
  Crash reports stay on this PC.

CREDITS
Icons: Font Awesome Free 7.3.1 by Fonticons, Inc. (https://fontawesome.com), licensed CC BY 4.0 - see FontAwesome-LICENSE.txt.
