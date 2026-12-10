# Lab Journal

## 2026-11-20: Phase 0
- What I did: created git repo/ gave authorize to git via terminal/ added few folders, files/ created venv for this project
- What broke: gh auth login/ connecting to github
- How I fixed it: help from claude/ steps to fix it like https, web browser and authorize
- What I learned: creating perfect repo with all requirements/ connecting git and github in mac/ use of gitignore to keep private data safe

## 2026-11-22: Phase 1 (Wazuh server)

**What I did**
- Built an Ubuntu Server 24.04 ARM64 VM in UTM (4 cores, 8 GB RAM, 60 GB disk, bridged network)
- Installed Wazuh with the installation assistant
- Logged in to the dashboard from my Mac
- Reserved the VM's IP address in my TP-Link router

**What broke**
- Installer kept restarting after install
- Dashboard showed "Something went wrong" (timeout error)
- wazuh-indexer service would not start
- VM's IP address changed after a restart, so SSH failed

**Why**
- The ISO was still attached, so the VM booted the installer again
- Root volume was only 28 GB and 100% full ("No space left on device")
- The router gave the VM a new IP (DHCP)

**How I fixed it**
- Deleted the USB/ISO drive in UTM (kept the VirtIO disk)
- Ran `lvextend -l +100%FREE -r` to use the full disk, then restarted indexer, manager and dashboard in order
- Checked the new IP with `ip -4 a`, then added a DHCP reservation in the router

**What I learned**
- Check `df -h` early when a service won't start
- A dashboard error can mean the database behind it is down
- A VM must be running before SSH works
- A fixed IP stops agents from losing the server

## 26 Nov 2026 - Phase 2: Lenovo into Wazuh

Installed Sysmon on the Lenovo (SwiftOnSecurity config), turned on PowerShell logging, and installed the Wazuh agent (lenovo-win). I also edited ossec.conf so it reads the Sysmon and PowerShell logs.

Two things went wrong. Event Viewer made it look like Sysmon wasn't recording, but Get-WinEvent in PowerShell showed whoami, ping and notepad were all logged. Then Wazuh said "No results" because the date range had the same start and end time. Setting it to the last 24 hours gave me 77 hits.

Learned:
- PowerShell only reads logging settings when it starts.
- Wazuh only stores events that match a rule.
- whoami and ping trigger "Discovery activity executed" because attackers use them too.
- If a search is empty, check the time range first.

To look into: the level 6 "Executable dropped in Windows root folder" alert.

## 28 Nov 2026 - Phase 3 (part 1): Windows attack VM

Built a Windows 11 ARM64 VM in UTM (win11-attack-target) to use as the attack target, so the Lenovo stays untouched. Network is set to Shared so my home network can't reach it, but it can still talk to the Wazuh VM. I installed the UTM guest tools, then Sysmon (Sysmon64a for ARM), PowerShell logging and the Wazuh agent. Wazuh now shows its events (532 hits).

Problems:
- Windows setup started again after the first install because I pressed a key at "Press any key to boot from CD". Removing the ISO drive fixed it.
- Wazuh's vulnerability database (queue/vd) had grown to 14 GB, so I turned that feature off in ossec.conf. I don't need it for this project.
- The Sysmon service on ARM is called Sysmon64a, not Sysmon64.
- Copy/paste from Mac to the VM only worked after I checked the clipboard setting in UTM.

Learned:
- Check the service name with Get-Service Sysmon* instead of assuming.
- Clipboard sharing links the Mac and the VM, so I'll switch it off before running attacks.

Next: install Atomic Red Team and run the first technique.

Triage: level 15 alert "Executable file dropped in folder commonly used by malware" (rule 92213)
- Evidence: file __PSScriptPolicyTest_*.ps1 in the user Temp folder, created by C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe, no command line or odd parent
- Verdict: false positive (PowerShell's own script policy check)
- Why it matters: level 15 would flood any alert threshold, so I need to tune it out
- Action: write an exception rule in Phase 4

Triage: three alerts about "executable dropped" turned out to be normal Windows activity
- Level 15 (rule 92213): PowerShell's own script policy test file in Temp. False positive.
- Level 6 (rule 92217): Edge component updater unpacking into SystemTemp. False positive.
- Level 6 (rule 92217): Windows Update (svchost.exe) delivering a Defender definition update (AM_Delta_Patch). False positive.
- Lesson: file-drop rules are noisy on a fresh Windows install. When I tune them in Phase 4, I should exclude by parent program AND path, not switch the rules off, or real malware dropped in the same places would slip through.

## 01 Dec 2026
Technique: Create Account: Local Account, T1136.001
In plain words: attacker creates a new user account on the machine so they can get back in later (persistence)
Test number and what it did: 4, creates a user named T1136.001_CMD with net user /add

## 03 Dec 2026
Technique: PowerShell, T1059.001
What I ran: powershell.exe -NoProfile -EncodedCommand <coded text> (prints a friendly message)
Why not an Atomic test: most T1059.001 tests download real attack tools; I used a harmless hand-made version
Did Wazuh raise an alert? Yes
rule.description: Powershell.exe spawned a powershell process
rule.level: 12
MITRE technique shown: T1059.001
False positive: level 15 "Executable file dropped..." (PowerShell's own script policy test file, same as earlier)
Cleaned up? Nothing to clean
What I learned: Wazuh caught the PowerShell trick at a high level with the right label, but every PowerShell start also triggers a level 15 false positive, which would flood any alert threshold.

Debugging rule 100100: the rule is in local_rules.xml, the manager restarted after the edit (checked with stat and systemctl show), and the config test shows no errors, yet the level 15 alert still fires. So the conditions don't match the event. Next: read the real rule 92213.

Rule 100100 didn't work at first. Cause: Windows paths in Wazuh events contain doubled backslashes (C:\\Windows\\...), and my pattern used a single "." between folder names, so it never matched. Wazuh's own rule uses \\\\ for this. Fix: .{1,4} between folder names.
How I found it: confirmed the rule was in the file, the manager restarted after the edit, and the config test was clean, then read the real rule 92213 and compared its patterns with the real event.
Lesson: always compare a rule's patterns against the real alert's raw field values.

## 3 Dec 2026 - Phase 4: my first custom rule

Wazuh raised a level 15 alert every time PowerShell started, because PowerShell writes a test file called __PSScriptPolicyTest_something.ps1 into Temp. I wrote rule 100100 to ignore that file, but only when the program is the real powershell.exe.

It didn't work the first time. I checked the rule was in the file, that the manager restarted after the edit, and that the config test was clean. Then I read Wazuh's own rule 92213 and saw it matches Windows paths with doubled backslashes (C:\\Windows\\...). My pattern had a single character between folder names, so it never matched. Changing it to .{1,4} fixed it.

Result: worked. After the fix, PowerShell starting no longer raised the level 15 alert, and the config test and manager restart were clean.
Lesson: compare the rule's patterns with the real alert's raw field values before blaming the manager.

## 5 Dec 2026 - Phase 4, rule 2: scheduled task creation (rule 100110)

Gap from Phase 3: `schtasks /create` only got "Suspicious Windows cmd shell execution" (level 3) labelled T1087.

Fix: custom rule 100110, child of 92032, matches `schtasks.exe` with `/create`, level 8, MITRE T1053.005.

Why level 8: legitimate software creates scheduled tasks too, so 15 would be noisy.

Result: worked. The rule itself was correct. My first tests never triggered it because I ran `schtasks` directly in PowerShell, and the parent rule 92032 did not fire. Running the same command through `cmd /c` produced one 92032 alert and one 100110 alert at level 8. A temporary test rule (100119, same parent) stayed at 0 hits because Wazuh stops at the first matching child rule, and 100110 comes first. I removed the test rule afterwards and kept a backup (.bak4).

Lesson: when a child rule never fires, first check that its parent fires on the same test event.

Known limitation: because the rule depends on 92032, a `schtasks` launched straight from PowerShell may not be detected.

## 5 Dec 2026 - Phase 4, rule 3: local account creation (rule 100120)

Gap from Phase 3: `net user /add` only got generic Sysmon alerts (level 3, labelled T1087 and T1059.003). The Windows Security log alert (rule 60109, level 8) caught the account creation but labelled it T1098.

What I did first: this time I ran the test before writing the rule. I created two fake accounts, one through `cmd /c` and one typed directly in PowerShell, and read the real alerts. Both produced rule 92039 on `net1.exe` with the full command line, so I used 92039 as the parent. Unlike rule 2, this works whichever way `net` was launched.

Fix: custom rule 100120, child of 92039, matches `user ... /add` in the command line, level 10, MITRE T1136.001. I chose level 10 because creating an account from the command line is more suspicious than the generic level 8 Security log alert, and it is the level my pipeline will pick up in Phase 5.

Result: worked. Both test accounts raised one 100120 alert each. The `/delete` cleanup commands raised no 100120 alert, so the rule does not fire on the wrong command. Test accounts were deleted and a backup of the rules file was saved (.bak5).

Lesson: reading the real alerts first and choosing the parent rule from them made this rule work on the first try.

Known limitations: (1) it only sees `net user /add`, not the PowerShell `New-LocalUser` cmdlet, although the Security log rule 60109 would still catch that; (2) an administrator creating a user the legitimate way would also trigger it, so it needs review; (3) the alert stores the full command line, including the password typed on it, which matters for log privacy and for the AI step in Phase 6.

## 6 Dec 2026 - Phase 4 summary: detection engineering

| Rule | What it does | Level | MITRE | Result |
|---|---|---|---|---|
| 100100 | Silences PowerShell's own `__PSScriptPolicyTest_` file (false positive) | 0 | n/a | Worked |
| 100110 | Detects `schtasks /create` | 8 | T1053.005 | Worked, but only via cmd.exe |
| 100120 | Detects `net user ... /add` | 10 | T1136.001 | Worked, direct and via cmd.exe |

What I learned:
1. Compare a rule's patterns with the real alert's raw field values before blaming the manager (rule 1: doubled backslashes).
2. If a child rule never fires, check that its parent fires on the same test event (rule 2).
3. Run the test and read the real alerts first, then pick the parent rule (rule 3).
4. Test the negative case too: the `/delete` commands must not trigger the rule.

Known gaps for later: a PowerShell-only `schtasks` launch (rule 2), the `New-LocalUser` cmdlet (rule 3), and passwords stored in command lines in the alert text.

## 6 Dec 2026 - Phase 5 setup: environment, fetch and normalise

**Goal:** start the Python pipeline (fetch, normalise, dedupe, enrich, score).

**What I did**
- Fixed `.gitignore`. My `echo ".vscode/" >> .gitignore` joined onto the last line (`.DS_Store.vscode/`) because the file had no final newline, so neither pattern worked. I split them onto two lines in VS Code.
- Created `.env` from `.env.example`, after confirming with `git check-ignore -v .env` that git ignores it. Added `MIN_LEVEL=8` so my level 8 scheduled-task rule (100110) is not filtered out.
- Wrote `fetch_alerts` (pipeline/fetch.py). It worked first time.
- Wrote `normalise` (pipeline/normalise.py). It flattens each alert and masks passwords in command lines. Tested on a fake alert, then on real data: 2 of 2 rule 100120 alerts had the password masked.

**What broke**
- `curl` to the indexer on port 9200 failed in 92 ms ("couldn't connect"). The fast failure meant the VM was reachable but nothing accepted the connection from outside. `ss -tlnp` showed the indexer listens only on 127.0.0.1 inside the VM.
- Fix: an SSH tunnel (`ssh -N -L 9200:127.0.0.1:9200 ...`). The pipeline talks to `https://localhost:9200` and the indexer stays closed to the rest of my network.

**Lessons**
1. A quick "connection refused" and a long timeout mean different things (nothing listening versus something blocking).
2. Prefer an SSH tunnel over opening a port when a service only needs to be reached by me.
3. Alerts contain typed passwords in command lines, so masking has to happen in `normalise`, before any AI, message or file sees them. Masking is best effort, so I still check files and screenshots by hand before publishing.

## 7 Dec 2026 - Phase 5: dedupe, enrichment and scoring

**What I did**
- `dedupe.py`: a SQLite file of alert IDs already handled. Design choice: mark an alert as seen only after it is fully processed, so a crash causes a retry and not a lost alert.
- Created free VirusTotal and AbuseIPDB keys, stored only in `.env`. Both returned HTTP 200.
- `enrich.py`: cache in SQLite, a 16-second delay between VirusTotal calls (free tier limit), private IPs skipped, and errors returned instead of crashing.
- `score.py`: an explainable points system (rule level, MITRE mapping, persistence-type techniques, VirusTotal, AbuseIPDB) that returns a priority and the reasons. Severity lives in code, not in the AI.
- Tested with 4 invented alerts (HIGH, HIGH, LOW, CRITICAL, all as expected).

**What broke and what I fixed**
- `load_dotenv()` failed with an `AssertionError` when I ran code pasted into the terminal, because there was no calling file. Fix: `load_dotenv(".env")`. It works normally inside my pipeline files.
- VirusTotal results showed `malicious 0, suspicious 0, harmless 0`, which looked like "no data". VirusTotal puts most clean files in a fourth bucket, `undetected` (59 for my test hash). I added it.

**Findings**
- Reputation lookups say "clean" for legitimate programs (for example `backgroundTaskHost.exe`). Hash reputation alone cannot judge a trusted program used suspiciously, which is why context matters.
- Scoring 200 real alerts gave 124 HIGH, 67 MEDIUM and 9 LOW. That many HIGH alerts makes the label useless, so I investigated the noisiest rules before changing any numbers.

## 8 Dec 2026 - Investigating noisy rules and writing tuning rules

**Goal:** find out whether the most frequent alerts are real detections or false positives, and fix the false positives narrowly.

**Method:** counted alerts per rule, then looked at days, programs, folders and file names (never at command lines). I could not remember what I ran on which day, so I used the data. Alert times are UTC and Melbourne is 11 hours ahead, so daily counts can differ from my journal dates by a day.

**Findings (711 alerts at level 8 and above)**
- **Rule 61618 (svchost "suspicious process", 94 alerts):** it fires on every svchost launch unless Wazuh's child rule 61619 sees `services.exe` as the parent. For these launches Sysmon logged `ParentImage` as `-` and the parent GUID as all zeros (parent unknown), so 61619 could not match. All 94 were ordinary service launches (`-k <group>`) under the standard service accounts. Why Sysmon lost the parent is **not determined**. My guess (the parent started before Sysmon tracked it) is unverified. I did not investigate this further. It is listed as an open question.
- **Rule 61634 (12 alerts):** the rule matches the text `taskhost.exe`, which is also inside `backgroundTaskHost.exe`. All 12 were that normal Windows Store-app helper. Its sibling 61635 needs a known parent, so it failed for the same reason.
- **Rule 92205 (155 alerts):** its pattern `Windows\(system|syswow64|temp)` is a prefix match, so `C:\Windows\SystemTemp` matches too. 145 alerts were PowerShell's own `__PSScriptPolicyTest_*.ps1` file. My rule 100100 only covers rule 92213, so it did not help here.
- **Rule 92213 (136 alerts):** mostly `DismHost.exe` written by `cleanmgr.exe` (Windows Disk Cleanup, on the Lenovo) plus module files that look like the PowerShell YAML module, which Atomic Red Team uses (not confirmed). Not tuned.
- I found a weakness in my own rule 100100: its file-name pattern is not anchored, so any file with that text in its name would be silenced.

**What I did**
- Wrote three narrow level-0 rules: 100101 (92205 policy-test files), 100130 (61618 svchost) and 100131 (61634 backgroundTaskHost). Each is anchored and combines several conditions (full path, account, command-line shape).
- Tested the patterns in Python against all stored alerts: 100130 silenced 94 of 94, 100131 silenced 12 of 12, and 100101 silenced 145 of 155 (the other 10 are `.dll` and `.cmdline` files I left alone on purpose). Nine look-alike negative tests all behaved as expected (wrong folder, extra command, wrong extension, subfolder).
- Deployed on the Wazuh VM: backed up `local_rules.xml` (`.bak6`), checked the IDs were free, appended the rules, ran `wazuh-analysisd -t` (exit code 0), then restarted the manager (active). Deploy time: **2026-12-08 15:29 Melbourne time (04:29 UTC)**.

**Not yet proven:** both Windows machines are switched off, so I have not seen the new rules work live. Pending test:
1. Start the Windows VM, confirm the agent is Active, and wait about 10 minutes.
2. Check that no new 61618, 61634 or 92205 alerts of the silenced kinds appear after the deploy time.
3. Run one Atomic test (`net user /add`) and confirm rule 100120 still fires.

**Result:** Live test passed on 2026-12-10. After retuning, rule 100120 fired (HIGH) for both command forms and the alert reached my iPhone via Telegram. Rules 61618, 61634 and 92205 stayed quiet after the deploy apart from one look-alike event (see the quiet-period entry). See the live test entry below for the gap I found and fixed.

**Lessons**
1. Read the parent rule and the real field values before blaming a rule. Silencing rules that depend on a field fail quietly when the field is empty.
2. Test a tuning rule against stored alerts, including look-alikes that must not match.
3. Every silencing rule hides something. Keep it as narrow as the evidence allows and write down the trade-off.
4. Back up, check the syntax and only then restart.
5. Write down the time and the command for every test. I could not explain days of alerts from memory.

**Known gaps for later:** why Sysmon records unknown parents, the 92213 noise (Disk Cleanup, YAML module), tightening rule 100100, and the Lenovo's normal activity filling the alert stream.

### Live check, quiet period

- Agent 002 was Active again after I fixed the server IP in ossec.conf (the VM's IP had changed).
- Since the rules went live, 0 alerts from rules 61618, 61634 or 92205 appeared after 05:00 UTC on 8 Dec, while the agent sent 155 alerts in 15 minutes.
- 2 alerts from rule 92205 appeared at 04:55 UTC on 8 Dec (one event, logged twice). They were a random-named .dll and .cmdline file, probably PowerShell compile temp files (unconfirmed). This is a different shape from the file rule 100101 hides, so alerting was correct.

### Live test: rule 100120 (net user /add), gap found and fixed

- Ran Atomic T1136.001 test 4 on the Windows VM. The built-in rule 92040 alerted, but my custom rule 100120 did not fire. That was a real detection gap.
- Cause 1: my pattern needed another word between "user" and "/add", but this command puts /add straight after "user". Fixed the pattern (rule file changed 2026-12-10 11:36 Melbourne). Retest: still no alert.
- Cause 2: 100120 and the built-in 92040 were siblings under the same parent (92039). Wazuh gave the event to 92040 first, so mine never ran. I believe this is why, and the retest supports it, but I did not prove it with wazuh-logtest. First fix: made 100120 a child of 92040 and raised it to level 12 (changed 2026-12-10 11:48 Melbourne). Atomic test 4 then fired 100120.
- Regression risk found: my 5 Dec notes showed 100120 already caught the form with /add at the end, which 92040 does not match. Moving 100120 under 92040 only could have broken that. Second fix: 100120 now has both parents (if_sid 92039,92040) (changed 2026-12-10 11:55 Melbourne).
- Final retest, both command forms: Atomic test 4 (/add straight after "user") and a hand-typed command with /add at the end both fired 100120 (HIGH), the AI note was written, and the Telegram message reached my iPhone. Cleanup was run each time, and rule 60111 confirmed the account deletion.
- Side finding: the Atomic framework itself triggers rule 91822 (HIGH) several times, which sent repeated phone messages. A limitation to document, with a possible rate limit as future work.
- Side finding: the AI summary for rule 92040 added the word "suspicious", which we never gave it. Another example of why AI output is advice only.