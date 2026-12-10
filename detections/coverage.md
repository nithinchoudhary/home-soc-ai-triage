## T1136.001 Create Account: Local Account (Atomic test 4)
Plain words: attacker creates a new local user so they can get back in later (persistence).
What ran: net user /add "T1136.001_CMD" (fake account, deleted by cleanup).

| Source | rule.description | Level | MITRE shown |
|---|---|---|---|
| Sysmon | Windows command shell activity (net user /add) | 3 | T1059.003 |
| Security log (event 4720) | User account enabled or created | 8 | T1098 |

Result: detected, by two different rules.
Gaps: the Sysmon rule is generic and low severity; the Security rule is labelled T1098 rather than T1136.001.
False positives: none seen.
Cleaned up: yes.
Learned: Windows' own Security log recognises account creation better than the command-line rules, so I need both log sources enabled.

**Phase 4 update (5 Dec 2026):** custom rule 100120 now detects this. It fired for `net user /add` both through `cmd /c` and typed directly in PowerShell (level 10, T1136.001), and did not fire for `net user /delete`. The Security log alert (60109, level 8) still fires alongside it.
Limitation: does not cover the PowerShell `New-LocalUser` cmdlet; the Security log rule is the fallback for that.

**Live test update (10 Dec 2026):** Atomic T1136.001 test 4 (`net user /add NAME PASS`) alerted only through the built-in rule 92040. My rule 100120 stayed silent, which was a real gap with two causes: its pattern needed another word between `user` and `/add`, and it was a sibling of 92040, which took the event first. I fixed the pattern (11:36 Melbourne), made 100120 a child of 92040 and raised it to level 12 (11:48), then found this could break the `/add`-at-the-end form it caught on 5 Dec, so it now has both parents, 92039 and 92040 (11:55). Final retest: both command forms fired 100120 (HIGH) and reached my phone. The sibling-rule explanation fits the evidence but I did not prove it with wazuh-logtest.

## T1053.005 Scheduled Task (Atomic test: "Scheduled task Local")
Plain words: attacker sets a timer so their program runs again later or at startup (persistence).
What ran: schtasks /Create /SC ONCE /TN spawn ... (deleted by cleanup).

| Source | rule.description | Level | MITRE shown |
|---|---|---|---|
| Sysmon | PowerShell started a command prompt running SCHTASKS /Create | 4 | T1059.003 |
| Sysmon | Suspicious Windows cmd shell execution (SCHTASKS /Create) | 3 | T1087 + T1059.003 (?) |
| Sysmon | Same two rules for SCHTASKS /Delete (cleanup) | 3-4 | same |

Result: detected, but only as generic command-shell activity.
Gaps: no rule recognises scheduled-task persistence; T1087 label is wrong; no Security-log record (audit setting probably off: auditpol says ______).
False positives: the 23:06 "Software protection service" row is Windows housekeeping, not the test.
Cleaned up: yes.
Learned: Wazuh sees the command but not what it means. A custom rule on "schtasks /create" would label it T1053.005 and raise the level.
**Phase 4 update (5 Dec 2026):** custom rule 100110 now detects this. Test run: `schtasks /create` through `cmd /c` gave one level 3 alert from 92032 and one level 8 alert from 100110, labelled T1053.005.
Limitation: 100110 is a child of 92032. In my tests, 92032 fired when `schtasks` ran through `cmd.exe`, but not when typed straight into PowerShell, so a PowerShell-only launch may not be detected. Possible future work: a separate rule on the Sysmon process-creation event for `schtasks.exe`.


## T1547.001 Registry Run Keys (Atomic test 1: "Reg Key Run")
Plain words: attacker adds their program to Windows' auto-start list so it launches at every login (persistence).
What ran: REG ADD HKCU\...\Run /V "Atomic Red Team" (deleted by cleanup).

| Source | rule.description | Level | MITRE shown |
|---|---|---|---|
| Sysmon | Registry entry to be executed on next logon | 6 | T1547.001 |
| Sysmon | Windows command prompt started (REG ADD) | 4 | T1059.003 |
| Sysmon | Value added to registry key has Ba... (full title: ____) | 10 | T1027 + ? |
| Sysmon | Windows command prompt started (REG DELETE, cleanup) | 4 | T1059.003 |

Result: detected, and Wazuh named the right technique (T1547.001).
Gaps: severity only 6; a harmless value triggered a level 10 "obfuscation" rule (possible false positive, to review).
Not part of the test: level 12 "Application Compatibility Database" row at 23:29:10 (investigating).
Cleaned up: yes.
Learned: Wazuh's registry rule recognised the persistence itself, unlike the scheduled task and account tests where only generic command rules fired.

## Detection coverage summary (Phase 3 baseline, updated in Phase 4)

| Technique | Best Wazuh detection | Level | MITRE label right? | Gap |
|---|---|---|---|---|
| T1087.001 Account discovery | Discovery activity executed | 3-4 | Close (T1087) | Low severity |
| T1136.001 Create local account | Custom rule 100120 (Phase 4, retuned after live test) | 12 | Yes | Does not cover `New-LocalUser`; Security log rule 60109 (level 8, T1098) is the fallback |
| T1053.005 Scheduled task | Custom rule 100110 (Phase 4) | 8 | Yes | Depends on parent 92032, which fires via cmd.exe; direct PowerShell launch may be missed |
| T1547.001 Registry Run key | Registry entry to be executed on next logon | 6 | Yes | Severity modest |
| T1059.001 PowerShell (encoded command) | Powershell.exe spawned a powershell process | 12 | Yes | Level 15 false positive fixed by custom rule 100100 (Phase 4) |

## Detection coverage summary (Phase 3 baseline, updated in Phases 4 and 5)

| Technique | Best Wazuh detection | Level | MITRE label right? | Gap |
|---|---|---|---|---|
| T1087.001 Account discovery | Discovery activity executed | 3-4 | Close (T1087) | Low severity |
| T1136.001 Create local account | Custom rule 100120 (Phase 4, retuned after live test) | 12 | Yes | Does not cover `New-LocalUser`; Security log rule 60109 (level 8, T1098) is the fallback |
| T1053.005 Scheduled task | Custom rule 100110 (Phase 4) | 8 | Yes | Depends on parent 92032, which fires via cmd.exe; direct PowerShell launch may be missed |
| T1547.001 Registry Run key | Registry entry to be executed on next logon | 6 | Yes | Severity modest |
| T1059.001 PowerShell (encoded command) | Powershell.exe spawned a powershell process | 12 | Yes | Level 15 false positive from PowerShell's own policy-test file fixed by custom rule 100100 (Phase 4, rule 92213); the same file also triggered rule 92205, fixed by custom rule 100101 (Phase 5, live test pending) |

## Tuning rules (false-positive reduction)

These rules do not detect attacks. They silence known-benign alerts (level 0), each as narrowly as possible.

| Rule ID | Silences child of | What it matches | Evidence | Trade-off | Status |
|---|---|---|---|---|---|
| 100100 | 92213 | PowerShell writing `__PSScriptPolicyTest_` files | Seen on the Windows VM, tested live 3 Dec | File-name pattern not anchored (weakness found 8 Dec) | Deployed |
| 100101 | 92205 | PowerShell policy-test file directly in `C:\Windows\SystemTemp` (exact name shape) | 145 of 155 stored alerts matched; look-alikes rejected | A file with the same name shape from PowerShell would be hidden | Deployed 2026-12-08 15:29 Melbourne; live test pending |
| 100130 | 61618 | svchost from the System32 path, standard service account, plain `-k` command line | 94 of 94 stored alerts matched; look-alikes rejected | A real attack abusing genuine svchost launched this exact way would be hidden | Deployed 2026-12-08 15:29 Melbourne; live test pending |
| 100131 | 61634 | `backgroundTaskHost.exe` from System32 with a plain `-ServerName:` command line | 12 of 12 stored alerts matched; look-alikes rejected | No account condition (it differs per machine), so an admin-planted file of that name and command line would be hidden | Deployed 2026-12-08 15:29 Melbourne; live test pending |

### Known gaps in noise handling
- Rule 92213: Disk Cleanup (`cleanmgr.exe`) and module-install files still alert. Not tuned.
- Cause of the unknown parent process in Sysmon events for service launches is not yet determined.
- Rule 100100 should be tightened with an anchored file-name pattern.
- Wazuh labels rules 61618 and 61634 as T1055 (process injection). The alerts I examined were normal Windows programs, so that label is misleading for them.