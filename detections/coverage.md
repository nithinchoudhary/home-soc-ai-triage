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

## Phase 3 summary

| Technique | Best Wazuh detection | Level | MITRE label right? | Gap |
|---|---|---|---|---|
| T1087.001 Account discovery | Discovery activity executed | 3-4 | Close (T1087) | Low severity |
| T1136.001 Create local account | Security log: User account enabled or created | 8 | Close (T1098) | Sysmon rule generic (3); label not exact |
| T1053.005 Scheduled task | Generic command-shell rules | 3-4 | No (T1059.003 / T1087) | No scheduled-task persistence rule |
| T1547.001 Registry Run key | Registry entry to be executed on next logon | 6 | Yes | Severity modest |
| T1059.001 PowerShell (encoded command) | Powershell.exe spawned a powershell process | 12 | Yes | Level 15 false positive on every PowerShell start |