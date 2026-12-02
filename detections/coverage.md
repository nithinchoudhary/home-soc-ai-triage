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