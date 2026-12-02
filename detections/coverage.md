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