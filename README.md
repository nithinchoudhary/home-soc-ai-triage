# Home SOC with AI-Assisted Triage

A small security operations lab I built to learn the full alert chain: a Windows endpoint is monitored with Sysmon and Wazuh, I attack it with safe simulations, I write and tune my own detection rules, and a Python pipeline turns the alerts into short triage notes using a local AI model. High-priority alerts are sent to my phone.

**Status:** Complete for the core goal. Known gaps are listed under Limitations.

## What it does

1. A Windows 11 VM (the attack target) runs Sysmon and the Wazuh agent.
2. A Wazuh server (Ubuntu VM) collects the logs and raises alerts.
3. I attack the VM with Atomic Red Team tests and check which alerts fire.
4. A Python pipeline on my Mac fetches new alerts, cleans them up, enriches them, and scores them.
5. A local LLM (Ollama, llama3.1:8b) writes a short triage note. Nothing leaves my machine.
6. Alerts scored HIGH or above are sent to my iPhone through a Telegram bot.

![Architecture](docs/architecture.png)

## Why the AI does not decide severity

Severity is calculated in code from simple, explainable points (rule level, MITRE mapping, hash reputation, persistence techniques). The AI only writes the summary. Reasons:

- Alert text is controlled by an attacker, so it can try to steer the model (prompt injection). In my tests the verdict held, but injected text did change the model's own confidence field, so I never use or show AI confidence.
- The model's own technique guesses were unreliable, so the MITRE ID is copied from Wazuh by code.
- The AI output is validated. If it is invalid after one retry, a plain template is used, so a bad AI answer cannot break the pipeline.

## Detection engineering

My custom rules are in `detections/`, and `detections/coverage.md` records each technique I tested, what fired, and what did not.

Most useful finding: during a live test, my rule for `net user /add` (100120) stayed silent. Two causes: its pattern assumed a different argument order, and a built-in sibling rule (92040) took the event first. I fixed the pattern, re-parented the rule, then found the change could break a form it had caught earlier, so it now has both parents. Both command forms were retested and alert my phone. The sibling-rule explanation fits the evidence, but I did not prove it with `wazuh-logtest`.

I also wrote rules that quiet repeated harmless alerts (for example svchost and PowerShell temp files) in narrow, tested ways, and recorded what each one would hide.

## Pipeline

All code is in `pipeline/` and runs with `python -m pipeline.main`.

| File | Job |
|---|---|
| `fetch.py` | Gets the newest alerts from the Wazuh indexer |
| `normalise.py` | Keeps only useful fields and masks typed passwords (best effort) |
| `dedupe.py` | Remembers processed alert IDs in SQLite |
| `enrich.py` | VirusTotal hash lookups and AbuseIPDB lookups, cached and rate-limited |
| `score.py` | Explainable priority: LOW, MEDIUM, HIGH, CRITICAL |
| `triage.py` | Local LLM note, validation, retry, template fallback |
| `notify.py` | Short plain-text Telegram message |
| `main.py` | The loop: every 30 seconds, with a first-run baseline |

The AI runs only for MEDIUM and above. Telegram gets HIGH and above.

## AI evaluation

In `docs/ai-evaluation.md`: prompt injection tests, technique accuracy, and a small comparison on 4 alerts. In short, the model summarises well but tends to sound alarming, adds details the alert does not show, and gives generic next steps. The sample is small and my reference notes were written with AI help, so this is a demo, not a measurement.

## Limitations

- The pipeline reads only the newest 50 alerts per cycle, so a burst of more than 50 could be missed.
- Repeated noisy alerts (for example from the Atomic Red Team tool itself) can send many phone messages. There is no rate limit yet.
- Password masking is best effort and cannot catch every form.
- The evaluation sample is small, with one model and no second-model comparison.
- Enrichment is often "benign" in the lab, because trusted programs such as PowerShell are used suspiciously, so hash reputation does not help.
- The indexer connection skips TLS verification (`verify=False`). That is acceptable in an isolated lab and unsafe in production.
- Detections cover the techniques listed in `detections/coverage.md` only. Gaps are recorded there.

## What I would change in a real company

- Verify TLS and keep secrets in a secrets manager, not a `.env` file.
- Group repeated alerts and rate-limit notifications.
- Use a ticketing or SOAR tool instead of a phone bot.
- Test detections automatically with `wazuh-logtest` on every rule change.
- Evaluate the AI on many alerts, with analyst review.

## Setup (short version)

1. Create an Ubuntu Server ARM64 VM (UTM) and install Wazuh with the official installation assistant.
2. Install Sysmon and the Wazuh agent on a Windows VM. Add the Sysmon event channel to the agent's `ossec.conf`.
3. Copy the rules from `detections/` into `/var/ossec/etc/rules/local_rules.xml`. Back up first, test with `wazuh-analysisd -t`, then restart the manager.
4. The indexer listens only on localhost inside the server VM, so open an SSH tunnel: `ssh -N -L 9200:127.0.0.1:9200 <user>@<wazuh-vm-ip>`.
5. On the Mac: create a virtual environment, run `pip install -r pipeline/requirements.txt`, copy `.env.example` to `.env`, and fill in your own values.
6. Install Ollama and run `ollama pull llama3.1:8b`.
7. Create a Telegram bot with @BotFather and put the bot token and chat ID in `.env`.
8. Run `python -m pipeline.main`.

## Safety

Everything runs on my home network only. I attack only a disposable VM that I own, and run the cleanup command for every Atomic test. API keys and tokens live in `.env`, which is git-ignored.