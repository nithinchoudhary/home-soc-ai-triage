import logging
import os

import requests

log = logging.getLogger(__name__)

MAX_FIELD = 300  # keep each AI-written field short


def _clip(text, limit=MAX_FIELD):
    text = " ".join(str(text).split())  # flatten newlines and extra spaces
    return text if len(text) <= limit else text[:limit] + "..."


def format_message(alert, priority, note):
    """Build a short plain-text message. Never includes AI confidence
    or the command line."""
    mitre = note.get("likely_technique") if note else None
    if not mitre:
        ids = alert.get("mitre_ids") or []
        mitre = ", ".join(ids) if ids else "unknown (no MITRE ID from Wazuh)"

    lines = [
        f"[{priority}] {_clip(alert.get('description', 'Alert'), 120)}",
        f"Host: {alert.get('agent_name', '?')}",
        f"MITRE: {_clip(mitre, 80)}",
    ]
    if note:
        lines.append(f"Summary: {_clip(note.get('summary', ''))}")
        steps = note.get("recommended_next_steps") or []
        if isinstance(steps, str):
            steps = [steps]
        if steps:
            lines.append(f"Next step: {_clip(steps[0])}")
    return "\n".join(lines)


def send_telegram(text):
    """Send plain text to my phone. Returns True/False, never raises."""
    token = os.getenv("TELEGRAM_BOT_TOKEN")
    chat_id = os.getenv("TELEGRAM_CHAT_ID")
    if not token or not chat_id:
        log.warning("Telegram not configured; skipping send")
        return False
    try:
        r = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat_id, "text": text[:4000]},
            timeout=15,
        )
        if r.status_code != 200:
            log.warning("Telegram send failed: HTTP %s", r.status_code)
            return False
        return True
    except requests.RequestException as e:
        # Log only the error type: the exception text can contain the URL (and token)
        log.warning("Telegram send error: %s", type(e).__name__)
        return False