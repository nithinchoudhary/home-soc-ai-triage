import re

MAX_CMD_LEN = 500

# Best-effort rules for hiding passwords in command lines.
MASK_RULES = [
    # net user <name> <password> /add
    (re.compile(r'(?i)(\bnet1?(?:\.exe)?\\?"?\s+user\s+\S+\s+)("[^"]*"|\S+)(?=\s+/add)'),
     r'\1<masked>'),
    # password=..., -Password ..., pwd: ...
    (re.compile(r'(?i)(\b(?:password|passwd|pwd)\b\s*[=:]?\s*)'
                r'("[^"]*"|\'[^\']*\'|[^\s"\']+)'),
     r'\1<masked>'),
]


def mask_secrets(text):
    """Hide likely passwords and shorten very long command lines."""
    if not text:
        return text
    for pattern, replacement in MASK_RULES:
        text = pattern.sub(replacement, text)
    if len(text) > MAX_CMD_LEN:
        text = text[:MAX_CMD_LEN] + "...[truncated]"
    return text


def parse_hashes(raw):
    """Turn 'SHA1=aa,MD5=bb,SHA256=cc' into a dictionary."""
    result = {}
    for part in (raw or "").split(","):
        if "=" in part:
            key, value = part.split("=", 1)
            result[key.strip().lower()] = value.strip()
    return result


def normalise(alert):
    """Pick out the useful fields from a raw Wazuh alert."""
    rule = alert.get("rule", {})
    agent = alert.get("agent", {})
    ev = alert.get("data", {}).get("win", {}).get("eventdata", {})
    system = alert.get("data", {}).get("win", {}).get("system", {})

    mitre = rule.get("mitre", {}).get("id", [])
    if isinstance(mitre, str):
        mitre = [mitre]

    hashes = parse_hashes(ev.get("hashes"))
    ips = [ip for ip in (ev.get("sourceIp"), ev.get("destinationIp")) if ip]

    return {
        "alert_id": alert.get("_id"),
        "timestamp": alert.get("timestamp"),
        "rule_id": rule.get("id"),
        "rule_level": int(rule.get("level", 0)),
        "description": rule.get("description"),
        "mitre_ids": mitre,
        "agent_name": agent.get("name"),
        "user": ev.get("user"),
        "image": ev.get("image"),
        "parent_image": ev.get("parentImage"),
        "command_line": mask_secrets(ev.get("commandLine")),
        "parent_command_line": mask_secrets(ev.get("parentCommandLine")),
        "sha256": hashes.get("sha256"),
        "md5": hashes.get("md5"),
        "ips": ips,
        "event_id": system.get("eventID"),
        "target_filename": ev.get("targetFilename"),
        "script_path": ev.get("path"),
        "script_text": mask_secrets(ev.get("scriptBlockText")),
    }