# Techniques you have personally tested in your lab. These are
# persistence or cover-your-tracks techniques, so we add a point.
HIGH_RISK_TECHNIQUES = {
    "T1136.001",  # create local account
    "T1053.005",  # scheduled task
    "T1547.001",  # registry run keys
    "T1070.001",  # clear event logs
}


def level_points(level):
    """Points from the Wazuh rule level."""
    if level >= 15:
        return 4
    if level >= 12:
        return 3
    if level >= 10:
        return 2
    if level >= 8:
        return 1
    return 0


def label_for(points):
    """Turn a points total into a priority label."""
    if points >= 6:
        return "CRITICAL"
    if points >= 4:
        return "HIGH"
    if points >= 2:
        return "MEDIUM"
    return "LOW"


def score(alert):
    """Explainable priority. Works with or without enrichment."""
    points = 0
    reasons = []

    level = alert.get("rule_level", 0)
    p = level_points(level)
    points += p
    reasons.append(f"Wazuh rule level {level} (+{p})")

    mitre = alert.get("mitre_ids") or []
    if mitre:
        points += 1
        reasons.append(f"Mapped to MITRE {', '.join(mitre)} (+1)")
    if HIGH_RISK_TECHNIQUES & set(mitre):
        points += 1
        reasons.append("Technique linked to persistence or covering tracks (+1)")

    enrichment = alert.get("enrichment", {})

    vt = enrichment.get("virustotal", {})
    if vt.get("status") == "found":
        malicious = vt.get("malicious", 0)
        if malicious >= 5:
            points += 4
            reasons.append(f"VirusTotal: {malicious} engines say malicious (+4)")
        elif malicious >= 1:
            points += 2
            reasons.append(f"VirusTotal: {malicious} engines say malicious (+2)")
        elif vt.get("suspicious", 0) >= 1:
            points += 1
            reasons.append("VirusTotal: some engines say suspicious (+1)")

    worst_abuse = 0
    for result in enrichment.get("abuseipdb", {}).values():
        if result.get("status") == "found":
            worst_abuse = max(worst_abuse, result.get("abuse_score", 0))
    if worst_abuse >= 75:
        points += 3
        reasons.append(f"AbuseIPDB confidence {worst_abuse}% (+3)")
    elif worst_abuse >= 25:
        points += 1
        reasons.append(f"AbuseIPDB confidence {worst_abuse}% (+1)")

    return {
        "priority": label_for(points),
        "points": points,
        "reasons": reasons,
    }