import ipaddress
import json
import os
import sqlite3
import time
from contextlib import closing
from pathlib import Path

import requests
from dotenv import load_dotenv

load_dotenv()

VT_KEY = os.getenv("VIRUSTOTAL_API_KEY")
ABUSE_KEY = os.getenv("ABUSEIPDB_API_KEY")

# Your .gitignore already blocks *.db, so this cache is never published.
CACHE_DB = Path(__file__).resolve().parent / "enrichment_cache.db"

VT_DELAY_SECONDS = 16  # free tier is about 4 lookups per minute
_last_vt_call = 0.0


def _connect():
    conn = sqlite3.connect(CACHE_DB)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS cache ("
        "key TEXT PRIMARY KEY, result TEXT, "
        "cached_at TEXT DEFAULT CURRENT_TIMESTAMP)"
    )
    return conn


def _cache_get(key):
    with closing(_connect()) as conn:
        row = conn.execute(
            "SELECT result FROM cache WHERE key = ?", (key,)
        ).fetchone()
    return json.loads(row[0]) if row else None


def _cache_set(key, result):
    with closing(_connect()) as conn:
        with conn:
            conn.execute(
                "INSERT OR REPLACE INTO cache (key, result) VALUES (?, ?)",
                (key, json.dumps(result)),
            )


def lookup_hash(sha256):
    """Ask VirusTotal about a file hash. Never raises."""
    global _last_vt_call
    if not sha256:
        return {"status": "no_hash"}

    key = f"vt:{sha256}"
    cached = _cache_get(key)
    if cached:
        return cached

    # Wait if we called VirusTotal too recently
    wait = VT_DELAY_SECONDS - (time.time() - _last_vt_call)
    if wait > 0:
        time.sleep(wait)
    _last_vt_call = time.time()

    try:
        r = requests.get(
            f"https://www.virustotal.com/api/v3/files/{sha256}",
            headers={"x-apikey": VT_KEY},
            timeout=15,
        )
    except requests.RequestException:
        return {"status": "error", "detail": "network problem"}

    if r.status_code == 200:
        stats = r.json()["data"]["attributes"]["last_analysis_stats"]
        result = {
            "status": "found",
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
        }
    elif r.status_code == 404:
        result = {"status": "unknown"}  # VirusTotal has never seen it
    else:
        # Errors such as 429 are NOT cached, so we retry later.
        return {"status": "error", "detail": f"HTTP {r.status_code}"}

    _cache_set(key, result)
    return result


def lookup_ip(ip):
    """Ask AbuseIPDB about a public IP. Never raises."""
    try:
        if not ipaddress.ip_address(ip).is_global:
            return {"status": "skipped_private"}
    except ValueError:
        return {"status": "skipped_invalid"}

    key = f"abuse:{ip}"
    cached = _cache_get(key)
    if cached:
        return cached

    try:
        r = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": ABUSE_KEY, "Accept": "application/json"},
            timeout=15,
        )
    except requests.RequestException:
        return {"status": "error", "detail": "network problem"}

    if r.status_code != 200:
        return {"status": "error", "detail": f"HTTP {r.status_code}"}

    d = r.json()["data"]
    result = {
        "status": "found",
        "abuse_score": d.get("abuseConfidenceScore", 0),
        "total_reports": d.get("totalReports", 0),
        "country": d.get("countryCode"),
    }
    _cache_set(key, result)
    return result


def enrich(alert):
    """Return a copy of a normalised alert with threat-intel results added."""
    return alert | {
        "enrichment": {
            "virustotal": lookup_hash(alert.get("sha256")),
            "abuseipdb": {ip: lookup_ip(ip) for ip in alert.get("ips", [])},
        }
    }