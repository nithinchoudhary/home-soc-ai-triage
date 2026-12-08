import sqlite3
from contextlib import closing
from pathlib import Path

# Stored next to this file. Your .gitignore already blocks *.db files,
# so this database will never be published.
DEFAULT_DB = Path(__file__).resolve().parent / "seen_alerts.db"


def _connect(db_path=DEFAULT_DB):
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS seen ("
        "alert_id TEXT PRIMARY KEY, "
        "seen_at TEXT DEFAULT CURRENT_TIMESTAMP)"
    )
    return conn


def already_seen(alert_id, db_path=DEFAULT_DB):
    """True if this alert ID was already processed."""
    with closing(_connect(db_path)) as conn:
        row = conn.execute(
            "SELECT 1 FROM seen WHERE alert_id = ?", (alert_id,)
        ).fetchone()
    return row is not None


def mark_seen(alert_id, db_path=DEFAULT_DB):
    """Remember that this alert ID has been processed."""
    with closing(_connect(db_path)) as conn:
        with conn:  # commits the change
            conn.execute(
                "INSERT OR IGNORE INTO seen (alert_id) VALUES (?)",
                (alert_id,),
            )

def mark_many_seen(alert_ids, db_path=DEFAULT_DB):
    """Mark many alert IDs as processed in one go."""
    with closing(_connect(db_path)) as conn:
        with conn:
            conn.executemany(
                "INSERT OR IGNORE INTO seen (alert_id) VALUES (?)",
                [(alert_id,) for alert_id in alert_ids],
            )