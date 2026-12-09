import argparse
import logging
import time

from pipeline.dedupe import DEFAULT_DB, already_seen, mark_many_seen, mark_seen
from pipeline.enrich import enrich
from pipeline.fetch import MIN_LEVEL, fetch_alerts
from pipeline.normalise import normalise
from pipeline.notify import format_message, send_telegram
from pipeline.score import score
from pipeline.triage import triage

POLL_SECONDS = 30
PRIORITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
AI_MIN_PRIORITY = "MEDIUM"  # alerts below this priority get no AI note
TELEGRAM_MIN_PRIORITY = "HIGH"  # only this priority and above is sent to my phone
BASELINE_KEY = "__baseline_done__"  # a marker row: "the first-run baseline happened"

log = logging.getLogger("soc")


def baseline(db, skip_latest=0):
    """First run only: mark existing alerts as seen so old ones are not processed."""
    alerts = fetch_alerts(size=5000)  # newest first
    to_mark = alerts[skip_latest:]
    mark_many_seen([a["_id"] for a in to_mark], db)
    mark_seen(BASELINE_KEY, db)
    log.info(
        "Baseline: marked %d existing alerts as seen, left %d to process",
        len(to_mark), min(skip_latest, len(alerts)),
    )


def handle_alert(raw, db):
    """Normalise, enrich and score one alert, then record it as done."""
    alert = enrich(normalise(raw))
    result = score(alert)
    log.info(
        "%s | rule %s | %s | %s",
        result["priority"], alert["rule_id"], alert["agent_name"], alert["description"],
    )
    for reason in result["reasons"]:
        log.info("    - %s", reason)
    note = None  # stays None when the AI is skipped
    if PRIORITY_ORDER.index(result["priority"]) >= PRIORITY_ORDER.index(AI_MIN_PRIORITY):
        note, source = triage(alert)
        log.info("    AI note (%s): technique %s, confidence %s", source, note["likely_technique"], note["confidence"])
        log.info("    AI summary: %s", note["summary"])
    else:
        log.info("    AI skipped (priority below %s)", AI_MIN_PRIORITY)
    if PRIORITY_ORDER.index(result["priority"]) >= PRIORITY_ORDER.index(TELEGRAM_MIN_PRIORITY):
        if send_telegram(format_message(alert, result["priority"], note)):
            log.info("    Telegram message sent")
        else:
            log.warning("    Telegram message NOT sent (see warning above)")
    mark_seen(raw["_id"], db)  # only after everything above succeeded


def run_cycle(db):
    """One fetch-and-process pass. Returns how many new alerts were found."""
    try:
        alerts = fetch_alerts()
    except Exception as e:
        log.warning("Could not fetch alerts (is the SSH tunnel open?): %s", e)
        return 0

    new = [a for a in alerts if not already_seen(a["_id"], db)]
    for raw in reversed(new):  # oldest first
        try:
            handle_alert(raw, db)
        except Exception:
            log.exception(
                "Error handling alert %s; marking it seen so it is not retried forever",
                raw["_id"],
            )
            mark_seen(raw["_id"], db)
    return len(new)


def main():
    parser = argparse.ArgumentParser(description="Home SOC triage pipeline")
    parser.add_argument("--once", action="store_true",
                        help="run a single cycle and exit")
    parser.add_argument("--db", default=str(DEFAULT_DB),
                        help="path of the seen-alerts database")
    parser.add_argument("--skip-latest", type=int, default=0,
                        help="TESTING: when creating the baseline, leave the "
                             "newest N alerts unprocessed so they get handled")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    log.info("Starting pipeline: minimum level %s, polling every %ss",
             MIN_LEVEL, POLL_SECONDS)

    if not already_seen(BASELINE_KEY, args.db):
        try:
            baseline(args.db, args.skip_latest)
        except Exception as e:
            log.error("Could not create the baseline (is the SSH tunnel open?): %s", e)
            return

    try:
        while True:
            count = run_cycle(args.db)
            if count or args.once:
                log.info("Cycle done: %d new alert(s)", count)
            if args.once:
                break
            time.sleep(POLL_SECONDS)
    except KeyboardInterrupt:
        log.info("Stopped by user")


if __name__ == "__main__":
    main()