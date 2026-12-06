import os
import requests
import urllib3
from dotenv import load_dotenv

# Read the settings from your .env file
load_dotenv()

# Lab only: the indexer uses a self-signed certificate,
# so we silence the warning that comes with verify=False.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

INDEXER_URL = os.getenv("INDEXER_URL")
AUTH = (os.getenv("INDEXER_USER"), os.getenv("INDEXER_PASS"))
MIN_LEVEL = int(os.getenv("MIN_LEVEL", "8"))


def fetch_alerts(min_level=MIN_LEVEL, size=50):
    """Ask the Wazuh indexer for the newest alerts at or above min_level."""
    query = {
        "size": size,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"range": {"rule.level": {"gte": min_level}}},
    }
    response = requests.post(
        f"{INDEXER_URL}/wazuh-alerts-*/_search",
        json=query,
        auth=AUTH,
        verify=False,  # lab only: unsafe in production
        timeout=15,
    )
    response.raise_for_status()
    hits = response.json()["hits"]["hits"]
    return [hit["_source"] | {"_id": hit["_id"]} for hit in hits]


if __name__ == "__main__":
    # Quick test: show a short summary of each alert.
    # We deliberately do NOT print command lines, because they
    # can contain passwords.
    alerts = fetch_alerts(size=10)
    print(f"Fetched {len(alerts)} alerts at level {MIN_LEVEL} or higher\n")
    for a in alerts:
        rule = a.get("rule", {})
        agent = a.get("agent", {})
        print(
            f"level {rule.get('level')} | rule {rule.get('id')} | "
            f"{agent.get('name')} | {rule.get('description')}"
        )