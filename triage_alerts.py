import requests
import urllib3
from datetime import datetime

# Suppress self-signed cert warnings for local lab
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

INDEXER_URL = "https://localhost:9200/wazuh-alerts-*/_search"
AUTH = ("admin", "SecretPassword")

def fetch_high_priority_alerts(min_level=7, size=10):
    query = {
        "size": size,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {
            "range": {
                "rule.level": {"gte": min_level}
            }
        }
    }
    response = requests.get(INDEXER_URL, auth=AUTH, json=query, verify=False)
    response.raise_for_status()
    return response.json()["hits"]["hits"]

def triage_report():
    alerts = fetch_high_priority_alerts(min_level=7, size=10)
    print(f"\n=== AUTOMATED SIEM TRIAGE REPORT ({datetime.now().strftime('%Y-%m-%d %H:%M:%S')}) ===")
    print(f"Found {len(alerts)} recent alerts (Severity Level >= 7)\n")

    for i, hit in enumerate(alerts, 1):
        src = hit["_source"]
        rule = src.get("rule", {})
        agent = src.get("agent", {}).get("name", "wazuh-manager")
        level = rule.get("level", 0)
        severity = "CRITICAL" if level >= 12 else "HIGH" if level >= 10 else "MEDIUM"

        print(f"[{i}] [{severity} | Level {level}] Rule {rule.get('id')}: {rule.get('description')}")
        print(f"    Host: {agent} | Time: {src.get('timestamp')}")
        if "mitre" in rule:
            tactics = ", ".join(rule["mitre"].get("tactic", []))
            print(f"    MITRE ATT&CK: {tactics}")
        print("-" * 70)

if __name__ == "__main__":
    triage_report()
