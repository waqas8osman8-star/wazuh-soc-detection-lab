import json
from collections import Counter

counts = Counter()
with open("/var/ossec/logs/alerts/alerts.json") as f:
    for line in f:
        try:
            alert = json.loads(line)
        except json.JSONDecodeError:
            continue
        rule = alert["rule"]
        if rule["level"] >= 7:
            key = (rule["level"], rule["id"], rule["description"], alert["agent"]["name"])
            counts[key] += 1

for (level, rule_id, desc, host), n in sorted(counts.items(), reverse=True):
    priority = "HIGH" if level >= 10 else "MEDIUM"
    print(f"{priority:6} {rule_id} x{n} {host}: {desc}")
