#!/usr/bin/env python3
import json
import time
import os
import requests
import urllib3
from datetime import datetime

urllib3.disable_warnings()

OPENSEARCH_URL = "https://127.0.0.1:9200"
USERNAME = "admin"
PASSWORD = "j.psEOsqYG9rTLpn6n+O4NpwIyPUaWmf"

FILES = {
    "/var/ossec/logs/alerts/alerts.json": "/var/lib/wazuh-forwarder/position",
    "/var/log/suricata/eve.json": "/var/lib/wazuh-forwarder/position_suricata"
}

os.makedirs("/var/lib/wazuh-forwarder", exist_ok=True)

def get_position(state_file, alerts_file):
    try:
        pos = int(open(state_file).read().strip())
        file_size = os.path.getsize(alerts_file)
        if pos > file_size:
            print(f"Position reset — fichier réinitialisé : {alerts_file}")
            return 0
        return pos
    except:
        return 0

def save_position(state_file, pos):
    open(state_file, 'w').write(str(pos))

def send_alert(alert, source_file):
    ts = alert.get("timestamp", datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"))
    date = ts[:10].replace("-", ".")

    if "suricata" in source_file:
        index = f"suricata-alerts-{date}"
    else:
        index = f"wazuh-alerts-4.x-{date}"

    r = requests.post(
        f"{OPENSEARCH_URL}/{index}/_doc",
        json=alert,
        auth=(USERNAME, PASSWORD),
        verify=False,
        timeout=5
    )
    return r.status_code in [200, 201]

def process_file(alerts_file, state_file):
    try:
        pos = get_position(state_file, alerts_file)
        with open(alerts_file, 'r', encoding='utf-8', errors='ignore') as f:
            f.seek(pos)
            lines = f.readlines()
            new_pos = f.tell()
        count = 0
        for line in lines:
            line = line.strip()
            if line:
                try:
                    alert = json.loads(line)
                    if send_alert(alert, alerts_file):
                        count += 1
                except:
                    pass
        if count > 0:
            print(f"Sent {count} alerts from {alerts_file}")
            save_position(state_file, new_pos)
        elif lines:
            save_position(state_file, new_pos)
    except Exception as e:
        print(f"Error processing {alerts_file}: {e}")

print("Starting wazuh-to-opensearch forwarder...")
while True:
    for alerts_file, state_file in FILES.items():
        process_file(alerts_file, state_file)
    time.sleep(5)
