import re
import json
import sys
from datetime import datetime, timezone


try:
    with open("threat_feed.json") as file:
        threat_feed = json.load(file)
except FileNotFoundError:
    print("[ERROR] Threat feed file not found.")
    sys.exit(1)
except json.JSONDecodeError:
    print("[ERROR] Threat feed contains invalid JSON.")
    sys.exit(1)

if len(sys.argv) < 2:
    print("[ERROR] No log entry provided.")
    sys.exit(1)

log_entry = sys.argv[1]

dst_match = re.search(r"dst=(\d+\.\d+\.\d+\.\d+)", log_entry)
src_match = re.search(r"src=(\d+\.\d+\.\d+\.\d+)", log_entry)
url_match = re.search(r'https?://[^\s"]+', log_entry)

threat_detected = False
alerts = []

timestamp = (
    datetime.now(timezone.utc)
    .isoformat(timespec="seconds")
    .replace("+00:00", "Z")
)

ip_detected = {
    "src": src_match.group(1) if src_match else None,
    "dst": dst_match.group(1) if dst_match else None
}

for ip_label, ip_value in ip_detected.items():
    if ip_value and ip_value in threat_feed["malicious_ips"]:
        if "allowed" not in log_entry.lower():
            print(f"[ALERT] Malicious IP detected: {ip_label}={ip_value}")
            alerts.append(
                {
                    "timestamp": timestamp,
                    "threat_type": "malicious_ip",
                    "indicator": f"{ip_label}={ip_value}",
                    "log_entry": log_entry,
                }
            )
            threat_detected = True

if url_match:
    url_detected = url_match.group(0)
    if url_detected in threat_feed["malicious_urls"]:
        print(f"[ALERT] Malicious URL detected: {url_detected}")
        alerts.append(
            {
                "timestamp": timestamp,
                "threat_type": "malicious_url",
                "indicator": url_detected,
                "log_entry": log_entry,
            }
        )
        threat_detected = True

try:
    spt_match = re.search(r"spt=(\d+)", log_entry)
    dpt_match = re.search(r"dpt=(\d+)", log_entry)

    spt = int(spt_match.group(1)) if spt_match else -1
    dpt = int(dpt_match.group(1)) if dpt_match else -1

except ValueError:
    print("[ERROR] Invalid port number detected.")
    sys.exit(1)

if spt in threat_feed["malicious_ports"] or dpt in threat_feed["malicious_ports"]:
    print(f"[ALERT] Malicious Port Detected: spt={spt} dpt={dpt}")
    threat_detected = True
    alerts.append(
        {
            "timestamp": timestamp,
            "threat_type": "malicious_port",
            "indicator": {"spt": spt, "dpt": dpt},
            "log_entry": log_entry,
        }
    )

if threat_detected:
    lines = ""
    for alert in alerts:
        lines += json.dumps(alert) + "\n"

    with open("alerts.json", "a") as f:
        f.write(lines)

    print("[ALERT] Threat recorded in alerts.json.")
else:
    print("[INFO] No threats detected.")