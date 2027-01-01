import json
from datetime import datetime, timezone
from pathlib import Path

LOG_FILE = Path("honeypot_hits.log")


def log_event(ip: str, path: str, reason: str, payload: str = "", canary: str = "") -> dict:
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "ip": ip,
        "path": path,
        "reason": reason,
        "payload": payload[:500],
        "canary_token": canary,
    }
    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")
    print(f"[HONEYPOT] {event['ip']} -> {event['path']} ({event['reason']})")
    return event
