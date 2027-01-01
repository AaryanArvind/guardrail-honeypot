import json
import os
import threading
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

LOG_FILE = Path("honeypot_hits.log")
WEBHOOK_URL = os.getenv("WEBHOOK_URL", "").strip()


def _send_webhook(event: dict) -> None:
    if not WEBHOOK_URL:
        return
    try:
        data = json.dumps(event).encode("utf-8")
        req = urllib.request.Request(
            WEBHOOK_URL,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=3):
            pass
    except Exception as exc:
        print(f"[HONEYPOT] Webhook failed: {exc}")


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
    if WEBHOOK_URL:
        threading.Thread(target=_send_webhook, args=(event,), daemon=True).start()
    return event