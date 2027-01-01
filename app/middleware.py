from urllib.parse import unquote_plus
import json
import re
from pathlib import Path
from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware

from app.honeypot import serve_decoy
from app.logger import log_event

RULES_PATH = Path(__file__).parent / "rules.json"
FLAGGED_IPS: set[str] = set()


def load_rules() -> dict:
    with RULES_PATH.open("r", encoding="utf-8-sig") as f:
        return json.load(f)


class GuardrailHoneypotMiddleware(BaseHTTPMiddleware):
    def __init__(self, app):
        super().__init__(app)
        rules = load_rules()
        self.honeypot_paths = set(rules["honeypot_paths"])
        self.patterns = [
            (p["name"], re.compile(p["regex"])) for p in rules["suspicious_patterns"]
        ]

    async def dispatch(self, request: Request, call_next):
        client_ip = request.client.host if request.client else "unknown"
        path = request.url.path
        query = unquote_plus(str(request.url.query))

        if path in {"/health", "/docs", "/openapi.json", "/dashboard"}:
            return await call_next(request)

        if client_ip in FLAGGED_IPS:
            response, canary = await serve_decoy(path, client_ip)
            log_event(client_ip, path, "repeat_flagged_ip", query, canary)
            return response

        if path in self.honeypot_paths:
            FLAGGED_IPS.add(client_ip)
            response, canary = await serve_decoy(path, client_ip)
            log_event(client_ip, path, "honeypot_path_hit", query, canary)
            return response

        for rule_name, compiled in self.patterns:
            if compiled.search(query):
                FLAGGED_IPS.add(client_ip)
                response, canary = await serve_decoy(path, client_ip)
                log_event(client_ip, path, f"guardrail:{rule_name}", query, canary)
                return response

        return await call_next(request)
