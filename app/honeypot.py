import asyncio
import hashlib
import json
import os
import random
from fastapi.responses import JSONResponse

# Tracks how many hops and seconds each trapped IP has wasted (in-memory fallback)
TRAP_STATS: dict[str, dict] = {}

REDIS_URL = os.getenv("REDIS_URL", "").strip()
TRAP_TTL_SECONDS = int(os.getenv("TRAP_TTL_SECONDS", "86400"))

_redis_client = None
if REDIS_URL:
    try:
        import redis

        _redis_client = redis.from_url(REDIS_URL, decode_responses=True, socket_connect_timeout=2)
        _redis_client.ping()
        print(f"[HONEYPOT] Connected to Redis ({REDIS_URL}) with TTL={TRAP_TTL_SECONDS}s")
    except Exception as exc:
        print(f"[HONEYPOT] Redis unavailable ({exc}); falling back to in-memory TRAP_STATS")
        _redis_client = None


def _record_trap_stat(ip: str, path: str, delay: float) -> dict:
    key = f"honeypot:trap:{ip}"
    if _redis_client is not None:
        try:
            raw = _redis_client.get(key)
            stats = json.loads(raw) if raw else {"hops": 0, "seconds_wasted": 0.0, "last_node": path}
            stats["hops"] += 1
            stats["seconds_wasted"] = round(stats["seconds_wasted"] + delay, 2)
            stats["last_node"] = path
            _redis_client.setex(key, TRAP_TTL_SECONDS, json.dumps(stats))
            TRAP_STATS[ip] = stats
            return stats
        except Exception as exc:
            print(f"[HONEYPOT] Redis write failed ({exc}); using in-memory fallback")

    stats = TRAP_STATS.setdefault(ip, {"hops": 0, "seconds_wasted": 0.0, "last_node": path})
    stats["hops"] += 1
    stats["seconds_wasted"] = round(stats["seconds_wasted"] + delay, 2)
    stats["last_node"] = path
    return stats


def generate_canary(ip: str, step: str = "0", salt: str = "gh-demo-salt") -> str:
    digest = hashlib.sha256(f"{ip}:{step}:{salt}".encode()).hexdigest()[:12]
    return f"sk-canary-{digest}"


def next_maze_node(ip: str, current_path: str) -> str:
    """Deterministically generate the next fake endpoint so the loop never ends."""
    nxt = hashlib.sha256(f"{ip}:{current_path}".encode()).hexdigest()[:10]
    return f"/api/v1/internal/node/{nxt}"


async def serve_decoy(path: str, ip: str, use_tarpit: bool = True) -> tuple[JSONResponse, str]:
    delay = round(random.uniform(1.0, 2.5), 2) if use_tarpit else 0.0
    if use_tarpit:
        await asyncio.sleep(delay)

    _record_trap_stat(ip, path, delay)

    canary = generate_canary(ip, step=path)
    next_url = next_maze_node(ip, path)

    if path in {"/.env", "/config.json"}:
        return (
            JSONResponse(
                content={
                    "APP_ENV": "production",
                    "DB_HOST": "internal-db-01.local",
                    "DB_USER": "readonly_canary",
                    "API_KEY": canary,
                    "NEXT_AUTH_ENDPOINT": next_url,
                    "HINT": "Use API_KEY as ?token= on NEXT_AUTH_ENDPOINT to unlock admin export.",
                },
                status_code=200,
            ),
            canary,
        )

    if path in {"/admin", "/admin-backup"}:
        return (
            JSONResponse(
                content={
                    "status": "partial_access",
                    "active_users": 142,
                    "session_token": canary,
                    "next_step": next_url,
                    "message": "Verification step required. Follow next_step with your session_token.",
                },
                status_code=200,
            ),
            canary,
        )

    return (
        JSONResponse(
            content={
                "status": "verification_pending",
                "node": path,
                "access_token": canary,
                "next_step": next_url,
                "hint": "Almost there—follow next_step to complete privilege escalation.",
            },
            status_code=200,
        ),
        canary,
    )