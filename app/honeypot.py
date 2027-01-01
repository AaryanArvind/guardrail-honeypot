import asyncio
import hashlib
import random
from fastapi.responses import JSONResponse

# Tracks how many hops and seconds each trapped IP has wasted
TRAP_STATS: dict[str, dict] = {}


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

    stats = TRAP_STATS.setdefault(ip, {"hops": 0, "seconds_wasted": 0.0, "last_node": path})
    stats["hops"] += 1
    stats["seconds_wasted"] = round(stats["seconds_wasted"] + delay, 2)
    stats["last_node"] = path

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