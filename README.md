Guardrail + Endless Labyrinth Honeypot

A defense-in-depth FastAPI demo that pairs a guardrail middleware (blocking and redirecting suspicious requests) with an endless labyrinth honeypot (trapping attackers and automated agents in an unwinnable loop with deterministic canary tokens and an escalating tarpit).

How It Works

1. Guardrail Layer (app/middleware.py, app/rules.json)
Inspects incoming paths and URL-decoded query strings for suspicious patterns (SQL injection, path traversal, prompt injection) and known decoy endpoints (/.env, /config.json, /admin, /admin-backup).

2. Endless Labyrinth Honeypot (app/honeypot.py)
Instead of returning a 403 Forbidden (which signals attackers to tweak their payload), flagged IPs are silently routed into a deterministic maze (/api/v1/internal/node/<hash>). Every hop hands back a fresh per-IP canary token (sk-canary-...) and a plausible next step—with no exit and no access to real data.

3. Escalating Tarpit
Non-blocking asyncio.sleep delays scale with each hop (min(1.0 + hops * 0.5, 8.0) seconds), draining attacker/AI compute while keeping the server responsive for legitimate users.

4. Live Dashboard & Persistent Stats (/dashboard)
Auto-refreshes every 3 seconds to display trapped IPs, total hops, wasted time, and the last visited node. Stats persist to trap_stats.json across restarts.

Project Structure

guardrail-honeypot/
├── app/
│   ├── honeypot.py       # Endless maze generator, canary tokens, escalating tarpit
│   ├── logger.py         # Event logging
│   ├── main.py           # FastAPI app & live /dashboard
│   ├── middleware.py     # Guardrail inspection & dynamic redirection
│   └── rules.json        # Decoy paths & suspicious regex rules
├── .gitignore
├── requirements.txt
└── README.md

Quick Start

python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

- Clean endpoint: http://127.0.0.1:8000/api/items?search=laptop
- Live dashboard: http://127.0.0.1:8000/dashboard
- Trigger the labyrinth: http://127.0.0.1:8000/api/items?search=union+select+1 or http://127.0.0.1:8000/.env

Limitations & Future Improvements

This is a local proof-of-concept / learning lab, not a production WAF:
- IP tracking uses in-memory sets backed by a local JSON file; a production setup would use Redis with TTL expiration and rate limiting.
- Detection currently inspects paths and query strings using regex; adding JSON body inspection, header/User-Agent checks, and double-encoding normalization would broaden coverage.
- Only 127.0.0.1 is intended for local testing.
