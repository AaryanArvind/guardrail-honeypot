from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from app.honeypot import TRAP_STATS
from app.middleware import GuardrailHoneypotMiddleware

app = FastAPI(title="Guardrail + Honeypot Labyrinth")
app.add_middleware(GuardrailHoneypotMiddleware)


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.get("/api/items")
def get_items(search: str = ""):
    return {"items": ["laptop", "keyboard", "mouse"], "query": search}


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard():
    total_hops = sum(s["hops"] for s in TRAP_STATS.values())
    total_time = round(sum(s["seconds_wasted"] for s in TRAP_STATS.values()), 2)
    rows = "".join(
        f"<tr><td>{ip}</td><td>{s['hops']}</td><td>{s['seconds_wasted']}s</td><td><code>{s['last_node']}</code></td></tr>"
        for ip, s in TRAP_STATS.items()
    ) or "<tr><td colspan='4'>No attackers trapped yet.</td></tr>"

    return f"""
    <html>
      <head>
        <title>Guardrail + Honeypot Dashboard</title>
        <meta http-equiv="refresh" content="3">
        <style>
          body {{ font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; padding: 2rem; }}
          .cards {{ display: flex; gap: 1rem; margin-bottom: 1.5rem; }}
          .card {{ background: #1e293b; padding: 1rem 1.5rem; border-radius: 8px; min-width: 160px; }}
          .num {{ font-size: 1.8rem; font-weight: bold; color: #38bdf8; }}
          table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; }}
          th, td {{ padding: 0.75rem 1rem; text-align: left; border-bottom: 1px solid #334155; }}
          th {{ color: #94a3b8; font-size: 0.85rem; text-transform: uppercase; }}
        </style>
      </head>
      <body>
        <h1>Guardrail + Honeypot Labyrinth</h1>
        <div class="cards">
          <div class="card"><div>Trapped IPs</div><div class="num">{len(TRAP_STATS)}</div></div>
          <div class="card"><div>Total Hops</div><div class="num">{total_hops}</div></div>
          <div class="card"><div>Time Wasted</div><div class="num">{total_time}s</div></div>
        </div>
        <table>
          <thead><tr><th>IP Address</th><th>Hops</th><th>Time Wasted</th><th>Last Node</th></tr></thead>
          <tbody>{rows}</tbody>
        </table>
      </body>
    </html>
    """