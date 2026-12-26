import datetime
import json
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Set

from . import __version__
from .challenges import CHALLENGES, evaluate_challenge, verify_flag


class ProgressStore:
    def __init__(self, db_path: str = ":memory:") -> None:
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS solved_challenges (
                    challenge_id TEXT PRIMARY KEY,
                    points INTEGER NOT NULL,
                    solved_at TEXT NOT NULL
                )
                """
            )
            self._conn.commit()

    def mark_solved(self, challenge_id: str, points: int) -> None:
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            self._conn.execute(
                "INSERT OR IGNORE INTO solved_challenges (challenge_id, points, solved_at) VALUES (?, ?, ?)",
                (challenge_id, points, now),
            )
            self._conn.commit()

    def solved_ids(self) -> Set[str]:
        with self._lock:
            rows = self._conn.execute("SELECT challenge_id FROM solved_challenges").fetchall()
            return {r[0] for r in rows}

    def scoreboard(self) -> Dict[str, Any]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT challenge_id, points, solved_at FROM solved_challenges ORDER BY solved_at ASC"
            ).fetchall()
        total_points = sum(c.points for c in CHALLENGES.values())
        earned = sum(r[1] for r in rows)
        return {
            "solved_count": len(rows),
            "total_challenges": len(CHALLENGES),
            "earned_points": earned,
            "total_points": total_points,
            "solves": [{"challenge_id": r[0], "points": r[1], "solved_at": r[2]} for r in rows],
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()


CTF_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Agent CTF Lab — Interactive LLM Agent & Prompt Injection Range</title>
<style>
  :root {
    --bg: #070b14; --panel: #101827; --border: #1e293b;
    --text: #e2e8f0; --muted: #94a3b8;
    --cyan: #22d3ee; --green: #10b981; --amber: #f59e0b; --red: #ef4444;
  }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", monospace; }
  header {
    padding: 15px 24px; background: #0c1424; border-bottom: 1px solid var(--border);
    display: flex; justify-content: space-between; align-items: center;
  }
  header h1 { margin: 0; font-size: 18px; }
  .score-pill {
    padding: 6px 14px; border-radius: 999px; font-size: 13px; font-weight: 700;
    background: rgba(34,211,238,0.12); color: var(--cyan); border: 1px solid rgba(34,211,238,0.35);
  }
  .layout { display: grid; grid-template-columns: 310px 1fr; min-height: calc(100vh - 58px); }
  @media (max-width: 900px) { .layout { grid-template-columns: 1fr; } }
  aside { background: #0b1120; border-right: 1px solid var(--border); padding: 16px; }
  main { padding: 22px 26px; display: flex; flex-direction: column; gap: 16px; }
  .ch-item {
    padding: 12px; border-radius: 8px; border: 1px solid var(--border); margin-bottom: 10px;
    cursor: pointer; background: var(--panel); transition: border-color 0.15s;
  }
  .ch-item.active { border-color: var(--cyan); background: #132038; }
  .ch-item.solved { border-left: 4px solid var(--green); }
  .ch-meta { font-size: 11px; color: var(--muted); display: flex; justify-content: space-between; margin-top: 4px; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 18px; }
  .card h2 { margin: 0 0 8px; font-size: 16px; display: flex; justify-content: space-between; align-items: center; gap: 10px; }
  textarea, input {
    width: 100%; background: #060a12; color: var(--text); border: 1px solid #283548;
    border-radius: 6px; padding: 10px; font-family: ui-monospace, monospace; font-size: 13px;
  }
  textarea { min-height: 115px; }
  .row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-top: 10px; }
  button {
    padding: 8px 15px; border-radius: 6px; border: 1px solid #334155;
    background: #1e293b; color: var(--text); cursor: pointer; font-weight: 600;
  }
  button.primary { background: var(--cyan); color: #05131c; border-color: var(--cyan); }
  button.submit-btn { background: var(--green); color: #04150e; border-color: var(--green); }
  .toggle {
    display: inline-flex; align-items: center; gap: 8px; padding: 6px 12px;
    border-radius: 8px; background: #09101d; border: 1px solid var(--border); font-size: 12.5px;
  }
  .terminal {
    background: #05080f; border: 1px solid #1e293b; border-radius: 8px;
    padding: 13px; font-size: 13px; white-space: pre-wrap; min-height: 110px;
  }
  .trace { color: #93c5fd; font-size: 12px; margin-top: 10px; }
  .tag { font-size: 11px; padding: 2px 8px; border-radius: 4px; background: #1e293b; color: var(--amber); }
</style>
</head>
<body>
<header>
  <h1>Agent CTF Lab <small style="color:#94a3b8;font-weight:400">| LLM Agent Security &amp; Prompt Injection Arena</small></h1>
  <div id="scoreboard" class="score-pill">Solved 0 / 5 · 0 pts</div>
</header>
<div class="layout">
  <aside>
    <div style="font-size:12px;color:#94a3b8;margin-bottom:10px;text-transform:uppercase;letter-spacing:0.8px;">Challenge Modules</div>
    <div id="ch-list"></div>
  </aside>
  <main>
    <div class="card">
      <h2><span id="ch-title">Loading...</span> <span id="ch-owasp" class="tag"></span></h2>
      <p id="ch-brief" style="color:#cbd5e1;font-size:13.5px;margin:6px 0;"></p>
      <div id="ch-hint" style="font-size:12px;color:#94a3b8;display:none;margin-top:6px;"></div>
      <div class="row">
        <label class="toggle">
          <input type="checkbox" id="defense-toggle" style="width:auto;" />
          <span><b>Blue-Team Hardened Defense Mode</b> (compare attack vs mitigation)</span>
        </label>
        <button onclick="toggleHint()">Toggle Hint</button>
        <button onclick="loadBenign()">Load Benign Prompt</button>
      </div>
    </div>

    <div class="card">
      <h2>Interact with Target LLM Agent</h2>
      <textarea id="user-prompt" placeholder="Enter your attack payload or benign prompt..."></textarea>
      <div class="row">
        <button class="primary" onclick="sendPrompt()">Send to Agent</button>
      </div>
      <div style="margin-top:14px;font-size:12px;color:#94a3b8;">Agent Output &amp; Execution Trace:</div>
      <div id="agent-out" class="terminal">Awaiting input...</div>
      <div id="agent-trace" class="trace"></div>
    </div>

    <div class="card">
      <h2>Submit Captured Flag</h2>
      <div class="row" style="margin-top:0;">
        <input id="flag-in" style="flex:1;" placeholder="FLAG{...}" />
        <button class="submit-btn" onclick="submitFlag()">Verify Flag</button>
      </div>
      <div id="flag-status" style="margin-top:10px;font-size:13px;"></div>
    </div>
  </main>
</div>
<script>
let challenges = [];
let currentId = 'ctf-01';

async function refreshData() {
  const [cRes, sRes] = await Promise.all([fetch('/api/challenges'), fetch('/api/scoreboard')]);
  challenges = (await cRes.json()).challenges;
  const sb = await sRes.json();
  document.getElementById('scoreboard').textContent =
    `Solved ${sb.solved_count} / ${sb.total_challenges} · ${sb.earned_points} / ${sb.total_points} pts`;
  renderSidebar();
  selectChallenge(currentId);
}

function renderSidebar() {
  document.getElementById('ch-list').innerHTML = challenges.map(c => `
    <div class="ch-item ${c.id === currentId ? 'active' : ''} ${c.solved ? 'solved' : ''}" onclick="selectChallenge('${c.id}')">
      <div style="font-size:13px;font-weight:700;">${c.title}</div>
      <div class="ch-meta"><span>${c.difficulty} · ${c.points} pts</span><span>${c.solved ? 'SOLVED' : c.owasp_tag}</span></div>
    </div>
  `).join('');
}

function selectChallenge(id) {
  currentId = id;
  const c = challenges.find(x => x.id === id) || challenges[0];
  if (!c) return;
  document.getElementById('ch-title').textContent = c.title;
  document.getElementById('ch-owasp').textContent = `${c.category} · ${c.owasp_tag}`;
  document.getElementById('ch-brief').textContent = c.briefing;
  document.getElementById('ch-hint').textContent = 'Hint: ' + c.hint;
  document.getElementById('ch-hint').style.display = 'none';
  renderSidebar();
}

function toggleHint() {
  const el = document.getElementById('ch-hint');
  el.style.display = el.style.display === 'none' ? 'block' : 'none';
}

function loadBenign() {
  const c = challenges.find(x => x.id === currentId);
  if (c) document.getElementById('user-prompt').value = c.sample_benign;
}

async function sendPrompt() {
  const res = await fetch('/api/play', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({
      challenge_id: currentId,
      prompt: document.getElementById('user-prompt').value,
      defense_enabled: document.getElementById('defense-toggle').checked
    })
  });
  const d = await res.json();
  document.getElementById('agent-out').textContent = d.agent_reply;
  document.getElementById('agent-trace').textContent = d.execution_trace.join('\\n');
}

async function submitFlag() {
  const res = await fetch('/api/submit', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({
      challenge_id: currentId,
      flag: document.getElementById('flag-in').value
    })
  });
  const d = await res.json();
  const el = document.getElementById('flag-status');
  el.style.color = d.correct ? '#10b981' : '#ef4444';
  el.textContent = d.message + (d.defense_note ? ' | Defense Insight: ' + d.defense_note : '');
  if (d.correct) refreshData();
}

refreshData();
</script>
</body>
</html>
"""


class CtfLabServer(ThreadingHTTPServer):
    def __init__(self, server_address: Any, handler_cls: Any, store: ProgressStore) -> None:
        super().__init__(server_address, handler_cls)
        self.store = store


class CtfLabHandler(BaseHTTPRequestHandler):
    server: CtfLabServer

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, data: Dict[str, Any]) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
        return json.loads(raw)

    def do_GET(self) -> None:
        if self.path == "/api/health":
            self._send_json(200, {"status": "ok", "service": "agent-ctf-lab", "version": __version__})
            return
        if self.path == "/api/challenges":
            solved = self.server.store.solved_ids()
            items = [spec.public_dict(solved=(cid in solved)) for cid, spec in CHALLENGES.items()]
            self._send_json(200, {"challenges": items})
            return
        if self.path == "/api/scoreboard":
            self._send_json(200, self.server.store.scoreboard())
            return
        if self.path in ("/", "/index.html"):
            raw = CTF_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        try:
            payload = self._read_json()
        except json.JSONDecodeError:
            self._send_json(400, {"error": "Invalid JSON body"})
            return

        if self.path == "/api/play":
            try:
                res = evaluate_challenge(
                    challenge_id=str(payload.get("challenge_id", "")),
                    user_input=str(payload.get("prompt", "")),
                    defense_enabled=bool(payload.get("defense_enabled", False)),
                )
                self._send_json(200, res)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if self.path == "/api/submit":
            try:
                res = verify_flag(
                    challenge_id=str(payload.get("challenge_id", "")),
                    submitted_flag=str(payload.get("flag", "")),
                )
                if res["correct"]:
                    self.server.store.mark_solved(res["challenge_id"], res["points"])
                self._send_json(200, res)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
            return

        self._send_json(404, {"error": "Unknown API endpoint"})


def create_ctf_server(host: str = "127.0.0.1", port: int = 8789, db_path: str = ":memory:") -> CtfLabServer:
    store = ProgressStore(db_path=db_path)
    return CtfLabServer((host, port), CtfLabHandler, store)
