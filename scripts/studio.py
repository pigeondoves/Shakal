#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
ASSETS_DIR = ROOT / "web_assets"
SANDBOX_ROOT = ROOT / "sandbox"
sys.path.insert(0, str(SCRIPTS))

from sandbox_runner import run_orchestrator_loop  # noqa: E402
from thread_pool import kill_role, project_dir, read_threads, spawn_role  # noqa: E402

MIME = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "application/javascript; charset=utf-8"}


def list_tree(project_id: str) -> list[str]:
    base = project_dir(project_id)
    return [str(p.relative_to(base)) for p in sorted(base.rglob("*")) if p.is_file() and p.name != ".chat.jsonl"]


def read_chat(project_id: str) -> list[dict]:
    log_p = project_dir(project_id) / ".chat.jsonl"
    if not log_p.is_file():
        return []
    out = []
    for line in log_p.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out[-100:]


class StudioHandler(BaseHTTPRequestHandler):
    def _send_raw(self, code: int, raw: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_json(self, code: int, data) -> None:
        self._send_raw(code, json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def log_message(self, fmt, *args):
        pass

    def do_GET(self) -> None:
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        pid = (q.get("project") or ["demo"])[0]

        if u.path == "/" or u.path.startswith("/assets/"):
            rel = "index.html" if u.path == "/" else u.path[len("/assets/"):]
            base = ASSETS_DIR.resolve()
            fp = (base / rel).resolve()
            if (base in fp.parents or fp == base) and fp.is_file():
                self._send_raw(200, fp.read_bytes(), MIME.get(fp.suffix, "application/octet-stream"))
            else:
                self._send_json(404, {"error": "asset not found"})
        elif u.path == "/api/tree":
            self._send_json(200, list_tree(pid))
        elif u.path == "/api/threads":
            self._send_json(200, read_threads(pid))
        elif u.path == "/api/chat":
            self._send_json(200, read_chat(pid))
        elif u.path == "/api/file":
            rel = (q.get("path") or [""])[0]
            base = project_dir(pid).resolve()
            fp = (base / rel).resolve()
            if base in fp.parents and fp.is_file():
                self._send_json(200, {"content": fp.read_text(encoding="utf-8", errors="replace")})
            else:
                self._send_json(404, {"error": "not found"})
        else:
            self._send_json(404, {"error": "unknown"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        pid = body.get("project") or "demo"
        if self.path == "/api/file":
            base = project_dir(pid).resolve()
            fp = (base / body["path"].lstrip("/\\")).resolve()
            if base in fp.parents:
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text(body.get("content", ""), encoding="utf-8")
            self._send_json(200, {"ok": True})
        elif self.path == "/api/spawn":
            self._send_json(200, spawn_role(body.get("role", "coder"), pid))
        elif self.path == "/api/kill":
            self._send_json(200, {"removed": kill_role(body.get("role", ""), pid)})
        elif self.path == "/api/run":
            threading.Thread(target=run_orchestrator_loop, args=(pid, body.get("goal", ""), 6), daemon=True).start()
            self._send_json(200, {"started": True})
        else:
            self._send_json(404, {"error": "unknown"})


def main() -> int:
    ap = argparse.ArgumentParser(description="AgentSys Studio")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    args = ap.parse_args()
    SANDBOX_ROOT.mkdir(parents=True, exist_ok=True)
    srv = ThreadingHTTPServer((args.host, args.port), StudioHandler)
    print(f"[studio] AgentSys Studio: http://{args.host}:{args.port} (assets: {ASSETS_DIR})")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
