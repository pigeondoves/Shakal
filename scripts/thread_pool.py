#!/usr/bin/env python3
from __future__ import annotations

import csv
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
CSV_PATH = ROOT / "threads.csv"
SANDBOX_ROOT = ROOT / "sandbox"
PROMPTS_DIR = ROOT / "prompts"
DEBUG_LOG = ROOT / "probe_out" / "studio_debug.jsonl"

sys.path.insert(0, str(SCRIPTS))
from agentsys import interpreter  # noqa: E402


def debug(event: str, **fields) -> None:
    """Короткий журнал сбоев пула. Не кладёт тела страниц."""
    import time
    DEBUG_LOG.parent.mkdir(parents=True, exist_ok=True)
    rec = {"ts": round(time.time(), 2), "event": event, **fields}
    with DEBUG_LOG.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


def ensure_csv() -> None:
    if not CSV_PATH.is_file():
        CSV_PATH.write_text("url,role,project_id\n", encoding="utf-8")


def read_threads(project_id: str | None = None) -> list[dict[str, str]]:
    ensure_csv()
    with CSV_PATH.open("r", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    if project_id:
        rows = [r for r in rows if r.get("project_id") == project_id]
    return rows


def write_threads(rows: list[dict[str, str]]) -> None:
    with CSV_PATH.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["url", "role", "project_id"])
        w.writeheader()
        for r in rows:
            w.writerow({"url": r["url"], "role": r["role"], "project_id": r["project_id"]})


def project_dir(project_id: str) -> Path:
    safe = "".join(c for c in project_id if c.isalnum() or c in ("-", "_")) or "default"
    d = SANDBOX_ROOT / safe
    d.mkdir(parents=True, exist_ok=True)
    return d


def append_chat(project_id: str, sender: str, role: str, text: str) -> None:
    log_p = project_dir(project_id) / ".chat.jsonl"
    import time
    rec = {"ts": round(time.time(), 2), "sender": sender, "role": role, "text": text}
    with log_p.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def spawn_role(role: str, project_id: str) -> dict:
    role_file = PROMPTS_DIR / f"{role}.md"
    cmd = [interpreter(), str(SCRIPTS / "create_thread.py"), "--json"]
    if role_file.is_file():
        cmd += ["--role-file", str(role_file)]
    else:
        cmd += ["-p", f"Твоя роль в проекте {project_id}: {role}. Жди задач."]

    debug("spawn-start", role=role, project=project_id)
    res = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    debug(
        "spawn-exit", role=role, code=res.returncode,
        stdout=(res.stdout or "")[-800:], stderr=(res.stderr or "")[-800:],
    )
    try:
        data = json.loads(res.stdout or "{}")
    except json.JSONDecodeError as exc:
        debug("spawn-bad-json", role=role, error=str(exc))
        return {"ok": False, "error": "create_thread не вернул JSON", "stderr": (res.stderr or "")[-400:]}
    url = data.get("url", "")
    if not url:
        debug("spawn-no-url", role=role, data=data)
    if url:
        rows = read_threads()
        rows.append({"url": url, "role": role, "project_id": project_id})
        write_threads(rows)
        append_chat(project_id, "system", role, f"Создан тред для роли [{role}]: {url[:75]}...")
    return data


def kill_role(role: str, project_id: str) -> int:
    rows = read_threads()
    kept = []
    removed = 0
    for r in rows:
        if r.get("project_id") == project_id and r.get("role") == role:
            removed += 1
        else:
            kept.append(r)
    if removed:
        write_threads(kept)
        append_chat(project_id, "system", role, f"Тред роли [{role}] погашен оркестратором ({removed} шт.)")
    return removed


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Управление пулом ролей в threads.csv")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_ls = sub.add_parser("list")
    p_ls.add_argument("--project", default=None)

    p_sp = sub.add_parser("spawn")
    p_sp.add_argument("role")
    p_sp.add_argument("--project", default="default")

    p_kl = sub.add_parser("kill")
    p_kl.add_argument("role")
    p_kl.add_argument("--project", default="default")

    args = ap.parse_args()
    if args.cmd == "list":
        print(json.dumps(read_threads(args.project), ensure_ascii=False, indent=2))
    elif args.cmd == "spawn":
        print(json.dumps(spawn_role(args.role, args.project), ensure_ascii=False, indent=2))
    elif args.cmd == "kill":
        print(json.dumps({"removed": kill_role(args.role, args.project)}, ensure_ascii=False))
