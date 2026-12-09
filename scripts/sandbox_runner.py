#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

from agentsys import interpreter  # noqa: E402
from thread_pool import append_chat, debug, kill_role, project_dir, read_threads, spawn_role  # noqa: E402

FILE_RE = re.compile(r'(?:^|\n)FILE:\s*([^\r\n]+)\r?\n(.*?)\r?\nEND_FILE', re.S)
BASH_RE = re.compile(r'(?:^|\n)BASH:\s*\r?\n(.*?)\r?\nEND_BASH', re.S)
ASK_RE = re.compile(r'(?:^|\n)ASK_([A-Z0-9_-]+):\s*(.*?)(?=\nASK_[A-Z0-9_-]+:|\nDONE:|\Z)', re.S)
DONE_RE = re.compile(r'(?:^|\n)DONE:\s*(.*)', re.S)


def extract_and_apply_files(project_id: str, text: str) -> list[str]:
    base = project_dir(project_id).resolve()
    saved: list[str] = []
    for rel_path, content in FILE_RE.findall(text):
        rel = rel_path.strip().strip("`'\"").lstrip("/\\")
        target = (base / rel).resolve()
        if base not in target.parents and target != base:
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        body = content.strip("\r\n")
        if body.startswith("```") and body.endswith("```"):
            body = "\n".join(body.splitlines()[1:-1])
        target.write_text(body + "\n", encoding="utf-8")
        saved.append(rel)
    return saved


def run_sandbox_bash(project_id: str, cmd: str, timeout: int = 30) -> str:
    base = project_dir(project_id)
    try:
        res = subprocess.run(["bash", "-lc", cmd], cwd=str(base), capture_output=True, text=True, timeout=timeout)
        out = (res.stdout or "") + (f"\n[stderr]\n{res.stderr}" if res.stderr else "")
        return f"$ {cmd}\n[exit={res.returncode}]\n{out.strip()}"[:4000]
    except subprocess.TimeoutExpired:
        return f"$ {cmd}\n[TIMEOUT {timeout}s]"


def ask_role(project_id: str, role: str, prompt: str, attach: Path | None = None) -> str:
    rows = read_threads(project_id)
    match = next((r for r in rows if r.get("role") == role), None)
    if not match:
        spawn_role(role, project_id)
        rows = read_threads(project_id)
        match = next((r for r in rows if r.get("role") == role), None)
    if not match:
        return f"[err] нет треда для {role}"

    sender = "user" if role == "orchestrator" else "orchestrator"
    append_chat(project_id, sender, role, prompt)

    cmd = [
        interpreter(), str(SCRIPTS / "ask_with_file.py"),
        "--url", match["url"],
        "-q", prompt,
        "--json",
    ]
    if attach and attach.is_file():
        cmd.insert(3, str(attach))

    debug("ask-start", role=role, project=project_id)
    res = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    debug("ask-exit", role=role, code=res.returncode, stderr=(res.stderr or "")[-600:])
    try:
        data = json.loads(res.stdout or "{}")
    except json.JSONDecodeError:
        debug("ask-bad-json", role=role, stdout=(res.stdout or "")[-400:])
        data = {"answer": res.stderr[-400:] or "пустой stdout"}
    ans = data.get("answer", "").strip() or f"[пустой ответ от {role}]"
    append_chat(project_id, role, sender, ans)

    if role == "coder":
        files = extract_and_apply_files(project_id, ans)
        if files:
            append_chat(project_id, "sandbox", "orchestrator", f"Созданы файлы: {', '.join(files)}")
    elif role == "bash":
        cmds = BASH_RE.findall(ans)
        for c in cmds:
            out = run_sandbox_bash(project_id, c.strip())
            append_chat(project_id, "sandbox", "orchestrator", out)

    return ans


def run_orchestrator_loop(project_id: str, goal: str, max_turns: int = 5) -> str:
    base = project_dir(project_id)
    existing = {r["role"] for r in read_threads(project_id)}
    for r in ("coder", "bash"):
        if r not in existing:
            spawn_role(r, project_id)

    fmt_hint = (
        "\n\n[СИСТЕМНОЕ НАПОМИНАНИЕ: угловые скобки отключены. "
        "Отвечай СТРОГО начиная с ASK_CODER:, ASK_BASH: или DONE:]"
    )
    files_now = [p.name for p in base.iterdir() if not p.name.startswith(".")]
    feedback = f"Цель проекта ({project_id}): {goal}\nФайлы в песочнице: {files_now}{fmt_hint}"

    for _ in range(max_turns):
        orch_ans = ask_role(project_id, "orchestrator", feedback)

        done_m = DONE_RE.search(orch_ans)
        if done_m:
            return done_m.group(1).strip()

        asks = ASK_RE.findall(orch_ans)
        if not asks:
            feedback = "Команда не распознана." + fmt_hint
            continue

        reports = []
        for role_raw, task in asks:
            target_role = role_raw.lower()
            role_hint = ""
            if target_role == "coder":
                role_hint = "\n\n[ФОРМАТ ОТВЕТА: FILE: имя_файла\\nкод\\nEND_FILE]"
            elif target_role == "bash":
                role_hint = "\n\n[ФОРМАТ ОТВЕТА: BASH:\\nкоманда\\nEND_BASH]"

            cur_files = sorted([p for p in base.rglob("*") if p.is_file() and not p.name.startswith(".")])
            att = cur_files[0] if cur_files else None
            reply = ask_role(project_id, target_role, task.strip() + role_hint, attach=att)
            reports.append(f"Ответ {target_role}:\n{reply[:2000]}")

        files_now = [p.name for p in base.iterdir() if not p.name.startswith(".")]
        chat_tail = (base / ".chat.jsonl").read_text(encoding="utf-8")[-1500:] if (base / ".chat.jsonl").exists() else ""
        feedback = (
            f"Файлы в песочнице сейчас: {files_now}\n"
            + "\n\n".join(reports)
            + f"\n\nЛог песочницы:\n{chat_tail[-800:]}"
            + fmt_hint
        )

    return "Достигнут лимит итераций."


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", default="demo")
    ap.add_argument("--goal", required=True)
    ap.add_argument("--turns", type=int, default=5)
    args = ap.parse_args()
    print(run_orchestrator_loop(args.project, args.goal, args.turns))
