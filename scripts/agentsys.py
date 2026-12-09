#!/usr/bin/env python3
"""
Единственный вход для старшего агента. Репозиторий не читать.

    python3 scripts/agentsys.py status
    python3 scripts/agentsys.py ask --role summarizer --text "короткий вопрос"
    python3 scripts/agentsys.py ask --print --role coder --text "..."

status печатает экран, а не файлы. ask открывает новый тред Google AI
(udm=50, без истории) через json_shield и возвращает только выжимку.
Файл links/убийца VRAM и ОЗУ не читается и не открывается.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote_plus, urlsplit

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
PROMPTS = ROOT / "prompts"
PROBE_OUT = ROOT / "probe_out"
DEFAULT_PROFILE = PROBE_OUT / "test_firefoxd_copy"
DEFAULT_PORT = 8899
KILLER_MARK = "убийца"
MIN_ASK_FREE_MB = 700
ASK_CHAR_LIMIT = 600
ROLES = ("summarizer", "coder", "reviewer", "orchestrator")

sys.path.insert(0, str(SCRIPTS))

from json_shield import free_mb  # noqa: E402
from probe_thread import heavy_reasons  # noqa: E402


@dataclass
class AskPlan:
    refusal: str | None
    url: str = ""
    argv: list[str] | None = None
    out: Path = PROBE_OUT
    tag: str = ""
    link_file: Path = PROBE_OUT / "ask_link.txt"


def interpreter() -> str:
    """Настоящий CPython. В Kodik sys.executable бывает AppImage и съедает аргументы."""
    exe = Path(sys.executable)
    if exe.name.startswith("python"):
        return str(exe)
    for candidate in ("/usr/bin/python3.14", "/usr/bin/python3"):
        if Path(candidate).is_file():
            return candidate
    return str(exe)


def port_open(port: int, host: str = "127.0.0.1") -> bool:
    sock = socket.socket()
    sock.settimeout(0.3)
    try:
        return sock.connect_ex((host, port)) == 0
    except OSError:
        return False
    finally:
        sock.close()


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def live_lock(profile: Path) -> str | None:
    """Живой lock Firefox. Пустой .parentlock после прогона — не занятость."""
    for name in ("parent.lock", ".parentlock", "lock"):
        path = profile / name
        if not path.exists():
            continue
        if path.is_symlink():
            match = re.search(r"(\d+)$", os.readlink(path))
            if match and pid_alive(int(match.group(1))):
                return f"профиль занят pid {match.group(1)}"
            continue
        if path.stat().st_size == 0:
            continue
        return f"профиль занят ({name})"
    return None


def short_url(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.netloc}{parts.path}"[:80]


def load_events(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    events = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return events


def summarize_events(events: list[dict]) -> dict:
    counts: dict[str, int] = {}
    max_seen = 0
    cuts = []
    for event in events:
        action = str(event.get("action") or "?")
        counts[action] = counts.get(action, 0) + 1
        seen = int(event.get("seen") or 0)
        max_seen = max(max_seen, seen)
        if action == "cut":
            cuts.append({
                "url": short_url(str(event.get("url") or "")),
                "declared": event.get("declared"),
                "seen": seen,
                "reason": str(event.get("reason") or "")[:80],
            })
    return {"n": len(events), "counts": counts, "max_seen": max_seen, "cuts": cuts[-5:]}


def format_summary(summary: dict) -> str:
    counts = " ".join(f"{k}={v}" for k, v in sorted(summary["counts"].items())) or "пусто"
    lines = [f"журнал: {summary['n']} событий, {counts}, max_seen={summary['max_seen']}"]
    if not summary["cuts"]:
        lines.append("cut: нет")
    for cut in summary["cuts"]:
        lines.append(
            f"cut {cut['declared']} Б на {cut['url']} ({cut['reason']})"
        )
    return "\n".join(lines)


def extract_answer(text: str, limit: int = 1200) -> str:
    """Выжимка ответа. Терпит сломанные ``` и обрыв без КОНЕЦ."""
    marked = re.search(r"ОТВЕТ:\s*(.*?)(?:\nКОНЕЦ\b|$)", text, re.S)
    if marked and marked.group(1).strip():
        body = marked.group(1).strip()
    else:
        fenced = re.findall(r"```[a-zA-Z0-9_-]*\n(.*?)```", text, re.S)
        if fenced:
            body = max(fenced, key=len).strip()
        elif "```" in text:
            tail = text.split("```", 1)[1]
            first, _, rest = tail.partition("\n")
            body = (rest if rest and len(first) < 20 and " " not in first.strip() else tail).strip()
        else:
            lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
            body = "\n".join(lines[-30:])
    body = re.sub(r"\n{3,}", "\n\n", body).strip()
    if len(body) > limit:
        return body[:limit] + "…"
    return body


def load_role(role: str) -> str:
    path = PROMPTS / f"{role}.txt"
    if not path.is_file():
        raise FileNotFoundError(path)
    return path.read_text(encoding="utf-8").strip()


def compose_ask(role_text: str, task: str, limit: int = ASK_CHAR_LIMIT) -> str:
    task = task.strip()
    # Одна строка: многострочный query probe_thread считает вставленным дампом.
    body = re.sub(r"\s+", " ", f"{role_text} ЗАДАЧА: {task} Формат: ОТВЕТ: текст КОНЕЦ.").strip()
    return body[:limit]


def fresh_ai_url(question: str) -> str:
    return "https://www.google.com/search?udm=50&hl=ru&q=" + quote_plus(question)


def plan_ask(
    task: str,
    role: str = "summarizer",
    link: Path | None = None,
    port: int = DEFAULT_PORT,
    profile: Path = DEFAULT_PROFILE,
    out: Path = PROBE_OUT,
    free: float | None = None,
    wait: float = 12,
) -> AskPlan:
    if link is not None and KILLER_MARK in link.name:
        return AskPlan(refusal="отказ: это ссылка-убийца, не открываю")
    if not task.strip():
        return AskPlan(refusal="отказ: пустая задача")
    if role not in ROLES:
        return AskPlan(refusal="отказ: роль одна из " + ", ".join(ROLES))
    if free is None:
        free = free_mb()
    if free is not None and free < MIN_ASK_FREE_MB:
        return AskPlan(refusal=f"отказ: свободно {free:.0f} МБ, для ask нужно {MIN_ASK_FREE_MB}")
    if not profile.is_dir():
        return AskPlan(refusal=f"отказ: нет профиля с CA: {profile}")
    busy = live_lock(profile)
    if busy:
        return AskPlan(refusal="отказ: " + busy)
    try:
        question = compose_ask(load_role(role), task)
    except FileNotFoundError:
        return AskPlan(refusal=f"отказ: нет prompts/{role}.txt")
    if link is None:
        url = fresh_ai_url(question)
    else:
        from probe_thread import read_link
        url = read_link(link, 0)
    reasons = heavy_reasons(url)
    if reasons:
        return AskPlan(refusal="отказ: вопрос не лезет в новый тред: " + ", ".join(reasons))
    tag = hashlib.sha1(url.encode()).hexdigest()[:10]
    link_file = out / "ask_link.txt"
    argv = [
        interpreter(), str(SCRIPTS / "probe_thread.py"), str(link_file),
        "--scroll", "0", "--wait", str(wait),
        "--proxy-port", str(port),
        "--profile", str(profile),
        "--min-free-mb", "300",
        "--max-tree-mb", "1100",
        "--max-ramp-mb", "400",
        "--out", str(out),
    ]
    return AskPlan(refusal=None, url=url, argv=argv, out=out, tag=tag, link_file=link_file)


def status_text(port: int = DEFAULT_PORT, log: Path = PROBE_OUT / "shield.jsonl",
                profile: Path = DEFAULT_PROFILE) -> str:
    free = free_mb()
    free_s = f"{free:.0f} МБ" if free is not None else "неизвестно"
    shield = "слушает" if port_open(port) else "не слушает"
    lines = [
        f"свободно {free_s}",
        f"щит 127.0.0.1:{port} {shield}",
        format_summary(summarize_events(load_events(log))),
    ]
    if profile.is_dir():
        busy = live_lock(profile)
        lines.append(f"профиль {profile.name}: {busy or 'свободен'}")
    else:
        lines.append(f"профиль {profile} нет")
    lines.append("вызов: python3 scripts/agentsys.py ask --role summarizer --text \"...\"")
    lines.append("не открывать: links/убийца VRAM и ОЗУ")
    return "\n".join(lines)


def start_shield(port: int, log: Path) -> int:
    if port_open(port):
        print(f"[agentsys] щит уже слушает {port}")
        return 0
    log.parent.mkdir(parents=True, exist_ok=True)
    proc_log = log.parent / "shield-process.log"
    fh = proc_log.open("a", encoding="utf-8")
    proc = subprocess.Popen(
        [interpreter(), str(SCRIPTS / "json_shield.py"), "--port", str(port),
         "--ca-dir", str(PROBE_OUT / "shield_ca"), "--log", str(log)],
        cwd=str(ROOT), stdout=fh, stderr=subprocess.STDOUT, start_new_session=True,
    )
    (log.parent / "shield.pid").write_text(str(proc.pid), encoding="ascii")
    for _ in range(30):
        if port_open(port):
            print(f"[agentsys] щит запущен, pid {proc.pid}, порт {port}")
            return 0
        if proc.poll() is not None:
            print(f"[agentsys] щит вышел с кодом {proc.returncode}", file=sys.stderr)
            return 1
        time.sleep(0.1)
    print("[agentsys] щит не открыл порт", file=sys.stderr)
    return 1


def run_ask(plan: AskPlan, port: int) -> int:
    assert plan.argv is not None
    if not port_open(port):
        code = start_shield(port, PROBE_OUT / "shield.jsonl")
        if code != 0:
            return code
    plan.link_file.parent.mkdir(parents=True, exist_ok=True)
    plan.link_file.write_text(plan.url + "\n", encoding="utf-8")
    before = load_events(PROBE_OUT / "shield.jsonl")
    proc = subprocess.run(plan.argv, cwd=str(ROOT))
    summary_path = plan.out / f"summary_{plan.tag}.json"
    text = ""
    peak = "?"
    if summary_path.is_file():
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        text = summary.get("text_head") or ""
        peak = summary.get("peak_tree_mb", "?")
        if summary.get("tripped"):
            print(f"[agentsys] предохранитель: {summary['tripped']}", file=sys.stderr)
        if summary.get("error"):
            print(f"[agentsys] ошибка браузера: {summary['error']}", file=sys.stderr)
    after = load_events(PROBE_OUT / "shield.jsonl")
    delta = after[len(before):] if len(after) >= len(before) else after
    print(f"[agentsys] код {proc.returncode}, пик браузера {peak} МБ")
    print(format_summary(summarize_events(delta)))
    print("[agentsys] выжимка:")
    print(extract_answer(text) or "(пустой ответ — смотри код выше, HTML не читай)")
    return proc.returncode


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd")

    st = sub.add_parser("status", help="экран: память, щит, сжатый журнал")
    st.add_argument("--port", type=int, default=DEFAULT_PORT)

    sh = sub.add_parser("shield", help="поднять или остановить щит")
    sh.add_argument("--stop", action="store_true")
    sh.add_argument("--port", type=int, default=DEFAULT_PORT)

    ask = sub.add_parser("ask", help="новый тред через щит, в ответ только выжимка")
    ask.add_argument("--role", default="summarizer", choices=ROLES)
    ask.add_argument("--text", default="")
    ask.add_argument("--text-file", type=Path)
    ask.add_argument("--link", type=Path, default=None)
    ask.add_argument("--print", action="store_true", help="показать команду, браузер не запускать")
    ask.add_argument("--port", type=int, default=DEFAULT_PORT)
    ask.add_argument("--wait", type=float, default=12)

    args = ap.parse_args(argv)
    if args.cmd in (None, "status"):
        print(status_text(port=getattr(args, "port", DEFAULT_PORT)))
        return 0
    if args.cmd == "shield":
        if args.stop:
            pid_path = PROBE_OUT / "shield.pid"
            if not pid_path.is_file():
                print("[agentsys] pid щита нет")
                return 1
            pid = int(pid_path.read_text().strip())
            os.kill(pid, 15)
            print(f"[agentsys] остановил щит {pid}")
            return 0
        return start_shield(args.port, PROBE_OUT / "shield.jsonl")

    task = args.text
    if args.text_file:
        task = args.text_file.read_text(encoding="utf-8")
    plan = plan_ask(task, role=args.role, link=args.link, port=args.port, wait=args.wait)
    if plan.refusal:
        print("[agentsys]", plan.refusal, file=sys.stderr)
        return 2
    if args.print:
        print(" ".join(plan.argv or []))
        print("url", short_url(plan.url))
        return 0
    return run_ask(plan, args.port)


if __name__ == "__main__":
    sys.exit(main())
