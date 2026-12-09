#!/usr/bin/env python3
"""
Единый безопасный прогон треда-убийцы под прикрытием json_shield и MemoryGuard.
Сам поднимает щит, чистит lock профиля, прогоняет ссылку со скроллом,
выводит статистику щита/памяти и останавливает щит при выходе.
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
PROBE_OUT = ROOT / "probe_out"
sys.path.insert(0, str(SCRIPTS))

from agentsys import interpreter, load_events, port_open, summarize_events, format_summary  # noqa: E402
from analyze_probe import load_reports, render, summarize  # noqa: E402

LINK_FILE = ROOT / "links" / "убийца VRAM и ОЗУ"
PROFILE = PROBE_OUT / "test_firefoxd_copy"
PORT = 8899
LOG_PATH = PROBE_OUT / "shield.jsonl"


def clean_locks(profile: Path) -> None:
    for name in ("lock", ".parentlock", "parent.lock"):
        p = profile / name
        if p.exists() or p.is_symlink():
            p.unlink(missing_ok=True)


def main() -> int:
    if not LINK_FILE.is_file():
        print(f"[verify] не найден файл: {LINK_FILE}", file=sys.stderr)
        return 1
    if not PROFILE.is_dir():
        print(f"[verify] не найден профиль: {PROFILE}", file=sys.stderr)
        return 1

    PROBE_OUT.mkdir(parents=True, exist_ok=True)
    clean_locks(PROFILE)
    LOG_PATH.unlink(missing_ok=True)

    shield_proc = None
    if not port_open(PORT):
        print(f"[verify] поднимаю json_shield на порту {PORT} (лимит текста 1 МБ)...")
        shield_proc = subprocess.Popen(
            [
                interpreter(), str(SCRIPTS / "json_shield.py"),
                "--port", str(PORT),
                "--max-text-bytes", "1000000",
                "--ca-dir", str(PROBE_OUT / "shield_ca"),
                "--log", str(LOG_PATH),
            ],
            cwd=str(ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.STDOUT,
        )
        for _ in range(40):
            if port_open(PORT):
                break
            time.sleep(0.1)
        else:
            print("[verify] щит не стартовал", file=sys.stderr)
            shield_proc.kill()
            return 1

    try:
        print("[verify] запускаю probe_thread.py со скроллом под охраной MemoryGuard...")
        cmd = [
            interpreter(), str(SCRIPTS / "probe_thread.py"), str(LINK_FILE),
            "--allow-heavy",
            "--proxy-port", str(PORT),
            "--profile", str(PROFILE),
            "--max-tree-mb", "1100",
            "--max-ramp-mb", "450",
            "--min-free-mb", "350",
            "--scroll", "3",
            "--wait", "12",
            "--out", str(PROBE_OUT),
        ]
        res = subprocess.run(cmd, cwd=str(ROOT))

        print("\n" + "=" * 60)
        print("1. СТАТИСТИКА СЕТЕВОГО ЩИТА (json_shield):")
        events = load_events(LOG_PATH)
        print(format_summary(summarize_events(events)))

        print("\n2. АНАЛИЗ ПАМЯТИ И ТРАФИКА БРАУЗЕРА:")
        reqs, summ = load_reports(PROBE_OUT)
        print(render(summarize(reqs, summ), summ))
        print("=" * 60)

        return res.returncode
    finally:
        if shield_proc is not None:
            shield_proc.terminate()
            try:
                shield_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                shield_proc.kill()
            print("[verify] щит остановлен.")


if __name__ == "__main__":
    sys.exit(main())
