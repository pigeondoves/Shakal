#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from camoufox.sync_api import Camoufox

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
PROBE_OUT = ROOT / "probe_out"
sys.path.insert(0, str(SCRIPTS))

from agentsys import interpreter, port_open
from ask_with_file import dbg, smart_attach, submit_prompt
from json_shield import firefox_proxy_prefs
from probe_thread import MemoryGuard
from read_last_block import DEFAULT_PROFILE, EXTRACT_JS, browser_pids, clean_locks


def clean_thread_url(raw_url: str) -> str:
    from urllib.parse import urlencode
    u = urlsplit(raw_url)
    q = parse_qs(u.query)
    keep = {}
    for k in THREAD_KEYS:
        if k in q and q[k]:
            keep[k] = q[k][0]
    if "udm" not in keep:
        keep["udm"] = "50"
    return f"{u.scheme}://{u.netloc}{u.path}?{urlencode(keep)}"


THREAD_KEYS = ("mstk", "smstk", "mtid", "vsrid", "udm", "hl", "csuir", "aep", "atvm", "cs")


def has_thread_id(url: str) -> bool:
    q = parse_qs(urlsplit(url).query)
    return bool(q.get("mstk") or q.get("smstk") or q.get("mtid") or q.get("vsrid"))



def main() -> int:
    ap = argparse.ArgumentParser(description="Создать новый тред Google AI Mode и вернуть его постоянный URL")
    ap.add_argument("-p", "--prompt", default="Принято. Жду дальнейших инструкций.", help="Стартовый промпт (или инструкция роли)")
    ap.add_argument("--role-file", type=Path, help="Путь к .md файлу с системным промптом роли")
    ap.add_argument("--attach", type=Path, help="Опционально прикрепить файл при создании треда")
    ap.add_argument("--save-to", type=Path, help="Сохранить URL нового треда в файл (например, links/coder)")
    ap.add_argument("--profile", type=Path, default=DEFAULT_PROFILE, help="Профиль с CA")
    ap.add_argument("--port", type=int, default=8899, help="Порт json_shield")
    ap.add_argument("--wait", type=float, default=30.0, help="Макс. время ожидания ответа (сек)")
    ap.add_argument("--min-free-mb", type=int, default=180,
                    help="стоп, если свободно меньше. Новый тред легкий; убийцу этот скрипт не открывает")
    ap.add_argument("--no-debug", action="store_true", help="Отключить отладочный вывод в stderr")
    ap.add_argument("--json", action="store_true", help="Вывести результат в JSON")
    args = ap.parse_args()

    debug = not args.no_debug
    t0 = time.time()

    if not args.profile.is_dir():
        print(f"[err] профиль не найден: {args.profile}", file=sys.stderr)
        return 1

    prompt_text = args.prompt
    if args.role_file:
        rf = args.role_file if args.role_file.is_absolute() else (ROOT / args.role_file).resolve()
        if not rf.is_file():
            print(f"[err] файл роли не найден: {rf}", file=sys.stderr)
            return 1
        prompt_text = rf.read_text(encoding="utf-8", errors="replace").strip()

    PROBE_OUT.mkdir(parents=True, exist_ok=True)
    clean_locks(args.profile)

    shield_proc = None
    if not port_open(args.port):
        dbg(debug, t0, f"поднимаю json_shield на порту {args.port}...")
        shield_proc = subprocess.Popen(
            [
                interpreter(), str(SCRIPTS / "json_shield.py"),
                "--port", str(args.port),
                "--max-text-bytes", "1500000",
                "--ca-dir", str(PROBE_OUT / "shield_ca"),
                "--log", str(PROBE_OUT / "shield.jsonl"),
            ],
            cwd=str(ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.STDOUT,
        )
        for _ in range(40):
            if port_open(args.port):
                break
            time.sleep(0.1)
        else:
            print("[err] не удалось запустить json_shield", file=sys.stderr)
            shield_proc.kill()
            return 1

    prefs = firefox_proxy_prefs(args.port)
    prefs["gfx.webrender.software"] = True
    prefs["layers.acceleration.disabled"] = True

    thread_url = ""
    answer = ""
    attach_mode = "none"
    peak_mb = 0.0
    tripped = None

    try:
        dbg(debug, t0, "запускаю Camoufox для создания нового треда...")
        with Camoufox(
            headless=True,
            persistent_context=True,
            user_data_dir=str(args.profile.resolve()),
            block_images=True,
            i_know_what_im_doing=True,
            firefox_user_prefs=prefs,
        ) as ctx:
            page = ctx.pages[0] if getattr(ctx, "pages", None) else ctx.new_page()
            guard = MemoryGuard(browser_pids, min_free_mb=args.min_free_mb, max_tree_mb=1000, max_ramp_mb=400)
            guard.start()
            try:
                start_url = "https://google.com"
                dbg(debug, t0, f"открываю {start_url}")
                page.goto(start_url, wait_until="domcontentloaded", timeout=30000)
                page.wait_for_timeout(1500)

                new_clicked = page.evaluate('''() => {
                    // 1. Поиск по семантическому aria-label / title на любом языке
                    const byLabel = Array.from(document.querySelectorAll('button, [role="button"]')).find(el => {
                        const lbl = (el.getAttribute('aria-label') || el.getAttribute('title') || '').trim();
                        return /^(new thread|new chat|новый чат|новый тред|начать новый)/i.test(lbl) && el.offsetParent !== null;
                    });
                    if (byLabel) { byLabel.click(); return 'aria-label:' + (byLabel.getAttribute('aria-label') || ''); }

                    // 2. Структурный фолбэк: левый рейл навигации (x < 80, верхняя область y < 220, вторая кнопка после меню)
                    const railBtns = Array.from(document.querySelectorAll('button')).filter(el => {
                        if (!el.offsetParent) return false;
                        const r = el.getBoundingClientRect();
                        return r.left >= 0 && r.left < 80 && r.top > 40 && r.top < 220 && r.width >= 32 && r.height >= 32;
                    }).sort((a, b) => a.getBoundingClientRect().top - b.getBoundingClientRect().top);
                    if (railBtns.length >= 2) {
                        railBtns[1].click();
                        return 'rail-pos[1]:' + (railBtns[1].getAttribute('aria-label') || 'no-label');
                    }
                    return null;
                }''')
                dbg(debug, t0, f"клик по кнопке нового треда -> {new_clicked!r}")
                if new_clicked:
                    page.wait_for_timeout(1200)
                    dbg(debug, t0, f"после открытия нового треда url={page.url}")

                if args.attach:
                    af = args.attach if args.attach.is_absolute() else (ROOT / args.attach).resolve()
                    attach_mode = smart_attach(page, af, debug, t0)
                    page.wait_for_timeout(1500)

                send_mode = submit_prompt(page, prompt_text, debug, t0)
                dbg(debug, t0, f"стартовый промпт отправлен ({send_mode}), жду фиксации URL треда...")

                deadline = time.time() + args.wait
                stable = 0
                prev_len = 0
                try:
                    while time.time() < deadline:
                        if guard.tripped:
                            dbg(debug, t0, f"сторож: {guard.tripped}")
                            break
                        page.wait_for_timeout(800)
                        cur_url = page.url
                        if has_thread_id(cur_url) and thread_url != cur_url:
                            thread_url = cur_url
                            dbg(debug, t0, f"получен постоянный URL треда (mstk найден), PSS={guard.peak_tree_mb:.0f} МБ")

                        cur = page.evaluate(EXTRACT_JS) or ""
                        if len(cur) > 10 and not cur.startswith(prompt_text[:20]):
                            answer = cur
                            if len(cur) == prev_len:
                                stable += 1
                                if stable >= 2 and has_thread_id(page.url):
                                    thread_url = page.url
                                    break
                            else:
                                stable = 0
                            prev_len = len(cur)
                    raw_url = thread_url or page.url
                    dbg(debug, t0, f"сырой url: {raw_url[:220]}")
                    if thread_url or not guard.tripped:
                        thread_url = clean_thread_url(raw_url)
                except Exception as exc:
                    dbg(debug, t0, f"страница закрыта: {type(exc).__name__}: {str(exc)[:160]}")
            finally:
                guard.stop()
                peak_mb = guard.peak_tree_mb
                tripped = guard.tripped
    finally:
        if shield_proc is not None:
            shield_proc.terminate()
            try:
                shield_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                shield_proc.kill()

    if args.save_to and thread_url and not tripped:
        out_p = args.save_to if args.save_to.is_absolute() else (ROOT / args.save_to).resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(thread_url + "\n", encoding="utf-8")
        dbg(debug, t0, f"URL треда сохранён в {out_p}")

    if args.json:
        print(json.dumps({
            "ok": bool(thread_url) and has_thread_id(thread_url) and not tripped,
            "url": thread_url,
            "attach_mode": attach_mode,
            "peak_pss_mb": round(peak_mb, 1),
            "tripped": tripped,
            "answer": answer,
        }, ensure_ascii=False, indent=2))
    else:
        if tripped:
            print(f"[GUARD] Остановлено сторожем: {tripped}", file=sys.stderr)
            return 2
        print(f"--- [URL треда создан | mstk={has_thread_id(thread_url)} | PSS: {peak_mb:.1f} МБ] ---")
        print(thread_url)
        if answer:
            print(f"--- [Ответ на инициализацию] ---\n{answer}")

    return 0 if has_thread_id(thread_url) and not tripped else 1


if __name__ == "__main__":
    sys.exit(main())
