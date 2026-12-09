#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path

from camoufox.sync_api import Camoufox

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
PROBE_OUT = ROOT / "probe_out"
sys.path.insert(0, str(SCRIPTS))

from agentsys import interpreter, port_open
from json_shield import firefox_proxy_prefs
from probe_thread import MemoryGuard
from read_last_block import DEFAULT_LINK, DEFAULT_PROFILE, EXTRACT_JS, browser_pids, clean_locks, read_link


def dbg(enabled: bool, t0: float, msg: str) -> None:
    if enabled:
        print(f"[debug +{time.time() - t0:5.2f}s] {msg}", file=sys.stderr, flush=True)


def find_default_md() -> Path:
    for name in ("goals.md", "success.md", "AGENTS.md", "README.md"):
        p = ROOT / name
        if p.is_file():
            return p
    mds = sorted(ROOT.glob("*.md"))
    if mds:
        return mds[0]
    raise FileNotFoundError("В корне проекта не найдено ни одного .md файла")


def inspect_inputs(page) -> list[dict]:
    return page.evaluate("""() => Array.from(document.querySelectorAll('input[type="file"]')).map((el, i) => ({
        idx: i,
        accept: el.getAttribute('accept') || '*',
        multiple: el.multiple,
        parent: (el.parentElement?.innerText || el.parentElement?.getAttribute('aria-label') || '').trim().slice(0, 40)
    }))""")


def smart_attach(page, file_path: Path, debug: bool, t0: float) -> str:
    dbg(debug, t0, f"inputs до клика '+': {inspect_inputs(page)}")

    plus_btn = page.locator(
        '[data-xid="aim-mars-input-plate"] button[aria-haspopup="menu"], '
        'button[aria-label*="Add files, tools"], '
        'button[aria-label*="Добавить файлы"]'
    ).first
    if plus_btn.count() == 0:
        return "none:no-plus-btn"

    plus_btn.click(timeout=3000)
    page.wait_for_timeout(600)

    # Смотрим все видимые пункты в открывшемся меню
    visible_items = page.evaluate("""() => Array.from(document.querySelectorAll('[role="menuitem"], [role="option"], button, div[role="button"], label'))
        .filter(el => el.offsetParent !== null)
        .map(el => ({
            tag: el.tagName,
            role: el.getAttribute('role') || '',
            text: (el.innerText || el.getAttribute('aria-label') || '').trim().slice(0, 60)
        }))
        .filter(x => x.text)""")
    dbg(debug, t0, f"видимые пункты после '+': {[x['text'] for x in visible_items]}")

    # Кликаем именно по "Add files" / "Добавить файлы" (не "Add images"!) через expect_file_chooser
    for item in visible_items:
        txt = item["text"]
        if re.search(r"add\s+files|upload\s+files?|добавить\s+файл|загрузить\s+файл", txt, re.I) and not re.search(r"image|изображ|картин", txt, re.I):
            try:
                with page.expect_file_chooser(timeout=4000) as chooser:
                    page.get_by_text(txt, exact=False).last.click(timeout=2500)
                chooser.value.set_files([str(file_path)])
                dbg(debug, t0, f"file_chooser сработал на '{txt}'!")
                return f"chooser:{txt}"
            except Exception as exc:
                dbg(debug, t0, f"ошибка chooser на '{txt}': {exc}")

    # Если chooser не открылся, проверяем все input[type=file] и берём тот, у которого accept не ограничен только image/*
    inputs = inspect_inputs(page)
    dbg(debug, t0, f"inputs после открытия меню: {inputs}")
    f_loc = page.locator('input[type="file"]')
    for info in reversed(inputs):
        if "image" not in info["accept"].lower() or info["accept"] == "*":
            f_loc.nth(info["idx"]).set_input_files([str(file_path)])
            return f"input[{info['idx']}]:accept={info['accept']}"

    return "none:only-image-inputs"


def submit_prompt(page, text: str, debug: bool, t0: float) -> str:
    box = page.locator('textarea.ITIRGe, textarea[aria-label*="Ask"], textarea[placeholder*="Ask"], textarea').first
    box.wait_for(state="visible", timeout=15000)
    box.click()
    box.fill(text)
    page.wait_for_timeout(500)

    send_btn = page.locator(
        'button[data-xid="input-plate-send-button"]:not([disabled]), '
        'button[aria-label="Send"]:not([disabled]), '
        'button[aria-label="Отправить"]:not([disabled])'
    ).first
    btn_count = send_btn.count()
    dbg(debug, t0, f"текст введён ({len(text)} симв.), активных кнопок Send: {btn_count}")
    if btn_count > 0:
        send_btn.click()
        return "click-send"
    near = page.evaluate(
        """() => Array.from(document.querySelectorAll('button')).slice(0, 25)
            .map(el => (el.getAttribute('aria-label') || el.innerText || '').trim().slice(0, 40))
            .filter(Boolean)"""
    )
    dbg(debug, t0, f"кнопки рядом, Send не найден: {near}")
    box.press("Enter")
    return "press-enter"


def main() -> int:
    ap = argparse.ArgumentParser(description="Прикрепить файл к AI Mode в треде-убийце и вывести ответ")
    ap.add_argument("file", nargs="?", help="Путь к файлу (по умолчанию первый .md из корня)")
    ap.add_argument("-q", "--question", default="что в файле", help="Текст вопроса")
    ap.add_argument("--url", default="", help="Прямой URL треда")
    ap.add_argument("--profile", type=Path, default=DEFAULT_PROFILE, help="Профиль с CA")
    ap.add_argument("--port", type=int, default=8899, help="Порт json_shield")
    ap.add_argument("--wait", type=float, default=35.0, help="Макс. время ожидания ответа (сек)")
    ap.add_argument("--no-debug", action="store_true", help="Отключить отладочный вывод в stderr")
    ap.add_argument("--json", action="store_true", help="Вывод результата в JSON")
    args = ap.parse_args()

    debug = not args.no_debug
    t0 = time.time()

    target_file = Path(args.file) if args.file else (None if args.url else find_default_md())
    if target_file is not None:
        if not target_file.is_absolute():
            target_file = (ROOT / target_file).resolve()
        if not target_file.is_file():
            print(f"[err] файл не найден: {target_file}", file=sys.stderr)
            return 1
        dbg(debug, t0, f"целевой файл: {target_file} ({target_file.stat().st_size} Б)")
    else:
        dbg(debug, t0, "режим без файла")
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

    answer = ""
    attach_mode = ""
    send_mode = ""
    peak_mb = 0.0
    tripped = None
    net_events: list[str] = []

    try:
        dbg(debug, t0, "запускаю Camoufox...")
        with Camoufox(
            headless=True,
            persistent_context=True,
            user_data_dir=str(args.profile.resolve()),
            block_images=True,
            i_know_what_im_doing=True,
            firefox_user_prefs=prefs,
        ) as ctx:
            page = ctx.pages[0] if getattr(ctx, "pages", None) else ctx.new_page()
            page.on(
                "response",
                lambda r: net_events.append(f"{r.status} {r.url[:95]}")
                if any(k in r.url for k in ("folif", "folwr", "upload", "Batch", "Aim", "scotty", "lens"))
                else None,
            )

            guard = MemoryGuard(browser_pids, min_free_mb=350, max_tree_mb=1150, max_ramp_mb=450)
            guard.start()
            try:
                raw_u = args.url.strip() or read_link(DEFAULT_LINK, 0)
                if "mstk=" in raw_u and "&q=" in raw_u:
                    from create_thread import clean_thread_url
                    raw_u = clean_thread_url(raw_u)
                url = raw_u
                dbg(debug, t0, "переход в тред-убийцу...")
                page.goto(url, wait_until="domcontentloaded", timeout=30000)
                page.wait_for_timeout(3500)
                dbg(debug, t0, f"страница открыта, PSS={guard.peak_tree_mb:.0f} МБ")

                attach_mode = smart_attach(page, target_file, debug, t0) if target_file else "none"
                page.wait_for_timeout(2000)

                ui_state = page.evaluate("""() => ({
                    chips: (document.querySelector('.DoMzQb')?.innerText || '').trim(),
                    toast: (document.querySelector('.AUX3Hf')?.innerText || '').trim()
                })""")
                dbg(debug, t0, f"состояние UI после attach: {ui_state}")

                old_last = (page.evaluate(EXTRACT_JS) or "").strip()
                dbg(debug, t0, f"старый последний блок: {len(old_last)} симв.")

                send_mode = submit_prompt(page, args.question, debug, t0)
                dbg(debug, t0, f"запрос отправлен ({send_mode}), жду ответ...")

                deadline = time.time() + args.wait
                stable = 0
                prev_len = 0
                step = 0
                while time.time() < deadline:
                    if guard.tripped:
                        break
                    page.wait_for_timeout(800)
                    step += 1
                    cur = page.evaluate(EXTRACT_JS) or ""
                    if step % 3 == 0:
                        dbg(debug, t0, f"ожидание: cur_len={len(cur)}, text={cur[:120]!r}, stable={stable}, PSS={guard.peak_tree_mb:.0f} МБ, net={len(net_events)}")
                    if cur.startswith("10 sites") or "Here are top web results" in cur[:80]:
                        dbg(debug, t0, "обнаружен режим веб-поиска (10 sites), переключаюсь на вкладку AI Mode...")
                        page.evaluate("""() => {
                            const tab = Array.from(document.querySelectorAll('a, [role="tab"], [role="link"]'))
                                .find(el => /^(ai mode|режим ии)$/i.test((el.innerText || '').trim()));
                            if (tab) tab.click();
                        }""")
                        page.wait_for_timeout(2000)
                        continue
                    if len(cur) > len(args.question) + 25 and cur.strip() != old_last:
                        answer = cur
                        if len(cur) == prev_len:
                            stable += 1
                            if stable >= 3:
                                dbg(debug, t0, f"ответ стабилизировался ({len(answer)} симв.)")
                                break
                        else:
                            stable = 0
                        prev_len = len(cur)
            finally:
                guard.stop()
                peak_mb = guard.peak_tree_mb
                tripped = guard.tripped
                dbg(debug, t0, f"сетевые события AI Mode ({len(net_events)}): {net_events[-6:]}")
    finally:
        if shield_proc is not None:
            shield_proc.terminate()
            try:
                shield_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                shield_proc.kill()

    if args.json:
        print(json.dumps({
            "ok": bool(answer) and not tripped,
            "file": target_file.name if target_file else None,
            "attach_mode": attach_mode,
            "send_mode": send_mode,
            "peak_pss_mb": round(peak_mb, 1),
            "tripped": tripped,
            "net_events": net_events,
            "answer": answer,
        }, ensure_ascii=False, indent=2))
    else:
        if tripped:
            print(f"[GUARD] Остановлено сторожем: {tripped}", file=sys.stderr)
            return 2
        print(f"--- [файл: {target_file.name if target_file else 'нет'} | способ: {attach_mode} | отправка: {send_mode} | PSS: {peak_mb:.1f} МБ] ---")
        print(answer if answer else "[пусто: модель не успела ответить]")

    return 0 if answer and not tripped else 1


if __name__ == "__main__":
    sys.exit(main())
