#!/usr/bin/env python3
"""Короткий новый тред Google AI через щит. Ссылку-убийцу не открывает.

Нужен уже слушающий json_shield и профиль без sessionstore.
Печатает только выжимку и до двух блоков кода.
"""
from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from json_shield import firefox_proxy_prefs, free_mb
from probe_thread import MemoryGuard

OUT = Path("probe_out")
URL = "https://www.google.com/search?udm=50&hl=ru"


def extract_codes(text: str, limit: int = 2, cap: int = 2500) -> list[str]:
    blocks = re.findall(r"```(?:python)?\s*\n(.*?)```", text, re.S | re.I)
    codes = []
    for block in blocks:
        body = block.strip()
        if body and body not in codes:
            codes.append(body[:cap])
        if len(codes) >= limit:
            break
    return codes


def attach(page, files: list[Path]) -> str:
    existing = page.locator("input[type=file]")
    if existing.count():
        existing.first.set_input_files([str(p) for p in files])
        return "input"
    labels = page.evaluate(
        """() => Array.from(document.querySelectorAll('button,[role=button]'))
            .slice(0, 40)
            .map(el => (el.getAttribute('aria-label') || el.innerText || '').trim().slice(0, 60))
            .filter(Boolean)"""
    )
    for label in labels:
        if re.search(r"file|upload|attach|paperclip|файл|добав", label, re.I):
            try:
                with page.expect_file_chooser(timeout=3000) as chooser:
                    page.get_by_label(label).first.click(timeout=2000)
                chooser.value.set_files([str(p) for p in files])
                return f"chooser:{label}"
            except Exception:
                continue
    return "none:" + ",".join(labels[:8])


def main() -> int:
    avail = free_mb() or 0
    if avail < 800:
        print(f"[ask] отказ: свободно {avail:.0f} МБ, для диалога нужно 800")
        return 3
    profile = Path(sys.argv[1]) if len(sys.argv) > 1 else OUT / "ask_profile"
    files = [Path(p) for p in sys.argv[2:]]
    if not profile.is_dir():
        print(f"[ask] нет профиля {profile}", file=sys.stderr)
        return 2

    from camoufox.sync_api import Camoufox

    prefs = {
        "browser.sessionhistory.max_total_viewers": 0,
        "browser.cache.disk.enable": False,
        "browser.cache.memory.capacity": 16384,
        "browser.startup.page": 0,
        "browser.startup.homepage": "about:blank",
        "browser.sessionstore.resume_from_crash": False,
        "browser.sessionstore.max_resumed_crashes": 0,
        "dom.ipc.processCount": 1,
        "fission.autostart": False,
        "gfx.webrender.software": True,
        "layers.acceleration.disabled": True,
        "media.autoplay.default": 5,
        "network.http.max-connections": 6,
    }
    prefs.update(firefox_proxy_prefs(8899))
    result: dict = {"url": URL, "attached": "no", "codes": []}
    guard = None
    with Camoufox(
        headless=True,
        humanize=False,
        block_images=True,
        geoip=False,
        block_webrtc=True,
        user_data_dir=str(profile.resolve()),
        firefox_user_prefs=prefs,
        i_know_what_im_doing=True,
        os=["windows"],
    ) as browser:
        page = browser.new_page()

        def pids():
            import psutil
            found = []
            for child in psutil.Process().children(recursive=True):
                try:
                    blob = " ".join(child.cmdline()).lower()
                except Exception:
                    continue
                if "camoufox" in blob or "firefox" in blob:
                    found.append(child.pid)
            return found

        guard = MemoryGuard(pids, min_free_mb=220, max_tree_mb=780, max_ramp_mb=180)
        guard.start()
        try:
            page.goto("about:blank", timeout=15000)
            page.goto(URL, wait_until="domcontentloaded", timeout=45000)
            page.wait_for_timeout(2500)
            if files:
                result["attached"] = attach(page, files)
            note = (
                "Два коротких текстовых файла уже в контексте, если вложение прошло. "
                "Верни ровно два блока ```python и ничего больше. "
                "Первый: def safe_to_open(available_mb: float, observed_pss_mb: float, headroom_mb: float = 300) -> bool. "
                "Второй: def extract_two_codes(text: str) -> list[str], не больше двух блоков из тройных кавычек. "
                "Без пояснений."
            )
            if result["attached"] == "none" or str(result["attached"]).startswith("none"):
                bits = []
                for path in files:
                    bits.append(path.name + ":\n" + path.read_text(encoding="utf-8")[:500])
                note = "\n".join(bits) + "\n" + note
            box = page.locator("textarea").first
            box.click(timeout=8000)
            box.fill(note[:2000], timeout=8000)
            page.keyboard.press("Enter")
            for _ in range(18):
                if guard.tripped:
                    break
                page.wait_for_timeout(1000)
            text = ""
            if not guard.tripped:
                text = page.evaluate("() => document.body ? document.body.innerText.slice(0, 6000) : ''")
            result["text_head"] = text[:1500]
            result["codes"] = extract_codes(text)
            result["final_url"] = page.url[:180]
        except Exception as exc:
            result["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
        finally:
            if guard is not None:
                guard.stop()
                result["tripped"] = guard.tripped
                result["peak_tree_mb"] = round(guard.peak_tree_mb, 1)
    OUT.mkdir(exist_ok=True)
    (OUT / "ask_result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[ask] attached={result.get('attached')} peak={result.get('peak_tree_mb')} tripped={result.get('tripped')}")
    print(f"[ask] codes={len(result.get('codes') or [])}")
    if result.get("tripped"):
        return 2
    if result.get("error"):
        print(result["error"], file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
