#!/usr/bin/env python3
"""
Безопасно открывает тред (включая тяжёлые) под защитой json_shield (режим head)
и MemoryGuard, дожидается отрисовки и выводит последний блок диалога в консоль.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

import psutil
from camoufox.sync_api import Camoufox

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
PROBE_OUT = ROOT / "probe_out"
sys.path.insert(0, str(SCRIPTS))

from agentsys import interpreter, port_open  # noqa: E402
from json_shield import firefox_proxy_prefs  # noqa: E402
from probe_thread import MemoryGuard, read_link  # noqa: E402

DEFAULT_LINK = ROOT / "links" / "убийца VRAM и ОЗУ"
DEFAULT_PROFILE = PROBE_OUT / "test_firefoxd_copy"

EXTRACT_JS = r"""() => {
  const BLOCKS = new Set(['DIV','P','BR','LI','TR','H1','H2','H3','H4','H5','H6','PRE','BLOCKQUOTE','SECTION','ARTICLE']);
  const SKIP = new Set(['SCRIPT','STYLE','SVG','BUTTON','NOSCRIPT']);

  const serialize = (root) => {
    const clone = root.cloneNode(true);
    clone.querySelectorAll(
      'script, style, svg, button, [aria-hidden="true"], .iMqumd, ' +
      '[data-xid="a2jnbe"], .DBd2Wb, .UYpEO, [data-container-id="rhs-col"], .IQTBxd, .ofHStc'
    ).forEach(n => n.remove());

    let out = '';
    const walk = (node) => {
      if (node.nodeType === Node.TEXT_NODE) {
        out += node.nodeValue || '';
        return;
      }
      if (node.nodeType !== Node.ELEMENT_NODE) return;
      const tag = node.tagName;
      if (SKIP.has(tag)) return;
      if (tag === 'BR') { out += '\n'; return; }
      const isBlock = BLOCKS.has(tag);
      if (isBlock && out && !out.endsWith('\n')) out += '\n';
      for (const child of node.childNodes) walk(child);
      if (isBlock && out && !out.endsWith('\n')) out += '\n';
    };
    walk(clone);
    return out.replace(/\n{3,}/g, '\n\n').replace(/Show allShow less\s*$/g, '').trim();
  };

  const answers = Array.from(document.querySelectorAll('[data-xid="VpUvz"], [data-container-id="main-col"]'));
  for (let i = answers.length - 1; i >= 0; i--) {
    const txt = serialize(answers[i]);
    if (txt.length > 5 && !txt.startsWith('10 sites')) return txt;
  }

  const blocks = Array.from(document.querySelectorAll('[data-subtree*="aimc"], .tonYlb, .CKgc1d'));
  for (let i = blocks.length - 1; i >= 0; i--) {
    const txt = serialize(blocks[i]);
    if (txt.length > 15) return txt;
  }

  return '';
}"""

def clean_locks(profile: Path) -> None:
    for name in ("lock", ".parentlock", "parent.lock"):
        p = profile / name
        if p.exists() or p.is_symlink():
            p.unlink(missing_ok=True)


def browser_pids() -> list[int]:
    out = []
    try:
        for c in psutil.Process().children(recursive=True):
            name = (c.name() or "").lower()
            if "fox" in name or "camoufox" in name:
                out.append(c.pid)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Чтение последнего блока диалога из тяжёлого треда")
    ap.add_argument("target", nargs="?", default=str(DEFAULT_LINK), help="URL или путь к файлу со ссылкой")
    ap.add_argument("--index", type=int, default=0, help="Номер ссылки в файле (по умолчанию 0)")
    ap.add_argument("--profile", type=Path, default=DEFAULT_PROFILE, help="Путь к профилю с CA")
    ap.add_argument("--port", type=int, default=8899, help="Порт json_shield")
    ap.add_argument("--max-text-bytes", type=int, default=1_000_000, help="Лимит головы потока /async/folwr")
    ap.add_argument("--wait", type=float, default=10.0, help="Макс. ожидание отрисовки ответа (сек)")
    ap.add_argument("--json", action="store_true", help="Вывести результат в формате JSON")
    args = ap.parse_args()

    target = args.target.strip()
    if target.startswith(("http://", "https://")):
        url = target
    else:
        url = read_link(Path(target), args.index)

    if not args.profile.is_dir():
        print(f"[err] профиль не найден: {args.profile}", file=sys.stderr)
        return 1

    PROBE_OUT.mkdir(parents=True, exist_ok=True)
    clean_locks(args.profile)

    shield_proc = None
    if not port_open(args.port):
        shield_proc = subprocess.Popen(
            [
                interpreter(), str(SCRIPTS / "json_shield.py"),
                "--port", str(args.port),
                "--max-text-bytes", str(args.max_text_bytes),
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

    text = ""
    peak_mb = 0.0
    tripped = None

    try:
        with Camoufox(
            headless=True,
            persistent_context=True,
            user_data_dir=str(args.profile.resolve()),
            block_images=True,
            i_know_what_im_doing=True,
            firefox_user_prefs=prefs,
        ) as ctx:
            page = ctx.pages[0] if getattr(ctx, "pages", None) else ctx.new_page()
            guard = MemoryGuard(browser_pids, min_free_mb=350, max_tree_mb=1100, max_ramp_mb=450)
            guard.start()
            try:
                page.goto(url, wait_until="domcontentloaded", timeout=30000)
                deadline = time.time() + args.wait
                stable = 0
                prev_len = 0
                while time.time() < deadline:
                    if guard.tripped:
                        break
                    page.wait_for_timeout(500)
                    cur = page.evaluate(EXTRACT_JS) or ""
                    if len(cur) > 40:
                        text = cur
                        if len(cur) == prev_len:
                            stable += 1
                            if stable >= 2:
                                break
                        else:
                            stable = 0
                        prev_len = len(cur)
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

    if args.json:
        print(json.dumps({
            "ok": bool(text) and not tripped,
            "peak_pss_mb": round(peak_mb, 1),
            "tripped": tripped,
            "chars": len(text),
            "text": text,
        }, ensure_ascii=False, indent=2))
    else:
        if tripped:
            print(f"[GUARD] Остановлено сторожем: {tripped}", file=sys.stderr)
            return 2
        print(f"--- [PSS пик: {peak_mb:.1f} МБ | символов: {len(text)}] ---")
        print(text if text else "[пусто: ответ не успел отрисоваться]")

    return 0 if text and not tripped else 1


if __name__ == "__main__":
    sys.exit(main())
