#!/usr/bin/env python3
"""
launch_guard.py — запускает Camoufox на ссылке из файла с уже установленным
расширением Thread Guard и показывает, как расширение ведёт себя на живом треде.

Что делает:
  * собирает extension/ в XPI и кладёт в профиль (extensions/<id>.xpi);
  * поднимает Camoufox с тем же предохранителем по ОЗУ, что и probe_thread.py;
  * раз в секунду читает статистику расширения из data-tg-stats на <html>
    (узлы DOM, ходов, обрезано, скачано, медиа, остановлено ли);
  * по окончании пишет guard_<tag>.json и печатает таблицу.

Использование:
    python3 scripts/launch_guard.py "links/хороший добропорядочный тред"
    python3 scripts/launch_guard.py FILE --seconds 60 --scroll 3
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import time
import zipfile
from pathlib import Path

import psutil

sys.path.insert(0, str(Path(__file__).resolve().parent))
from probe_thread import MemoryGuard, heavy_reasons, read_link  # noqa: E402

EXT_ID = "thread-guard@agentsys.local"
PROFILE_PREFS = """\
user_pref("xpinstall.signatures.required", false);
user_pref("extensions.autoDisableScopes", 0);
user_pref("extensions.enabledScopes", 15);
user_pref("extensions.installDistroAddons", true);
user_pref("browser.sessionhistory.max_total_viewers", 0);
user_pref("browser.cache.disk.enable", false);
user_pref("dom.ipc.processCount", 1);
"""


def build_xpi(ext_dir: Path, dest: Path) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        dest.unlink()
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
        for path in sorted(ext_dir.rglob("*")):
            if path.is_dir() or path.name.startswith("."):
                continue
            z.write(path, path.relative_to(ext_dir).as_posix())
    return dest


def prepare_profile(profile: Path, ext_dir: Path) -> Path:
    profile.mkdir(parents=True, exist_ok=True)
    (profile / "user.js").write_text(PROFILE_PREFS, encoding="utf-8")
    return build_xpi(ext_dir, profile / "extensions" / f"{EXT_ID}.xpi")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file", type=Path, help="файл со ссылкой")
    ap.add_argument("--index", type=int, default=0)
    ap.add_argument("--ext-dir", type=Path, default=Path("extension"))
    ap.add_argument("--profile", type=Path, default=Path("probe_out/guard_profile"))
    ap.add_argument("--out", type=Path, default=Path("probe_out"))
    ap.add_argument("--seconds", type=float, default=45, help="сколько секунд наблюдать")
    ap.add_argument("--scroll", type=int, default=3, help="шагов прокрутки")
    ap.add_argument("--headful", action="store_true")
    ap.add_argument("--allow-heavy", action="store_true")
    ap.add_argument("--min-free-mb", type=int, default=500)
    ap.add_argument("--max-tree-mb", type=int, default=1100)
    ap.add_argument("--clean-profile", action="store_true", help="удалить профиль перед запуском")
    args = ap.parse_args()

    url = read_link(args.file, args.index)
    reasons = heavy_reasons(url)
    if reasons and not args.allow_heavy:
        print("[guard] Отказ: ссылка выглядит тяжёлой: " + ", ".join(reasons), file=sys.stderr)
        return 4
    if reasons:
        args.min_free_mb = max(args.min_free_mb, 1100)
        args.max_tree_mb = min(args.max_tree_mb, 800)
        args.scroll = min(args.scroll, 1)

    free_mb = psutil.virtual_memory().available / 1024 / 1024
    if free_mb < args.min_free_mb + 250:
        print(f"[guard] Отказ: свободно {free_mb:.0f} МБ, нужно {args.min_free_mb + 250} МБ", file=sys.stderr)
        return 3

    if args.clean_profile and args.profile.exists():
        shutil.rmtree(args.profile, ignore_errors=True)
    xpi = prepare_profile(args.profile, args.ext_dir)
    print(f"[guard] расширение собрано: {xpi} ({xpi.stat().st_size // 1024} КБ)")

    from camoufox.sync_api import Camoufox

    args.out.mkdir(parents=True, exist_ok=True)
    tag = hashlib.sha1(url.encode()).hexdigest()[:10]
    stats_log: list[dict] = []
    summary: dict = {"url": url[:300], "risk_reasons": reasons, "profile": str(args.profile)}

    prefs = {
        "browser.sessionhistory.max_total_viewers": 0,
        "browser.cache.disk.enable": False,
        "dom.ipc.processCount": 1,
        "media.autoplay.default": 5,
    }

    guard: MemoryGuard | None = None
    with Camoufox(
        headless=not args.headful,
        humanize=False,
        geoip=False,
        block_webrtc=True,
        user_data_dir=str(args.profile.resolve()),
        firefox_user_prefs=prefs,
        os=["windows"],
    ) as ctx:
        page = ctx.pages[0] if getattr(ctx, "pages", None) else ctx.new_page()

        def browser_pids() -> list[int]:
            found = []
            for c in psutil.Process().children(recursive=True):
                try:
                    cl = " ".join(c.cmdline()).lower()
                    name = (c.name() or "").lower()
                except psutil.Error:
                    continue
                if "firefox" in name or "camoufox" in name or "camoufox" in cl:
                    found.append(c.pid)
            return found

        guard = MemoryGuard(browser_pids, args.min_free_mb, args.max_tree_mb)
        guard.start()
        try:
            page.goto(url, wait_until="domcontentloaded", timeout=60000)
            t0 = time.time()
            step = 0
            next_scroll = t0 + 8
            while time.time() - t0 < args.seconds and not guard.tripped:
                snap = page.evaluate(
                    "() => { const a = document.documentElement.dataset.tgStats;"
                    " return { stats: a ? JSON.parse(a) : null,"
                    " nodes: document.getElementsByTagName('*').length,"
                    " scrollY: window.scrollY,"
                    " scrollHeight: document.documentElement.scrollHeight,"
                    " height: window.innerHeight,"
                    " title: document.title }; }"
                )
                snap["t"] = round(time.time() - t0, 1)
                stats_log.append(snap)
                if step < args.scroll and time.time() >= next_scroll:
                    page.mouse.wheel(0, 2500)
                    step += 1
                    next_scroll = time.time() + 6
                page.wait_for_timeout(1000)
            summary["final_url"] = page.url
            summary["text_len"] = page.evaluate("() => document.body ? document.body.innerText.length : 0")
        except Exception as e:
            summary["error"] = f"{type(e).__name__}: {str(e)[:300]}"
        finally:
            guard.stop()
            summary["tripped"] = guard.tripped
            summary["peak_tree_mb"] = round(guard.peak_tree_mb, 1)
            summary["mem_samples"] = guard.samples[::10]

    loaded = any(s.get("stats") for s in stats_log)
    summary["extension_loaded"] = loaded
    summary["samples"] = stats_log
    (args.out / f"guard_{tag}.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"[guard] расширение {'загружено' if loaded else 'НЕ загрузилось'}; сэмплов: {len(stats_log)}")
    print(f"{'t':>5} {'узлы':>7} {'ходов':>6} {'резано':>7} {'МБ':>6} {'запр':>5} {'стоп':>5}")
    for s in stats_log[::5]:
        st = s.get("stats") or {}
        print(f"{s['t']:>5} {st.get('nodes', s['nodes']):>7} {st.get('turns', 0):>6} "
              f"{st.get('trimmed', 0):>7} {st.get('mb', 0):>6} {st.get('requests', 0):>5} "
              f"{'да' if st.get('frozen') else '—':>5}")
    if summary.get("tripped"):
        print(f"[guard] предохранитель: {summary['tripped']}", file=sys.stderr)
        return 2
    if summary.get("error"):
        print(f"[guard] ошибка: {summary['error']}", file=sys.stderr)
        return 1
    print(f"[guard] отчёт: {args.out}/guard_{tag}.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
