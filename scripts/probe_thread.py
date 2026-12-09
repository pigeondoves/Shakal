#!/usr/bin/env python3
"""
probe_thread.py — открывает ссылку из файла в Camoufox и записывает,
как страница подгружает вопросы и ответы истории треда.

Что собирается:
  * все сетевые запросы (метод, тип, статус, размер, тело до 2 МБ)
  * HTML и текст страницы после прокрутки
  * прирост DOM/HTML на каждом шаге прокрутки
  * пик памяти дерева процессов браузера

Предохранитель (обязателен, отключить нельзя):
  фоновый сторож каждые 0.5 с смотрит свободную ОЗУ и PSS дерева
  процессов браузера. При выходе за порог браузер убивается целиком,
  частичный отчёт сохраняется, код возврата 2.

Использование:
    python3 scripts/probe_thread.py "links/хороший добропорядочный тред.txt"
    python3 scripts/probe_thread.py FILE --scroll 8 --wait 20 --out probe_out
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlparse, unquote_plus

import psutil

BODY_LIMIT = 2 * 1024 * 1024
MAX_BODY_READ = 12 * 1024 * 1024
ASK_STEP = 100


def read_pss_bytes(pid: int) -> int | None:
    """PSS процесса из /proc/<pid>/smaps_rollup (KB), None если недоступно."""
    try:
        with open(f"/proc/{pid}/smaps_rollup", "r", encoding="ascii", errors="ignore") as f:
            for line in f:
                if line.startswith("Pss:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        return None
    return None


# --------------------------------------------------------------- предохранитель

class MemoryGuard:
    """Сторож памяти: убивает браузер при выходе за пороги."""

    def __init__(self, pid_provider, min_free_mb: int, max_tree_mb: int, interval: float = 0.5,
                 max_ramp_mb: float = 300.0, ramp_window: float = 4.0):
        self._pids = pid_provider
        self.min_free_mb = min_free_mb
        self.max_tree_mb = max_tree_mb
        self.max_ramp_mb = max_ramp_mb
        self.ramp_window = ramp_window
        self.interval = interval
        self.tripped: str | None = None
        self.peak_tree_mb = 0.0
        self.peak_ramp_mb = 0.0
        self.samples: list[dict] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="mem-guard", daemon=True)

    def check(self, now: float | None = None) -> str | None:
        """Один замер. Возвращает причину остановки или None.

        Три условия, любое из которых валит браузер:
          * свободной ОЗУ меньше min_free_mb — система на грани OOM;
          * дерево браузера больше max_tree_mb — оно уже само по себе велико;
          * прирост дерева больше max_ramp_mb за ramp_window секунд —
            так выглядит именно «убийца»: страница ramp-up'ом съедает всё.
        """
        now = time.time() if now is None else now
        vm = psutil.virtual_memory()
        free_mb = vm.available / 1024 / 1024
        tree = self.tree_mb(self._pids())
        self.peak_tree_mb = max(self.peak_tree_mb, tree)
        self.samples.append({"t": round(now, 3), "free_mb": round(free_mb, 1),
                             "tree_mb": round(tree, 1)})

        recent = [s["tree_mb"] for s in self.samples if now - s["t"] <= self.ramp_window]
        if len(recent) >= 2:
            ramp = tree - min(recent)
            self.peak_ramp_mb = max(self.peak_ramp_mb, ramp)
            if ramp > self.max_ramp_mb:
                return (f"быстрый рост памяти: +{ramp:.0f} МБ за {self.ramp_window:.0f} с "
                        f"(порог {self.max_ramp_mb:.0f} МБ)")

        if free_mb < self.min_free_mb:
            return f"мало свободной ОЗУ: {free_mb:.0f} МБ < {self.min_free_mb} МБ"
        if tree > self.max_tree_mb:
            return f"браузер занял {tree:.0f} МБ > {self.max_tree_mb} МБ"
        return None

    def start(self):
        self._thread.start()

    def stop(self):
        self._stop.set()

    def tree_mb(self, pids: list[int]) -> float:
        """Суммарный PSS дерева процессов.

        RSS складывать нельзя: общие страницы (libxul, шрифты, стеки) считаются
        в каждом процессе заново, и на about:blank выходит ~1.1 ГБ при реальных
        ~0.5 ГБ. PSS из smaps_rollup делит общие страницы между владельцами.
        """
        seen: set[int] = set()
        procs: list[psutil.Process] = []
        for pid in pids:
            try:
                p = psutil.Process(pid)
            except psutil.Error:
                continue
            if p.pid in seen:
                continue
            procs.append(p)
            seen.add(p.pid)
            try:
                for c in p.children(recursive=True):
                    if c.pid not in seen:
                        procs.append(c)
                        seen.add(c.pid)
            except psutil.Error:
                pass
        total = 0
        for p in procs:
            pss = read_pss_bytes(p.pid)
            if pss is None:
                try:
                    pss = p.memory_info().rss
                except psutil.Error:
                    continue
            total += pss
        return total / 1024 / 1024

    def kill(self):
        pids = self._pids()
        for pid in pids:
            try:
                root = psutil.Process(pid)
                victims = root.children(recursive=True) + [root]
            except psutil.Error:
                continue
            for p in reversed(victims):
                try:
                    p.kill()
                except psutil.Error:
                    pass

    def _run(self):
        while not self._stop.is_set():
            self.tripped = self.check()
            if self.tripped:
                print(f"[GUARD] СТОП: {self.tripped} — убиваю браузер.", file=sys.stderr)
                self.kill()
                return
            self._stop.wait(self.interval)


# --------------------------------------------------------------- утилиты

def read_link(path: Path, index: int) -> str:
    lines = [l.strip() for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
    if not lines:
        sys.exit(f"В файле нет ссылок: {path}")
    if index >= len(lines):
        sys.exit(f"В файле {len(lines)} ссылок, нужна #{index}")
    url = lines[index]
    if urlparse(url).scheme not in ("http", "https"):
        sys.exit(f"Не похоже на URL: {url[:80]}")
    return url


def heavy_reasons(url: str) -> list[str]:
    """Признаки ссылки, которая может уронить систему (длинный вставленный текст,
    код, дампы, многострочный контент в q=)."""
    q = unquote_plus(urlparse(url).query)
    reasons = []
    if len(q) > 800:
        reasons.append(f"длинный query ({len(q)} символов)")
    if q.count("\n") >= 3 or "\r\n" in q:
        reasons.append("многострочный вставленный текст")
    if re.search(r"\.(py|npz|wav|sh)\b|/usr/bin/|python3\s", q):
        reasons.append("в тексте запроса код/команды")
    return reasons


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file", type=Path, help="текстовый файл со ссылкой")
    ap.add_argument("--index", type=int, default=0, help="номер ссылки в файле (с 0)")
    ap.add_argument("--out", type=Path, default=Path("probe_out"))
    ap.add_argument("--wait", type=float, default=15, help="сек ожидания после загрузки")
    ap.add_argument("--scroll", type=int, default=5, help="шагов прокрутки для подгрузки истории")
    ap.add_argument("--ask", default="", help="задать встречный вопрос и посмотреть, как приходит ответ")
    ap.add_argument("--ask-wait", type=float, default=25, help="сколько секунд ждать ответ на --ask")
    ap.add_argument("--timeout", type=float, default=60)
    ap.add_argument("--min-free-mb", type=int, default=150, help="стоп, если свободной ОЗУ меньше")
    ap.add_argument("--max-tree-mb", type=int, default=1100, help="стоп, если дерево браузера (PSS) больше")
    ap.add_argument("--max-ramp-mb", type=float, default=300,
                    help="стоп, если дерево растёт быстрее, чем на столько МБ за 4 с")
    ap.add_argument("--allow-heavy", action="store_true",
                    help="разрешить потенциально тяжёлую ссылку (ужесточает лимиты)")
    ap.add_argument("--headful", action="store_true", help="показать окно (по умолчанию headless)")
    ap.add_argument("--proxy-port", type=int, default=0,
                    help="гнать трафик через json_shield на 127.0.0.1:PORT (выключает HTTP/3)")
    ap.add_argument("--profile", type=Path, default=None,
                    help="профиль Firefox с уже импортированным CA щита")
    args = ap.parse_args()

    url = read_link(args.file, args.index)
    reasons = heavy_reasons(url)
    if reasons and not args.allow_heavy:
        print("[probe] Отказ: ссылка выглядит тяжёлой:", ", ".join(reasons), file=sys.stderr)
        print("        Запуск возможен только с --allow-heavy; предохранитель при этом", file=sys.stderr)
        print("        ужесточается автоматически.", file=sys.stderr)
        return 4
    if reasons:
        # PSS, а не RSS: базовый Camoufox на about:blank — это ~600 МБ PSS,
        # поэтому 700 МБ дерева = всего ~100 МБ сверху на саму страницу.
        args.max_tree_mb = min(args.max_tree_mb, 1100)
        args.min_free_mb = max(args.min_free_mb, 300)
        args.max_ramp_mb = min(args.max_ramp_mb, 450)
        args.wait = min(args.wait, 12)
        args.scroll = min(args.scroll, 2)

    free_mb = psutil.virtual_memory().available / 1024 / 1024
    if free_mb < args.min_free_mb + 150:
        print(f"[probe] Отказ: свободно {free_mb:.0f} МБ, нужно минимум {args.min_free_mb + 150} МБ", file=sys.stderr)
        return 3

    args.out.mkdir(parents=True, exist_ok=True)
    tag = hashlib.sha1(url.encode()).hexdigest()[:10]
    bodies = args.out / f"bodies_{tag}"
    bodies.mkdir(exist_ok=True)

    from camoufox.sync_api import Camoufox

    requests_log: list[dict] = []
    counter = {"n": 0}
    state = {"step": -1}

    def on_response(resp):
        req = resp.request
        counter["n"] += 1
        n = counter["n"]
        entry = {
            "n": n,
            "step": state["step"],
            "t": round(time.time() - t0, 2),
            "method": req.method,
            "type": req.resource_type,
            "status": resp.status,
            "url": req.url[:2000],
            "content_type": resp.headers.get("content-type", ""),
        }
        hdr_len = resp.headers.get("content-length")
        if hdr_len and hdr_len.isdigit():
            entry["hdr_len"] = int(hdr_len)
        if req.method == "POST":
            entry["post_data_head"] = (req.post_data or "")[:400]
        if req.resource_type in ("xhr", "fetch", "document", "other") or "json" in entry["content_type"]:
            if entry.get("hdr_len", 0) > MAX_BODY_READ:
                # Гигантский ответ не тянем в питон: он сам предмет исследования,
                # а buffering съел бы больше, чем сама страница.
                entry["skipped"] = f"тело больше {MAX_BODY_READ // 1024 // 1024} МБ"
            else:
                try:
                    body = resp.body()
                    entry["size"] = len(body)
                    if len(body) <= BODY_LIMIT:
                        ext = "json" if "json" in entry["content_type"] else "txt"
                        fname = bodies / f"{n:04d}_{req.resource_type}.{ext}"
                        fname.write_bytes(body)
                        entry["saved"] = str(fname)
                except Exception as e:
                    entry["body_error"] = str(e)[:160]
        requests_log.append(entry)

    prefs = {
        # Экономим память под наш сценарий наблюдения.
        "browser.sessionhistory.max_total_viewers": 0,
        "browser.cache.disk.enable": False,
        "browser.cache.memory.capacity": 32768,
        "dom.ipc.processCount": 1,
        "dom.ipc.processCount.webIsolated": 1,
        "fission.autostart": False,
        "gfx.webrender.software": True,
        "layers.acceleration.disabled": True,
        "media.autoplay.default": 5,
        "network.http.max-connections": 8,
        "browser.tabs.unloadOnLowMemory": True,
    }
    if args.proxy_port:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from json_shield import firefox_proxy_prefs
        prefs.update(firefox_proxy_prefs(args.proxy_port))

    summary: dict = {"url_tag": tag, "risk_reasons": reasons}
    dom_steps: list[dict] = []
    timeline: list[dict] = []
    t0 = time.time()
    print(f"[probe] ссылка #{args.index}: {url[:110]}{'…' if len(url) > 110 else ''}")
    print(f"[probe] свободно ОЗУ: {free_mb:.0f} МБ; пороги: free<{args.min_free_mb} МБ, tree>{args.max_tree_mb} МБ")

    guard: MemoryGuard | None = None
    with Camoufox(
        headless=not args.headful,
        humanize=False,
        block_images=True,
        geoip=False,
        block_webrtc=True,
        firefox_user_prefs=prefs,
        i_know_what_im_doing=True,
        os=["windows"],
        **({"persistent_context": True, "user_data_dir": str(args.profile.resolve())} if args.profile else {}),
    ) as browser:
        page = browser.pages[0] if getattr(browser, "pages", None) else browser.new_page()

        def browser_pids() -> list[int]:
            me = psutil.Process()
            found = []
            for c in me.children(recursive=True):
                try:
                    cl = " ".join(c.cmdline()).lower()
                    name = (c.name() or "").lower()
                except psutil.Error:
                    continue
                if "camoufox" in cl or "firefox" in name or "camoufox" in name:
                    found.append(c.pid)
            return found

        guard = MemoryGuard(browser_pids, args.min_free_mb, args.max_tree_mb,
                            max_ramp_mb=args.max_ramp_mb)
        guard.start()
        page.on("response", on_response)
        try:
            page.goto(url, wait_until="domcontentloaded", timeout=args.timeout * 1000)
            # Рост DOM по секундам: видно, догружается ли история сама или по скроллу.
            for sec in range(int(args.wait)):
                page.wait_for_timeout(1000)
                snap = page.evaluate(
                    "() => ({n: document.getElementsByTagName('*').length, "
                    "h: document.body ? document.body.innerHTML.length : 0, "
                    "sh: document.documentElement.scrollHeight, "
                    "y: window.scrollY, req: performance.getEntriesByType('resource').length})"
                )
                timeline.append({"t": sec + 1, **snap})
                if guard.tripped:
                    break
            for i in range(args.scroll):
                if guard.tripped:
                    break
                state["step"] = i
                before = page.evaluate("() => ({n: document.getElementsByTagName('*').length, h: document.body.innerHTML.length})")
                page.mouse.wheel(0, 2500)
                page.wait_for_timeout(2500)
                after = page.evaluate("() => ({n: document.getElementsByTagName('*').length, h: document.body.innerHTML.length})")
                dom_steps.append({"step": i, **before, "after_nodes": after["n"], "after_html": after["h"],
                                  "reqs": counter["n"]})
                if after == before and i >= 1:
                    break
            html = page.content()
            text = page.evaluate("() => document.body ? document.body.innerText : ''")
            if args.ask and not guard.tripped:
                # Второй ход: видно, приходит ли ответ стримом в тот же документ
                # или страница уходит на новую навигацию.
                state["step"] = ASK_STEP
                ask_info: dict = {"question": args.ask}
                try:
                    box = page.locator("textarea").first
                    box.click(timeout=5000)
                    box.fill(args.ask, timeout=5000)
                    page.keyboard.press("Enter")
                    ask_info["sent"] = True
                except Exception as e:
                    ask_info["sent"] = False
                    ask_info["error"] = f"{type(e).__name__}: {str(e)[:200]}"
                ask_timeline = []
                for sec in range(int(args.ask_wait)):
                    page.wait_for_timeout(1000)
                    snap = page.evaluate(
                        "() => ({n: document.getElementsByTagName('*').length, "
                        "h: document.body ? document.body.innerHTML.length : 0, "
                        "url: location.href, req: performance.getEntriesByType('resource').length})"
                    )
                    ask_timeline.append({"t": sec + 1, **snap})
                    if guard.tripped:
                        break
                ask_info["timeline"] = ask_timeline
                ask_info["text_len"] = len(text)
                summary["ask"] = ask_info
                html = page.content()
                text = page.evaluate("() => document.body ? document.body.innerText : ''")
            (args.out / f"final_{tag}.html").write_text(html, encoding="utf-8")
            (args.out / f"text_{tag}.txt").write_text(text, encoding="utf-8")
            summary["final_url"] = page.url
            summary["title"] = page.title()
            summary["text_len"] = len(text)
            summary["text_head"] = text[:1200]
            summary["dom_steps"] = dom_steps
            summary["timeline"] = timeline
            summary["inline_script_count"] = page.evaluate("() => document.scripts.length")
            summary["inline_script_bytes"] = page.evaluate(
                "() => Array.from(document.scripts).reduce((a, s) => a + (s.textContent ? s.textContent.length : 0), 0)"
            )
        except Exception as e:
            summary["error"] = f"{type(e).__name__}: {str(e)[:300]}"
        finally:
            guard.stop()
            summary["tripped"] = guard.tripped
            summary["peak_tree_mb"] = round(guard.peak_tree_mb, 1)
            summary["peak_ramp_mb"] = round(guard.peak_ramp_mb, 1)
            summary["mem_samples"] = guard.samples[::10]

    data_like = [e for e in requests_log
                 if e["type"] in ("xhr", "fetch") or e["method"] == "POST" or "json" in e["content_type"]]
    summary["total_requests"] = len(requests_log)
    summary["data_requests"] = data_like
    (args.out / f"requests_{tag}.json").write_text(json.dumps(requests_log, ensure_ascii=False, indent=2), encoding="utf-8")
    (args.out / f"summary_{tag}.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"[probe] запросов: {len(requests_log)}, из них данные: {len(data_like)}; пик памяти браузера: {summary['peak_tree_mb']:.0f} МБ")
    for e in data_like[:25]:
        print(f"  {e['method']:4} {e['status']} {e['type']:8} {e['content_type'][:28]:28} {re.sub(r'\s+', ' ', e['url'])[:120]}")
    if summary.get("tripped"):
        print(f"[probe] предохранитель сработал: {summary['tripped']}", file=sys.stderr)
        return 2
    if summary.get("error"):
        print(f"[probe] ошибка: {summary['error']}", file=sys.stderr)
        return 1
    print(f"[probe] отчёты: {args.out}/summary_{tag}.json, requests_{tag}.json, bodies_{tag}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
