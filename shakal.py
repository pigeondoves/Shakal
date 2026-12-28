#!/usr/bin/env python3
import argparse, math, os, re, shutil, subprocess, sys
from collections import Counter
from pathlib import Path
from bs4 import BeautifulSoup
from rapidfuzz import fuzz

PKG_DIR = Path(__file__).resolve().parent
UI_NOISE = {
    "Skip to main content", "Accessibility help", "AI Mode", "All", "Images",
    "Videos", "News", "More", "New thread", "Search threads", "Skip to settings",
    "Recent", "Settings", "Skip to previous prompt", "Use code with caution.",
    "Show all", "AI responses may include mistakes. Learn more",
    "Google", "Gmail", "Sign in", "Google Search", "I'm Feeling Lucky",
    "Advanced search", "Advertising", "Business", "Solutions", "About Google",
    "Copied to clipboard.", "All items removed from input context.",
    "You can't perform that action at this time.",
}
HTML_BLOB_RE = re.compile(r"<!doctype html>.*?</html>|<html[\s\S]*?</html>|<style[\s\S]*?</style>|<script[\s\S]*?</script>", re.I)
MINIFIED_JS_RE = re.compile(r"\(function\(\)\{.*?\}\)\(\);|window\.__[a-zA-Z0-9_]+|var [a-z]=function\(", re.S)
TRACEBACK_RE = re.compile(r"Traceback \(most recent call last\):[\s\S]*?(?=\n\n|\n[A-ZА-Я\[#]|$)")
PROGRESS_RE = re.compile(r"^(?:Counting|Compressing|Writing|Enumerating|Resolving|Uploading|Downloading).*?\d+%.*$", re.M)

def clean_raw_document(raw: str) -> str:
    txt = HTML_BLOB_RE.sub("\n[HTML_WEB_DUMP_STRIPPED]\n", raw)
    if "<div" in txt or "<span" in txt:
        soup = BeautifulSoup(txt, "lxml")
        for tag in soup(["script", "style", "svg", "nav", "footer"]):
            tag.decompose()
        txt = soup.get_text("\n")
    txt = TRACEBACK_RE.sub("\n[TRACEBACK_PRUNED]\n", txt)
    txt = PROGRESS_RE.sub("", txt)
    out = []
    for line in txt.splitlines():
        s = line.strip()
        if not s or s in UI_NOISE:
            continue
        if len(s) > 450 and (";function " in s or "var " in s or ("{" in s and "}" in s and " " not in s[:40])):
            continue
        if MINIFIED_JS_RE.search(s) and len(s) > 250:
            continue
        out.append(line.rstrip())
    return re.sub(r"\n{3,}", "\n\n", "\n".join(out)).strip()

def split_into_blocks(md_text: str) -> list[str]:
    blocks, cur, in_code, code_lines = [], [], False, 0
    turn_re = re.compile(r"^(?:#{1,4}\s|You said:|AI Mode reply|┌──\(|===\s)")
    bt3 = chr(96) * 3
    for line in md_text.splitlines():
        s = line.strip()
        if in_code and (turn_re.match(s) or code_lines > 55):
            in_code, code_lines = False, 0
        if s.startswith(bt3):
            in_code, code_lines = not in_code, 0
        elif in_code:
            code_lines += 1
        cur.append(line)
        cur_len = sum(len(x) + 1 for x in cur)
        if (not in_code and not s and cur_len >= 220) or cur_len >= 2600:
            blk = "\n".join(cur).strip()
            if blk:
                blocks.append(blk)
            cur, in_code, code_lines = [], False, 0
    if cur:
        blk = "\n".join(cur).strip()
        if blk:
            blocks.append(blk)
    return blocks

def deduplicate_blocks(blocks: list[str], threshold: float = 84.0) -> list[str]:
    unique, sigs = [], []
    for blk in blocks:
        sig = re.sub(r"\s+", " ", blk)[:400]
        if len(sig) < 20:
            continue
        if any(abs(len(sig) - len(p)) < max(len(sig), len(p)) * 0.35 and fuzz.ratio(sig, p) >= threshold for p in sigs[-120:]):
            continue
        unique.append(blk)
        sigs.append(sig)
    return unique

def score_blocks_tfidf(ep_blocks: list[tuple[int, int, str]], total_ep: int) -> list[float]:
    tok_re = re.compile(r"[a-zA-Zа-яА-ЯёЁ0-9_./:-]{3,}")
    docs = [tok_re.findall(b.lower()) for _, _, b in ep_blocks]
    n_docs = max(1, len(docs))
    df = Counter(tok for d in docs for tok in set(d))
    scores, bt3 = [], chr(96) * 3
    for idx, (ep_idx, _, blk) in enumerate(ep_blocks):
        toks = docs[idx]
        if not toks:
            scores.append(0.0)
            continue
        tf = Counter(toks)
        tfidf = sum((c / len(toks)) * math.log((n_docs + 1) / (df[t] + 1)) for t, c in tf.items())
        bonus = 1.0 + (0.8 if blk.startswith("#") else 0.0)
        if bt3 in blk or any(k in blk for k in ("pip ", "git ", "python3 ")):
            bonus += 0.55
        if any(k in blk for k in ("DOI:", "arXiv:", ".phb", ".cnb", ".tcb", "Lean 4", "AGENTS.md", "pyproject.toml", "qibo")):
            bonus += 0.65
        if any(k in blk for k in ("[OK]", "[TEST PASS]", "Итог", "Вердикт")):
            bonus += 0.5
        recency = 1.0 + 0.65 * (ep_idx / max(1, total_ep - 1))
        pen = 1.0 if len(blk) <= 3500 else (3500.0 / len(blk)) ** 0.7
        scores.append(tfidf * bonus * recency * pen)
    return scores

def compress_directory(src_dir: Path, out_path: Path, budget_kb: int = 150, dedup: float = 84.0) -> Path:
    files = sorted(
        f for f in src_dir.iterdir()
        if f.is_file() and f.suffix.lower() in (".md", ".txt") and f.resolve() != out_path.resolve()
    )
    if not files:
        raise FileNotFoundError(f"В {src_dir} не найдены .md/.txt файлы")
    raw_total, cleaned_total, ep_blocks, ep_names = 0, 0, [], []
    print(f"=== [SHAKAL] Сжатие каталога: {src_dir} ({len(files)} файлов) ===")
    for ep_idx, fp in enumerate(files):
        raw = fp.read_text(encoding="utf-8", errors="ignore")
        raw_sz = len(raw.encode("utf-8"))
        raw_total += raw_sz
        deduped = deduplicate_blocks(split_into_blocks(clean_raw_document(raw)), threshold=dedup)
        ep_sz = sum(len(b.encode("utf-8")) for b in deduped)
        cleaned_total += ep_sz
        ep_names.append(fp.name)
        for b_idx, blk in enumerate(deduped):
            ep_blocks.append((ep_idx, b_idx, blk))
        print(f"  {fp.name:<40} {raw_sz/1024:7.1f} KB -> {ep_sz/1024:6.1f} KB ({len(deduped)} блоков)")
    scores = score_blocks_tfidf(ep_blocks, len(files))
    target_bytes = budget_kb * 1024
    ranked = sorted(range(len(ep_blocks)), key=lambda i: scores[i], reverse=True)
    sel, used = [], 2048
    for i in ranked:
        b_len = len(ep_blocks[i][2].encode("utf-8")) + 4
        if used + b_len <= target_bytes:
            sel.append(i)
            used += b_len
    sel.sort()
    bt1 = chr(96)
    out_lines = [
        f"# SHAKAL Compressed Project Memory ({len(files)} sessions -> {budget_kb} KB budget)\n",
        f"> Исходный объём: **{raw_total / 1024:.1f} KB** | После очистки: **{cleaned_total / 1024:.1f} KB** | Итоговый дайджест: **{used / 1024:.1f} KB** (сжатие **{raw_total / max(1, used):.1f}x**).\n",
    ]
    cur_ep = -1
    for i in sel:
        ep_idx, _, blk = ep_blocks[i]
        if ep_idx != cur_ep:
            cur_ep = ep_idx
            out_lines.append(f"\n---\n\n## Session {ep_idx + 1}: {bt1}{ep_names[ep_idx]}{bt1}\n")
        out_lines.append(blk + "\n")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(out_lines), encoding="utf-8")
    print("=" * 64)
    print(f"[DONE] Итоговый файл: {out_path} ({out_path.stat().st_size / 1024:.1f} KB)")
    return out_path

def ensure_login_profile(profile: Path | None = None, port: int = 8899) -> Path:
    from urllib.parse import urlunsplit
    from camoufox.sync_api import Camoufox
    import resurrection as res_mod

    prof = (profile or (Path.home() / ".camoufox_profile")).expanduser().resolve()
    prof.mkdir(parents=True, exist_ok=True)
    res_mod.clean_locks(prof)

    user_js = prof / "user.js"
    backup_js = user_js.read_text(encoding="utf-8", errors="ignore") if user_js.is_file() else None

    prefs = res_mod.firefox_proxy_prefs(port)
    prefs["network.proxy.type"] = 0
    login_url = urlunsplit(("https", "www." + "google" + ".com", "/search", "udm=50", ""))

    print(f"=== [SHAKAL-LOGIN] Открываю окно браузера для профиля: {prof} ===")
    print("[SHAKAL-LOGIN] Войдите в аккаунт и закройте окно браузера для продолжения...")
    try:
        with Camoufox(
            headless=False,
            persistent_context=True,
            user_data_dir=str(prof),
            block_images=False,
            ignore_https_errors=True,
            i_know_what_im_doing=True,
            firefox_user_prefs=prefs,
        ) as ctx:
            pg = ctx.pages[0] if getattr(ctx, "pages", None) else ctx.new_page()
            pg.goto(login_url, wait_until="domcontentloaded", timeout=45000)
            try:
                pg.wait_for_event("close", timeout=0)
            except Exception:
                pass
    finally:
        if backup_js is not None:
            user_js.write_text(backup_js, encoding="utf-8")
        elif user_js.exists():
            user_js.unlink()
    print(f"[SHAKAL-LOGIN] Сессия сохранена: {prof}")
    return prof

def _open_url_browser(url: str) -> bool:
    import time
    if not url or not url.startswith("http"):
        return False
    candidates = ["xdg-open", "firefox-esr", "firefox", "chromium", "google-chrome"]
    for bin_name in candidates:
        bin_path = shutil.which(bin_name)
        if not bin_path:
            continue
        try:
            proc = subprocess.Popen(
                [bin_path, url],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            time.sleep(0.4)
            rc = proc.poll()
            if rc is None or rc == 0:
                print(f"[browser] Открываю в {bin_name}...")
                return True
        except Exception:
            continue
    return False

def _latest_resurrected_url(since_ts: float) -> str:
    links_dir = PKG_DIR.parent / "links"
    if links_dir.is_dir():
        files = sorted(links_dir.glob("resurrected_*.txt"), key=lambda p: p.stat().st_mtime, reverse=True)
        for f in files:
            if f.stat().st_mtime >= since_ts - 2.0:
                u = f.read_text(encoding="utf-8", errors="ignore").strip()
                if u.startswith("http"):
                    return u
    for cmd in (["xclip", "-o", "-selection", "clipboard"], ["xsel", "-ob"], ["wl-paste"]):
        try:
            u = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=2).decode("utf-8", errors="ignore").strip()
            if u.startswith("http") and "mstk=" in u:
                return u
        except Exception:
            pass
    return ""

def _start_shield_bg(port: int = 8899):
    import socket, time
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        if s.connect_ex(("127.0.0.1", port)) == 0:
            return None
    res_script = PKG_DIR / "resurrection.py"
    probe_out = PKG_DIR / "probe_out"
    probe_out.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen(
        [sys.executable, str(res_script), "--shield", "--port", str(port), "--max-text-bytes", "2000000", "--ca-dir", str(probe_out / "shield_ca"), "--log", str(probe_out / "shield.jsonl")],
        cwd=str(PKG_DIR.parent), stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
    )
    for _ in range(40):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                break
        time.sleep(0.1)
    return proc

def run_resurrect_mode(args: list[str]) -> int:
    import time
    res_script = PKG_DIR / "resurrection.py"
    save_only = any(a in ("-save", "--save") for a in args)
    do_shakal = any(a in ("-shakal", "--shakal") for a in args)
    budget_kb, port, clean_args, i = 150, 8899, [], 0
    while i < len(args):
        if args[i] == "--budget-kb" and i + 1 < len(args):
            budget_kb = int(args[i + 1])
            i += 2
            continue
        if args[i] == "--port" and i + 1 < len(args):
            port = int(args[i + 1])
            i += 2
            continue
        if args[i] not in ("-shakal", "--shakal"):
            clean_args.append(args[i])
        i += 1
    pos = [a for a in clean_args if not a.startswith("-")]
    if len(pos) > 1 and pos[0].startswith("http"):
        joined_url = "&".join(pos)
        clean_args = [joined_url] + [a for a in clean_args if a.startswith("-")]
        pos = [joined_url]
    target = pos[0] if pos else ""
    t_start = time.time()
    shield_proc = _start_shield_bg(port)
    try:
        if target and Path(target).is_file() and not Path(target).name.startswith("text_") and Path(target).suffix.lower() != ".md":
            urls = [
                l.strip() for l in Path(target).read_text(encoding="utf-8", errors="ignore").splitlines()
                if l.strip().startswith("http")
            ]
            if urls:
                work_dir = Path.cwd()
                if not do_shakal:
                    print(f"=== [RESURRECT-BATCH] Воскрешение ссылок из {target} без сжатия: {len(urls)} шт. ===")
                    last_rc = 0
                    for idx, u in enumerate(urls, 1):
                        t_step = time.time()
                        print(f"[{idx}/{len(urls)}] Воскрешение треда...")
                        sub_args = [u] + (["--save"] if save_only else [])
                        r = subprocess.run([sys.executable, str(res_script), *sub_args], env={**os.environ, "RESURRECT_CWD": str(work_dir)}, check=False)
                        if r.returncode == 0 and not save_only:
                            _open_url_browser(_latest_resurrected_url(t_step))
                        elif r.returncode != 0:
                            last_rc = r.returncode
                            print(f"[warn] Ссылка #{idx} завершилась с кодом {r.returncode}", file=sys.stderr)
                    return last_rc
                raw_dir = work_dir / ".shakal_raw"
                shutil.rmtree(raw_dir, ignore_errors=True)
                raw_dir.mkdir(parents=True, exist_ok=True)
                print(f"=== [SHAKAL-BATCH] Скачивание и сжатие ссылок из {target}: {len(urls)} шт. ===")
                env = {**os.environ, "RESURRECT_CWD": str(raw_dir)}
                ok_count = 0
                for idx, u in enumerate(urls, 1):
                    print(f"[{idx}/{len(urls)}] Скачивание треда...")
                    r = subprocess.run([sys.executable, str(res_script), u, "--save"], env=env, check=False)
                    if r.returncode == 0:
                        ok_count += 1
                    else:
                        print(f"[warn] Ссылка #{idx} завершилась с кодом {r.returncode}", file=sys.stderr)
                if ok_count == 0:
                    print("[err] Ни один тред не был скачан, сжатие отменено.", file=sys.stderr)
                    return 1
                out_digest = work_dir / "shakal_digest.md"
                compress_directory(raw_dir, out_digest, budget_kb=budget_kb)
                shutil.rmtree(raw_dir, ignore_errors=True)
                if save_only:
                    for cmd in (["xclip", "-selection", "clipboard"], ["xsel", "-ib"], ["wl-copy"]):
                        try:
                            subprocess.run(cmd, input=str(out_digest).encode("utf-8"), stderr=subprocess.DEVNULL, timeout=2, check=True)
                            break
                        except Exception:
                            pass
                    return 0
                rc = subprocess.run([sys.executable, str(res_script), str(out_digest)], env={**os.environ, "RESURRECT_CWD": str(work_dir)}, check=False).returncode
                if rc == 0:
                    _open_url_browser(_latest_resurrected_url(t_start))
                return rc
        rc = subprocess.run([sys.executable, str(res_script), *clean_args], env={**os.environ, "RESURRECT_CWD": str(Path.cwd())}, check=False).returncode
        if rc == 0 and not save_only:
            _open_url_browser(_latest_resurrected_url(t_start))
        return rc
    finally:
        if shield_proc is not None:
            shield_proc.terminate()
            try:
                shield_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                shield_proc.kill()

def print_help() -> None:
    print(
        "Shakal — AI Mode Tools (Thread Resurrection, Context Compression & Capacity Spectrometer)\n\n"
        "Использование:\n"
        "  shakal <папка> [-o out.md] [--budget-kb 150]   Сжать все .md/.txt в единый дайджест\n"
        "  shakal -login                                   Открыть окно браузера для входа в аккаунт Google\n"
        "  shakal -resurrect [url | link.txt] [--shakal] [--save]  Воскресить тред (с --shakal: сжать список ссылок)\n"
        "  shakal -measure [--min-kb 32 --max-kb 512]      Замерить пороги контекста (RULER + NoLiMa)\n"
        "  shakal -help                                    Показать эту справку"
    )

def main() -> int:
    raw_argv = sys.argv[1:]
    if not raw_argv or any(a in ("-h", "--help", "-help") for a in raw_argv):
        print_help()
        return 0
    if raw_argv[0] in ("-login", "--login"):
        ensure_login_profile()
        return 0
    if raw_argv[0] in ("-resurrect", "--resurrect"):
        return run_resurrect_mode(raw_argv[1:])
    if raw_argv[0] in ("-measure", "--measure"):
        return subprocess.run([sys.executable, str(PKG_DIR / "measurement.py"), "--bench", *raw_argv[1:]], check=False).returncode
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("input_dir", type=Path, nargs="?", default=Path("."))
    ap.add_argument("-o", "--output", type=Path, default=Path("shakal_digest.md"))
    ap.add_argument("--budget-kb", type=int, default=150)
    ap.add_argument("--dedup", type=float, default=84.0)
    args = ap.parse_args(raw_argv)
    compress_directory(args.input_dir.resolve(), args.output.resolve(), budget_kb=args.budget_kb, dedup=args.dedup)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
