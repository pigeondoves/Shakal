#!/usr/bin/env python3
"""
install_camoufox.py — ставит скачанный вручную zip Camoufox в раскладку библиотеки
(~/.cache/camoufox/browsers/<repo>/<version>-<build>-<sha8>).

Нужен потому, что `python3 -m camoufox fetch` зависает на редиректе GitHub
(скачивание идёт, но данные не приходят). Скрипт делает то же, что install(),
только архив берётся с диска: проверка sha256, распаковка, version.json, active_version.

Использование:
    python3 scripts/install_camoufox.py /root/cfdl/camoufox.zip
    python3 scripts/install_camoufox.py ZIP --tag v158.0.1-beta.41
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import shutil
import sys
import urllib.request
import zipfile
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(4 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def release_meta(tag: str, asset_suffix: str = "lin.x86_64.zip") -> dict:
    url = f"https://api.github.com/repos/daijro/camoufox/releases/tags/{tag}"
    with urllib.request.urlopen(url, timeout=30) as r:
        release = json.load(r)
    asset = next(a for a in release["assets"] if a["name"].endswith(asset_suffix))
    interface = 1
    for a in release["assets"]:
        if a["name"] == "manifest.json":
            with urllib.request.urlopen(a["browser_download_url"], timeout=30) as r:
                interface = int(json.load(r).get("interface", 1))
    return {
        "url": asset["browser_download_url"],
        "sha256": (asset.get("digest") or "").split(":", 1)[-1],
        "size": asset["size"],
        "created_at": asset.get("created_at"),
        "interface": interface,
        "prerelease": bool(release.get("prerelease")),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("zip", type=Path)
    ap.add_argument("--tag", default="v158.0.1-beta.41")
    ap.add_argument("--version", help="например 158.0.1 (по умолчанию из тега)")
    ap.add_argument("--build", help="например beta.41 (по умолчанию из тега)")
    ap.add_argument("--force", action="store_true", help="переустановить поверх")
    args = ap.parse_args()

    from camoufox.pkgman import INSTALL_DIR

    tag = args.tag.lstrip("v")
    version = args.version or tag.split("-")[0]
    build = args.build or (tag.split("-", 1)[1] if "-" in tag else "")

    meta = release_meta(args.tag)
    if args.zip.stat().st_size != meta["size"]:
        print(f"[install] размер {args.zip.stat().st_size} != ожидаемого {meta['size']} — файл недокачан",
              file=sys.stderr)
        return 1

    print(f"[install] sha256 {args.zip.name}…")
    got = sha256_file(args.zip)
    if meta["sha256"] and got != meta["sha256"]:
        print(f"[install] sha256 не совпал:\n  получен  {got}\n  ожидался {meta['sha256']}", file=sys.stderr)
        return 1

    from camoufox.multiversion import BROWSERS_DIR, COMPAT_FLAG, set_active

    folder = f"{version}-{build}-{got[:8]}"
    dest = BROWSERS_DIR / "official" / folder
    if dest.exists() and (dest / "version.json").exists() and not args.force:
        print(f"[install] уже установлено: {dest}")
    else:
        if dest.exists():
            shutil.rmtree(dest)
        dest.mkdir(parents=True)
        print(f"[install] распаковка в {dest} (это займёт пару минут)…")
        with zipfile.ZipFile(args.zip) as z:
            z.extractall(dest)
        (dest / "version.json").write_bytes(json.dumps({
            "version": version,
            "build": build,
            "prerelease": meta["prerelease"],
            "sha256": got,
            "created_at": meta["created_at"],
            "interface": meta["interface"],
        }).encode())

    # Как в библиотеке: весь каталог 755 — бинарники Firefox должны быть исполняемыми.
    os.system(f"chmod -R 755 {shlex.quote(str(dest))}")  # nosec
    COMPAT_FLAG.touch()
    set_active(f"browsers/official/{folder}")

    from camoufox.pkgman import camoufox_path
    path = camoufox_path(download_if_missing=False)
    print(f"[install] готово: {path}")
    if not path.exists():
        print("[install] предупреждение: camoufox_path() не нашёл исполняемый файл", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
