#!/usr/bin/env python3
"""
analyze_probe.py — разбирает отчёты probe_thread.py и отвечает на вопрос
«как подгружаются вопросы и ответы истории треда».

Вход: каталог с summary_<tag>.json и requests_<tag>.json (или сам тег).

Что считает:
  * сколько запросов и байт пришлось на первичную загрузку, а сколько — на прокрутку;
  * какие эндпоинты отдают данные треда (xhr/fetch/POST, JSON);
  * растёт ли DOM сам по себе (по timeline), или только от скролла;
  * встроен ли начальный ответ в HTML (инлайн-скрипты) — тогда история приходит
    не сетью, а уже в документе.

Использование:
    python3 scripts/analyze_probe.py probe_out
    python3 scripts/analyze_probe.py probe_out/requests_abc123.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

THREAD_RE = re.compile(r"batchexecute|StreamGenerate|/\_/|/async/|udm=50|BardChatUi|aim/", re.I)
DATA_TYPES = ("xhr", "fetch")


def is_thread_data(entry: dict) -> bool:
    if not THREAD_RE.search(entry.get("url", "")):
        return False
    return entry.get("type") in DATA_TYPES or entry.get("method") == "POST" or "json" in entry.get("content_type", "")


def entry_bytes(entry: dict) -> int:
    if "size" in entry:
        return int(entry["size"])
    return int(entry.get("hdr_len") or 0)


def summarize(requests: list[dict], summary: dict) -> dict:
    total = len(requests)
    data = [r for r in requests if is_thread_data(r)]

    steps: dict[int, dict] = {}
    for r in requests:
        key = int(r.get("step", -1))
        bucket = steps.setdefault(key, {"requests": 0, "bytes": 0, "data": 0, "data_bytes": 0})
        bucket["requests"] += 1
        bucket["bytes"] += entry_bytes(r)
        if is_thread_data(r):
            bucket["data"] += 1
            bucket["data_bytes"] += entry_bytes(r)

    kinds: dict[str, dict] = {}
    for r in data:
        url = r.get("url", "")
        if "StreamGenerate" in url:
            kind = "StreamGenerate"
        elif "batchexecute" in url:
            kind = "batchexecute"
        elif "/async/" in url:
            kind = "async"
        elif "udm=50" in url:
            kind = "search(udm=50)"
        else:
            kind = "other-tread"
        k = kinds.setdefault(kind, {"count": 0, "bytes": 0, "steps": set(), "methods": set()})
        k["count"] += 1
        k["bytes"] += entry_bytes(r)
        k["steps"].add(r.get("step", -1))
        k["methods"].add(r.get("method", "?"))

    for k in kinds.values():
        k["steps"] = sorted(k["steps"])

    timeline = summary.get("timeline") or []
    dom_growth = None
    if len(timeline) >= 2:
        dom_growth = timeline[-1].get("n", 0) - timeline[0].get("n", 0)

    scroll_steps = summary.get("dom_steps") or []
    scroll_growth = None
    if scroll_steps:
        scroll_growth = sum(s.get("after_nodes", 0) - s.get("n", 0) for s in scroll_steps)

    inline_bytes = summary.get("inline_script_bytes") or 0
    text_len = summary.get("text_len") or 0

    if data and (scroll_growth or 0) > 200:
        model = "догрузка по скроллу"
    elif data and (dom_growth or 0) > 200:
        model = "догрузка сама по себе (история доезжает без скролла)"
    elif data:
        model = "данные приходят сетью, но DOM почти не растёт (виртуализация/список переиспользуется)"
    elif text_len:
        model = "всё уже в документе: история в HTML/инлайн-JSON, сетевой догрузки не видно"
    else:
        model = "не удалось определить (нет текста и данных)"

    return {
        "model": model,
        "total_requests": total,
        "thread_data_requests": len(data),
        "thread_data_bytes": sum(entry_bytes(r) for r in data),
        "all_bytes": sum(entry_bytes(r) for r in requests),
        "by_step": {str(k): v for k, v in sorted(steps.items())},
        "endpoints": {k: {"count": v["count"], "bytes": v["bytes"], "steps": v["steps"],
                          "methods": sorted(v["methods"])} for k, v in kinds.items()},
        "dom_growth_during_wait": dom_growth,
        "dom_growth_during_scroll": scroll_growth,
        "inline_script_bytes": inline_bytes,
        "text_len": text_len,
        "top_thread_requests": sorted(
            ({"method": r.get("method"), "type": r.get("type"), "status": r.get("status"),
              "step": r.get("step"), "bytes": entry_bytes(r), "url": r.get("url", "")[:140]}
             for r in data),
            key=lambda x: -x["bytes"])[:10],
    }


def load_reports(target: Path) -> tuple[list[dict], dict]:
    if target.is_dir():
        summaries = sorted(target.glob("summary_*.json"))
        if not summaries:
            sys.exit(f"В {target} нет summary_*.json — сначала запустите probe_thread.py")
        summary_path = summaries[-1]
        tag = summary_path.stem.replace("summary_", "")
        req_path = target / f"requests_{tag}.json"
    else:
        req_path = target
        tag = target.stem.replace("requests_", "")
        summary_path = target.parent / f"summary_{tag}.json"
    requests = json.loads(req_path.read_text(encoding="utf-8")) if req_path.exists() else []
    summary = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.exists() else {}
    return requests, summary


def render(res: dict, summary: dict) -> str:
    lines = []
    add = lines.append
    add(f"Модель загрузки: {res['model']}")
    add(f"Запросов всего: {res['total_requests']}, из них данные треда: {res['thread_data_requests']}")
    add(f"Байт: всего {res['all_bytes']}, из них тред {res['thread_data_bytes']}")
    add(f"DOM: рост за ожидание {res['dom_growth_during_wait']}, за прокрутку {res['dom_growth_during_scroll']}")
    add(f"Инлайн-скрипты в документе: {res['inline_script_bytes']} байт; текста на странице: {res['text_len']} симв.")
    if res["endpoints"]:
        add("Эндпоинты треда:")
        for name, info in sorted(res["endpoints"].items(), key=lambda kv: -kv[1]["bytes"]):
            add(f"  {name:16} {info['count']:>3} запр. {info['bytes']:>9} Б  шаги {info['steps']}  {info['methods']}")
    if res["by_step"]:
        add("По шагам (шаг -1 = до прокрутки):")
        for step, info in res["by_step"].items():
            add(f"  шаг {step:>3}: {info['requests']:>4} запр. {info['bytes']:>9} Б, данных {info['data']:>3} / {info['data_bytes']} Б")
    if res["top_thread_requests"]:
        add("Крупнейшие запросы треда:")
        for r in res["top_thread_requests"]:
            add(f"  {r['method']:4} {r['status']} шаг {r['step']:>3} {r['bytes']:>8} Б {r['url']}")
    if summary.get("final_url"):
        add(f"Итоговый URL: {summary['final_url'][:160]}")
    if summary.get("peak_tree_mb"):
        add(f"Пик памяти браузера: {summary['peak_tree_mb']} МБ")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", type=Path, help="каталог probe_out или requests_*.json")
    ap.add_argument("--json", action="store_true", help="вывести результат как JSON")
    args = ap.parse_args()

    requests, summary = load_reports(args.target)
    res = summarize(requests, summary)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(render(res, summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
