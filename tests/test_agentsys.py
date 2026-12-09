"""Тонкий вход агента: выжимка и отказ, без браузера."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import agentsys as ay


def test_interpreter_skips_appimage(monkeypatch):
    monkeypatch.setattr(ay.sys, "executable", "/root/Desktop/kodik.AppImage")
    assert Path(ay.interpreter()).name.startswith("python")


def test_extract_marked_broken_fence_and_tail():
    assert ay.extract_answer("шум\nОТВЕТ:\nкоротко\nКОНЕЦ\nхвост") == "коротко"
    fenced = "до\n```python\nprint(1)\n```\nпосле"
    assert "print(1)" in ay.extract_answer(fenced)
    broken = "текст\n```python\nprint(2)\n"
    assert "print(2)" in ay.extract_answer(broken)
    long = "а\n" * 50 + "хвост"
    assert ay.extract_answer(long, limit=20).endswith("…")


def test_summarize_events_hides_query():
    events = [
        {"action": "stream", "url": "https://www.google.com/search?q=secret", "seen": 10},
        {"action": "cut", "url": "https://www.google.com/async/folwr?token=secret",
         "declared": 90000000, "seen": 20, "reason": "content-length"},
        {"action": "tunnel", "seen": 0},
    ]
    summary = ay.summarize_events(events)
    text = ay.format_summary(summary)
    assert summary["counts"]["cut"] == 1
    assert "secret" not in text
    assert "folwr" in text
    assert "90000000" in text


def test_plan_ask_refuses_killer_and_low_memory(tmp_path):
    killer = tmp_path / "убийца VRAM и ОЗУ"
    killer.write_text("https://example.test\n", encoding="utf-8")
    refused = ay.plan_ask("вопрос", link=killer, free=2000, profile=tmp_path)
    assert refused.refusal and "убийца" in refused.refusal
    low = ay.plan_ask("вопрос", free=100, profile=tmp_path)
    assert low.refusal and "100" in low.refusal


def test_plan_ask_print_has_shield_and_no_scroll(tmp_path):
    profile = tmp_path / "profile"
    profile.mkdir()
    (tmp_path / "prompts").mkdir()
    plan = ay.plan_ask("сколько будет два плюс два", role="summarizer", free=2000, profile=profile, out=tmp_path)
    # роль читается из репозитория, не из tmp
    assert plan.refusal is None
    assert plan.argv is not None
    assert "--proxy-port" in plan.argv
    assert plan.argv[plan.argv.index("--scroll") + 1] == "0"
    assert "udm=50" in plan.url
    assert ay.KILLER_MARK not in plan.url
    reasons = __import__("probe_thread", fromlist=["heavy_reasons"]).heavy_reasons(plan.url)
    assert reasons == []
