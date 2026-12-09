"""Щит: обрезка, chunked и экранирование. Без браузера и без сети."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import html

import json_shield as sh


class FakeSock:
    def __init__(self, parts):
        self.parts = list(parts)

    def recv(self, n):
        if not self.parts:
            return b""
        blob = self.parts.pop(0)
        if len(blob) > n:
            self.parts.insert(0, blob[n:])
            return blob[:n]
        return blob


def test_stub_escapes_html():
    ctype, body = sh.build_stub_body(
        "https://evil.test/?q=<script>", 9, 1, "a<b>&", as_html=True,
    )
    text = body.decode()
    assert ctype.startswith("text/html")
    assert "<script>" not in text
    assert html.escape("<script>") in text
    assert html.escape("a<b>&") in text


def test_good_thread_sizes_pass_default_cap():
    text_cap, any_cap = 2_000_000, 16_000_000
    assert sh.decide(
        "text/plain", "https://www.google.com/shared_dict/aim/x.dict",
        523418, "identity", text_cap, any_cap,
    ).action == "stream"
    assert sh.decide(
        "application/json", "https://www.google.com/_/BardChatUi/data/batchexecute",
        50_000_000, "identity", text_cap, any_cap,
    ).action == "cut"
    assert sh.decide(
        "text/html", "https://www.google.com/search?udm=50&q=x",
        5_000_000, "identity", text_cap, any_cap,
    ).action == "cut"


def test_iter_chunked_split_crlf_and_cap():
    sock = FakeSock([b"5\r\nhello", b"\r", b"\n3\r\n!!!\r\n0\r\n\r\n"])
    assert b"".join(sh.iter_chunked(sock, b"")) == b"hello!!!"
    raw = b"4\r\nwiki\r\n4\r\npedi\r\n0\r\n\r\n"
    pieces = list(sh.iter_chunked(FakeSock([raw]), b""))
    buf, truncated = sh.collect_capped(pieces, 4)
    assert truncated
    assert buf.size <= 4
    assert bytes(buf.sample).startswith(b"wiki")


def test_iter_body_uses_chunked_flag():
    head = sh.Head(kind="response", chunked=True, content_length=None)
    sock = FakeSock([b"3\r\nyes\r\n0\r\n\r\n"])
    assert b"".join(sh.iter_body(sock, b"", head)) == b"yes"


def test_proxy_prefs_disable_http3():
    prefs = sh.firefox_proxy_prefs(8899)
    assert prefs["network.http.http3.enable"] is False
    assert prefs["network.proxy.ssl_port"] == 8899
