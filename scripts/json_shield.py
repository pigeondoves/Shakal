#!/usr/bin/env python3
"""
json_shield.py — локальный многопоточный прокси, который не даёт Firefox
получить гигантское тело ответа Google AI.

Зачем не расширение. Content-script и webRequest видят тело, когда движок
его уже принял и, для JSON, часто уже разобрал. Обрезать DOM после этого
поздно: падение случается на одном ответе, а не на тысяче узлов.

Что сделал зонд «хорошего» треда (probe_out/summary_01c58a7c09.json):
гигантского JSON не было. Самые большие тела — словари ~524 КБ и
/async/folwr ~302 КБ. Этот прокси поэтому не «чинит уже виденный дамп»,
а стоит перед движком: если заявлено или натекло больше порога, сокет
к серверу рвётся (RST), тело дальше не читается, браузеру уходит короткая
заглушка. В журнал пишется URL, Content-Length и первые байты — так JSON
ловится, не попадая ни в Firefox, ни в память прокси.

Почему не mitmproxy. Чтобы подменить ответ, он собирает тело целиком.
На машине с ~3 ГБ это повторило бы падение уже в процессе прокси.

Прокси слушает только 127.0.0.1. Чужие хосты идут туннелем, без подмены
сертификата и без буфера. Подменяются только хосты из --mitm-suffix
(по умолчанию google.com / google.ru / googleapis.com), порт 443.

Сеть. HTTP/3 обходит HTTP-прокси. В профиль пишется
network.http.http3.enable=false. Это настройка, без которой прослойка дырявая.
Без своего CA зашифрованный JSON всё равно не виден — about:config его не режет.

Запуск:
    python3 scripts/json_shield.py --port 8899
    python3 scripts/json_shield.py --init-profile firefoxd-shield --port 8899
    firefox --profile firefoxd-shield

Существующий firefoxd не трогается, пока его явно не передали в --init-profile
и в нём нет lock-файла. Ссылку-убийцу этот скрипт не открывает.
"""
from __future__ import annotations

import argparse
import html
import json
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

try:
    import psutil
except ImportError:  # сторож ОЗУ необязателен для самого прокси
    psutil = None

DEFAULT_MITM = ("google.com", "google.ru", "googleapis.com")
CA_NICK = "JSON Shield local CA"
MARK_BEGIN = "// BEGIN json-shield"
MARK_END = "// END json-shield"
THREAD_URL_RE = re.compile(
    r"batchexecute|StreamGenerate|BardChatUi|/async/|udm=50|/shared_dict/aim|(?:^|[/?&])aim/",
    re.I,
)
HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "proxy-connection", "te", "trailers", "transfer-encoding", "upgrade",
}
# Заголовки, которые мы ставим сами, пересылая запрос вверх.
REQUEST_DROP = HOP_BY_HOP | {"accept-encoding", "content-length", "expect"}


class ProtocolError(Exception):
    pass


@dataclass(frozen=True)
class Decision:
    action: str  # cut | stream | measure | decode
    limit: int
    reason: str


@dataclass
class Config:
    host: str = "127.0.0.1"
    port: int = 8899
    max_text_bytes: int = 2_000_000
    max_any_bytes: int = 16_000_000
    sample_bytes: int = 2048
    header_max: int = 65_536
    max_request_bytes: int = 1_000_000
    max_conn: int = 16
    min_free_mb: int = 200
    timeout: float = 30.0
    mitm_suffixes: tuple[str, ...] = DEFAULT_MITM
    ca_dir: Path = Path("probe_out/shield_ca")
    log_path: Path | None = Path("probe_out/shield.jsonl")
    upstream_map: dict[str, tuple[str, int]] | None = None
    upstream_cafile: str | None = None
    allow_remote: bool = False


@dataclass
class Head:
    kind: str  # request | response
    method: str = ""
    target: str = ""
    path: str = "/"
    version: str = "HTTP/1.1"
    status: int = 0
    reason: str = ""
    headers: list[tuple[str, str]] = field(default_factory=list)
    content_length: int | None = None
    chunked: bool = False
    content_type: str = ""
    content_encoding: str = "identity"


def is_mitm_host(host: str, suffixes: tuple[str, ...]) -> bool:
    h = (host or "").lower().rstrip(".")
    if not h or ":" in h:
        return False
    for raw in suffixes:
        s = raw.lower().lstrip(".").rstrip(".")
        if h == s or h.endswith("." + s):
            return True
    return False


def body_class(content_type: str, url: str) -> str:
    """thread/text режутся низким порогом, скрипты и медиа — высоким.

    text/javascript не входит в text: бандлы Google бывают больше 2 МБ,
    и обрезка JS ломает страницу, не спасая от JSON истории.
    """
    if THREAD_URL_RE.search(url or ""):
        return "thread"
    c = (content_type or "").lower()
    if "javascript" in c or "ecmascript" in c:
        return "script"
    if c.startswith("text/") or any(x in c for x in ("json", "html", "xml", "protobuf")):
        return "text"
    return "other"


def _encoding(value: str) -> str:
    enc = (value or "identity").lower().strip()
    if "," in enc:
        enc = enc.split(",", 1)[0].strip()
    return enc or "identity"


def decide(
    content_type: str,
    url: str,
    declared: int | None,
    encoding: str,
    max_text: int,
    max_any: int,
) -> Decision:
    """Решение до чтения тела. cut — тело не качать."""
    kind = body_class(content_type, url)
    limit = max_text if kind in ("thread", "text") else max_any
    enc = _encoding(encoding)
    if enc in ("identity",):
        if declared is None:
            return Decision("measure", limit, "длина не указана")
        if declared > limit:
            return Decision("cut", limit, f"content-length {declared} > {limit}")
        return Decision("stream", limit, "короче порога")
    if enc in ("gzip", "x-gzip"):
        if declared is not None and declared > max_any:
            return Decision("cut", limit, f"сжатое тело {declared} > {max_any}")
        return Decision("decode", limit, "gzip, порог по распакованному размеру")
    if declared is not None and declared <= min(limit, 262_144):
        return Decision("stream", limit, "короткое сжатое тело без распаковки")
    return Decision("cut", limit, f"кодировка {enc}: размер распаковки не измерить")


def tighten(decision: Decision, free_mb: float | None, min_free_mb: int, declared: int | None) -> Decision:
    """При нехватке ОЗУ порог сжимается. Уже короткий ответ не режется."""
    if free_mb is None or free_mb >= min_free_mb:
        return decision
    tight = min(decision.limit, 256 * 1024)
    reason = decision.reason + f"; свободно {free_mb:.0f} МБ < {min_free_mb}"
    if decision.action == "stream" and declared is not None and declared > tight:
        return Decision("cut", tight, reason)
    if decision.action == "stream":
        return decision
    return Decision(decision.action, tight, reason)


def split_hostport(value: str, default_port: int) -> tuple[str, int]:
    value = (value or "").strip()
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        if rest.startswith(":") and rest[1:].isdigit():
            return host, int(rest[1:])
        return host, default_port
    if value.count(":") == 1:
        host, port = value.rsplit(":", 1)
        if port.isdigit():
            return host, int(port)
    return value, default_port


def origin_path(target: str) -> str:
    if target.startswith("http://") or target.startswith("https://"):
        u = urlsplit(target)
        path = u.path or "/"
        if u.query:
            path += "?" + u.query
        return path
    return target or "/"


def header_values(headers: list[tuple[str, str]], name: str) -> list[str]:
    name = name.lower()
    return [v for k, v in headers if k.lower() == name]


def header_get(headers: list[tuple[str, str]], name: str) -> str:
    vals = header_values(headers, name)
    return vals[-1] if vals else ""


def parse_headers(raw: bytes) -> tuple[str, list[tuple[str, str]]]:
    text = raw.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", "replace")
    lines = text.split("\r\n")
    if not lines or not lines[0]:
        raise ProtocolError("пустой заголовок")
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line:
            continue
        if line[0] in " \t":
            raise ProtocolError("obs-fold")
        if ":" not in line:
            raise ProtocolError("битый заголовок")
        k, v = line.split(":", 1)
        headers.append((k.strip(), v.strip()))
    return lines[0], headers


def _content_length(headers: list[tuple[str, str]]) -> int | None:
    vals = header_values(headers, "content-length")
    if not vals:
        return None
    if any(v != vals[0] for v in vals) or not vals[0].isdigit():
        raise ProtocolError("битый content-length")
    return int(vals[0])


def parse_request(raw: bytes) -> Head:
    start, headers = parse_headers(raw)
    parts = start.split(" ")
    if len(parts) < 2:
        raise ProtocolError("битая строка запроса")
    method, target = parts[0].upper(), parts[1]
    version = parts[2] if len(parts) > 2 else "HTTP/1.1"
    te = header_get(headers, "transfer-encoding").lower()
    if te and _content_length(headers) is not None:
        raise ProtocolError("и content-length, и transfer-encoding")
    return Head(
        kind="request",
        method=method,
        target=target,
        path=origin_path(target),
        version=version,
        headers=headers,
        content_length=_content_length(headers),
        chunked="chunked" in te,
        content_type=header_get(headers, "content-type"),
    )


def parse_response(raw: bytes) -> Head:
    start, headers = parse_headers(raw)
    parts = start.split(" ", 2)
    if len(parts) < 2 or not parts[1].isdigit():
        raise ProtocolError("битый статус")
    te = header_get(headers, "transfer-encoding").lower()
    return Head(
        kind="response",
        version=parts[0],
        status=int(parts[1]),
        reason=parts[2] if len(parts) > 2 else "",
        headers=headers,
        content_length=_content_length(headers),
        chunked="chunked" in te,
        content_type=header_get(headers, "content-type"),
        content_encoding=_encoding(header_get(headers, "content-encoding") or "identity"),
    )


def no_body(status: int, method: str) -> bool:
    return method == "HEAD" or status in (204, 304) or 100 <= status < 200


def build_stub_body(url: str, declared: int | None, seen: int, reason: str, as_html: bool) -> tuple[str, bytes]:
    info = {
        "shielded": True,
        "url": url[:500],
        "declared_bytes": declared,
        "seen_bytes": seen,
        "reason": reason,
    }
    if as_html:
        body = (
            "<!doctype html><meta charset=utf-8><title>JSON Shield</title>"
            "<h1>Ответ не отдан браузеру</h1>"
            f"<p>Адрес: {html.escape(url[:500])}</p>"
            f"<p>Заявлено байт: {declared}. Прочитано прокси: {seen}. "
            f"Причина: {html.escape(reason)}.</p>"
            "<p>Дальше тело не скачивалось и в движок Firefox не попадало.</p>"
        ).encode("utf-8")
        return "text/html; charset=utf-8", body
    raw = json.dumps(info, ensure_ascii=False).encode("utf-8")
    if THREAD_URL_RE.search(url) and re.search(r"batchexecute|StreamGenerate", url, re.I):
        raw = b")]}'\n" + raw
    return "application/json; charset=utf-8", raw


def stub_is_html(content_type: str) -> bool:
    c = (content_type or "").lower()
    return "html" in c and "json" not in c


def firefox_proxy_prefs(port: int) -> dict:
    """Те же сетевые настройки, что пишутся в user.js. HTTP/3 мимо прокси не ходит."""
    port = int(port)
    return {
        "network.proxy.type": 1,
        "network.proxy.http": "127.0.0.1",
        "network.proxy.http_port": port,
        "network.proxy.ssl": "127.0.0.1",
        "network.proxy.ssl_port": port,
        "network.proxy.share_proxy_settings": True,
        "network.proxy.no_proxies_on": "localhost, 127.0.0.1",
        "network.http.http3.enable": False,
        "security.cert_pinning.enforcement_level": 0,
        "security.enterprise_roots.enabled": True,
    }


def user_js_block(port: int) -> str:
    port = int(port)
    return (
        f"{MARK_BEGIN}\n"
        'user_pref("network.proxy.type", 1);\n'
        'user_pref("network.proxy.http", "127.0.0.1");\n'
        f'user_pref("network.proxy.http_port", {port});\n'
        'user_pref("network.proxy.ssl", "127.0.0.1");\n'
        f'user_pref("network.proxy.ssl_port", {port});\n'
        'user_pref("network.proxy.share_proxy_settings", true);\n'
        'user_pref("network.proxy.no_proxies_on", "localhost, 127.0.0.1");\n'
        'user_pref("network.http.http3.enable", false);\n'
        'user_pref("security.cert_pinning.enforcement_level", 0);\n'
        'user_pref("security.enterprise_roots.enabled", true);\n'
        'user_pref("browser.cache.memory.capacity", 32768);\n'
        'user_pref("browser.sessionhistory.max_total_viewers", 0);\n'
        f"{MARK_END}\n"
    )


def write_user_js(path: Path, port: int) -> None:
    block = user_js_block(port)
    path = Path(path)
    if path.exists():
        text = path.read_text(encoding="utf-8")
        if MARK_BEGIN in text and MARK_END in text:
            pre, rest = text.split(MARK_BEGIN, 1)
            _, post = rest.split(MARK_END, 1)
            text = pre.rstrip() + "\n" + block + post.lstrip("\n")
        else:
            text = text.rstrip() + "\n" + block
    else:
        text = block
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")


def profile_locked(profile: Path) -> bool:
    profile = Path(profile)
    return any((profile / name).exists() for name in ("parent.lock", ".parentlock", "lock"))


def install_profile(profile: Path, ca_cert: Path, port: int) -> None:
    profile = Path(profile)
    ca_cert = Path(ca_cert)
    if profile_locked(profile):
        raise RuntimeError(f"профиль занят Firefox: {profile}")
    if not ca_cert.is_file():
        raise FileNotFoundError(ca_cert)
    profile.mkdir(parents=True, exist_ok=True)
    cmd = [
        "certutil", "-A", "-d", f"sql:{profile}",
        "-n", CA_NICK, "-t", "C,,", "-a", "-i", str(ca_cert),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout or "certutil failed").strip())
    write_user_js(profile / "user.js", port)


def free_mb() -> float | None:
    if psutil is None:
        return None
    return psutil.virtual_memory().available / 1024 / 1024


def recv_headers_exact(sock: socket.socket, max_bytes: int) -> bytes | None:
    """Заголовки до \\r\\n\\r\\n, не забирая тело из сокета (MSG_PEEK)."""
    buf = b""
    marker = b"\r\n\r\n"
    while marker not in buf:
        if len(buf) > max_bytes:
            raise ProtocolError("заголовки больше предела")
        peek = sock.recv(max_bytes, socket.MSG_PEEK)
        if not peek:
            if not buf:
                return None
            raise ConnectionError("обрыв в заголовках")
        if marker in peek:
            end = peek.index(marker) + len(marker)
            got = sock.recv(end)
            if len(got) < end:
                buf += got
                continue
            return got
        if len(buf) + len(peek) > max_bytes:
            raise ProtocolError("заголовки больше предела")
        got = sock.recv(len(peek))
        if not got:
            raise ConnectionError("обрыв в заголовках")
        buf += got
    return buf


def read_head(sock: socket.socket, buf: bytes, max_bytes: int) -> tuple[bytes | None, bytes]:
    if isinstance(sock, ssl.SSLSocket):
        while b"\r\n\r\n" not in buf:
            if len(buf) > max_bytes:
                raise ProtocolError("заголовки больше предела")
            chunk = sock.recv(min(1024, max_bytes + 4))
            if not chunk:
                if not buf:
                    return None, b""
                raise ConnectionError("обрыв в заголовках")
            buf += chunk
        i = buf.index(b"\r\n\r\n") + 4
        return buf[:i], buf[i:]
    if buf:
        # Уже вычитанный хвост бывает только после TLS-чтения. Здесь его нет.
        raise ProtocolError("непустой буфер на сыром сокете")
    raw = recv_headers_exact(sock, max_bytes)
    if raw is None:
        return None, b""
    return raw, b""


def read_exact(sock: socket.socket, buf: bytes, n: int) -> tuple[bytes, bytes]:
    while len(buf) < n:
        chunk = sock.recv(min(8192, n - len(buf)))
        if not chunk:
            raise ConnectionError("обрыв тела")
        buf += chunk
    return buf[:n], buf[n:]


def iter_chunked(sock: socket.socket, buf: bytes):
    while True:
        while b"\r\n" not in buf:
            if len(buf) > 8192:
                raise ProtocolError("строка чанка слишком длинная")
            chunk = sock.recv(1024)
            if not chunk:
                raise ConnectionError("обрыв в чанке")
            buf += chunk
        line, buf = buf.split(b"\r\n", 1)
        size = int(line.split(b";", 1)[0].strip() or b"0", 16)
        if size == 0:
            return
        while size:
            if buf:
                take = buf[:size]
                yield take
                buf = buf[len(take):]
                size -= len(take)
                continue
            chunk = sock.recv(min(8192, size))
            if not chunk:
                raise ConnectionError("обрыв в чанке")
            yield chunk
            size -= len(chunk)
        crlf, buf = read_exact(sock, buf, 2)
        if crlf != b"\r\n":
            raise ProtocolError("после чанка нет CRLF")


def iter_identity(sock: socket.socket, buf: bytes, length: int | None):
    if length is not None:
        left = length
        if buf:
            take = buf[:left]
            if take:
                yield take
            left -= len(take)
            buf = buf[len(take):]
        while left:
            chunk = sock.recv(min(8192, left))
            if not chunk:
                break
            yield chunk
            left -= len(chunk)
        return
    if buf:
        yield buf
    while True:
        chunk = sock.recv(8192)
        if not chunk:
            break
        yield chunk


def iter_body(sock: socket.socket, buf: bytes, resp: Head):
    """Тело ответа: chunked разбирается, а не считается сырым потоком до обрыва.

    Google AI отдаёт догрузку истории без Content-Length. Без этого разбора
    порог считает обрамление чанков и не может оборвать тело по размеру.
    """
    if resp.chunked:
        yield from iter_chunked(sock, buf)
        return
    yield from iter_identity(sock, buf, resp.content_length)


def iter_gzip(chunks, max_out: int):
    """Распаковка кусками не больше 8 КБ, пока выход не перешагнёт max_out.

    decompress() без max_length на gzip-бомбе развернул бы мегабайты из
    одного входного куска. max_length это запрещает.
    """
    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
    produced = 0
    for chunk in chunks:
        data = chunk
        while data and produced <= max_out:
            out = dec.decompress(data, 8192)
            data = dec.unconsumed_tail
            if out:
                produced += len(out)
                yield out
            elif not data:
                break
            elif produced > max_out:
                return
        if produced > max_out:
            return
    if produced <= max_out:
        tail = dec.flush()
        if tail:
            yield tail


def abort_socket(sock: socket.socket | None) -> None:
    """RST, без TLS close_notify: иначе close() дочитает тело в ядро."""
    if sock is None:
        return
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct_linger_rst())
    except OSError:
        pass
    try:
        socket.socket.close(sock)
    except OSError:
        pass


def struct_linger_rst() -> bytes:
    import struct
    return struct.pack("ii", 1, 0)


class BodyBuffer:
    """До 64 КБ в памяти, дальше — временный файл. Больше limit не пишется."""

    def __init__(self, sample_n: int = 2048):
        self.sample = bytearray()
        self.sample_n = sample_n
        self.size = 0
        self._mem = bytearray()
        self._file = None

    def write(self, data: bytes) -> None:
        if len(self.sample) < self.sample_n:
            self.sample += data[: self.sample_n - len(self.sample)]
        self.size += len(data)
        if self._file is None and self.size > 65_536:
            import tempfile
            self._file = tempfile.TemporaryFile()
            self._file.write(self._mem)
            self._mem = bytearray()
        if self._file is not None:
            self._file.write(data)
        else:
            self._mem += data

    def chunks(self):
        if self._file is not None:
            self._file.seek(0)
            while True:
                blob = self._file.read(8192)
                if not blob:
                    break
                yield blob
        elif self._mem:
            yield bytes(self._mem)

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None
        self._mem = bytearray()


def collect_capped(pieces, limit: int, sample_n: int = 2048) -> tuple[BodyBuffer, bool]:
    """Складывает куски, пока они не перешагнут limit. Лишний кусок не пишется."""
    buf = BodyBuffer(sample_n)
    for piece in pieces:
        if not piece:
            continue
        if buf.size + len(piece) > limit:
            return buf, True
        buf.write(piece)
    return buf, False


class CertAuthority:
    def __init__(self, directory: Path):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.cert_path = self.dir / "ca.crt"
        self.key_path = self.dir / "ca.key"
        self._lock = threading.Lock()
        self._ctx: dict[str, ssl.SSLContext] = {}
        if self.cert_path.exists() and self.key_path.exists():
            self._cert = x509.load_pem_x509_certificate(self.cert_path.read_bytes())
            self._key = serialization.load_pem_private_key(self.key_path.read_bytes(), password=None)
        else:
            self._key, self._cert = self._make_ca()
            self._write_pair(self.cert_path, self.key_path, self._cert, self._key)

    def _make_ca(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, CA_NICK),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "agentsys"),
        ])
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=730))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False,
            ), critical=True)
            .sign(key, hashes.SHA256())
        )
        return key, cert

    @staticmethod
    def _write_pair(cert_path: Path, key_path: Path, cert, key) -> None:
        cert_path.parent.mkdir(parents=True, exist_ok=True)
        key_path.write_bytes(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ))
        key_path.chmod(0o600)
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    def write_server_cert(self, hostnames: list[str], cert_path: Path, key_path: Path) -> None:
        names = [h.lower().rstrip(".") for h in hostnames if h]
        if not names:
            raise ValueError("нет имён для сертификата")
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
            .issuer_name(self._cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=730))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(h) for h in names]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=True,
                data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False,
            ), critical=True)
            .sign(self._key, hashes.SHA256())
        )
        self._write_pair(cert_path, key_path, cert, key)

    def context_for(self, hostname: str) -> ssl.SSLContext:
        host = hostname.lower().rstrip(".")
        with self._lock:
            cached = self._ctx.get(host)
            if cached is not None:
                return cached
            safe = re.sub(r"[^a-z0-9.-]", "_", host)[:80]
            cert_path = self.dir / "leaves" / f"{safe}.crt"
            key_path = self.dir / "leaves" / f"{safe}.key"
            if not cert_path.exists() or not key_path.exists():
                self.write_server_cert([host], cert_path, key_path)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(cert_path, key_path)
            try:
                ctx.set_alpn_protocols(["http/1.1"])
            except NotImplementedError:
                pass
            self._ctx[host] = ctx
            return ctx

    def wrap_server(self, sock: socket.socket, hostname: str) -> ssl.SSLSocket:
        return self.context_for(hostname).wrap_socket(sock, server_side=True)


class ShieldProxy:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.ca = CertAuthority(cfg.ca_dir)
        self.events: list[dict] = []
        self._log_lock = threading.Lock()
        self._sem = threading.Semaphore(cfg.max_conn)
        self._stop = threading.Event()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self.port = 0

    def start(self) -> int:
        if self.cfg.host not in ("127.0.0.1", "localhost", "::1") and not self.cfg.allow_remote:
            raise RuntimeError("прокси слушает только localhost")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.cfg.host, self.cfg.port))
        sock.listen(64)
        sock.settimeout(0.4)
        self._sock = sock
        self.port = sock.getsockname()[1]
        self._thread = threading.Thread(target=self._accept_loop, name="shield-accept", daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2)

    def record(self, event: dict) -> None:
        event = dict(event)
        event.setdefault("ts", round(time.time(), 3))
        sample = event.get("sample")
        if isinstance(sample, bytes):
            event["sample"] = sample[:80].decode("utf-8", "replace")
        elif isinstance(sample, str):
            event["sample"] = sample[:80]
        with self._log_lock:
            self.events.append(event)
            path = self.cfg.log_path
            if path is None:
                return
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(event, ensure_ascii=False) + "\n")

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                conn, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    return
                continue
            if not self._sem.acquire(blocking=False):
                try:
                    send_simple(conn, 503, "Busy", b"too many connections")
                except OSError:
                    pass
                conn.close()
                continue
            threading.Thread(
                target=self._run_conn, args=(conn, addr), name="shield-conn", daemon=True,
            ).start()

    def _run_conn(self, conn: socket.socket, addr) -> None:
        try:
            conn.settimeout(self.cfg.timeout)
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.handle_conn(conn)
        except Exception as exc:
            self.record({"action": "error", "error": type(exc).__name__, "detail": str(exc)[:240]})
        finally:
            abort_socket(conn)
            self._sem.release()

    def handle_conn(self, conn: socket.socket) -> None:
        head, _ = read_head(conn, b"", self.cfg.header_max)
        if head is None:
            return
        req = parse_request(head)
        if req.method == "CONNECT":
            host, port = split_hostport(req.target, 443)
            try:
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            except OSError:
                return
            if port == 443 and not host.lower().endswith(".clients6.google.com") and is_mitm_host(host, self.cfg.mitm_suffixes):
                self.handle_mitm(conn, host, port)
            else:
                self.tunnel(conn, host, port)
            return
        host, port = split_hostport(header_get(req.headers, "host"), 80)
        if req.target.startswith("http://"):
            u = urlsplit(req.target)
            host, port = u.hostname or host, u.port or 80
        send_simple(conn, 400, "Bad Request", "для HTTPS нужен CONNECT".encode())
        self.record({"action": "reject", "host": host, "port": port, "method": req.method})

    def resolve(self, host: str, port: int) -> tuple[str, int]:
        mapped = (self.cfg.upstream_map or {}).get(host.lower())
        if mapped:
            return mapped
        return host, port

    def tunnel(self, client: socket.socket, host: str, port: int) -> None:
        ip, uport = self.resolve(host, port)
        remote = socket.create_connection((ip, uport), timeout=self.cfg.timeout)
        remote.settimeout(self.cfg.timeout)
        remote.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        done = threading.Event()

        def pump(src, dst):
            try:
                while not done.is_set():
                    data = src.recv(16384)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                done.set()
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        threads = [
            threading.Thread(target=pump, args=(client, remote), daemon=True),
            threading.Thread(target=pump, args=(remote, client), daemon=True),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(self.cfg.timeout + 5)
        done.set()
        abort_socket(remote)
        self.record({"action": "tunnel", "host": host, "port": port})

    def handle_mitm(self, conn: socket.socket, host: str, port: int) -> None:
        tls = self.ca.wrap_server(conn, host)
        try:
            tls.settimeout(self.cfg.timeout)
            head, buf = read_head(tls, b"", self.cfg.header_max)
            if head is None:
                return
            if not head.startswith(b"GET ") and not head.startswith(b"POST ") and not head.startswith(b"HEAD ") \
                    and not head.startswith(b"PUT ") and not head.startswith(b"DELETE ") and not head.startswith(b"PATCH "):
                # Не HTTP/1.1 (например приветствие h2) — не читаем дальше.
                self._stub(tls, f"https://{host}/", None, 0, "не HTTP/1.1", b"", as_html=False)
                return
            req = parse_request(head)
            body = self._read_request_body(tls, req, buf)
            self.forward(tls, host, port, req, body)
        finally:
            abort_socket(tls)

    def _read_request_body(self, sock: socket.socket, req: Head, buf: bytes) -> bytes:
        if req.chunked:
            raise ProtocolError("chunked-запрос не принимается")
        n = req.content_length
        if not n:
            return b""
        if n > self.cfg.max_request_bytes:
            raise ProtocolError("тело запроса больше предела")
        data, _ = read_exact(sock, buf, n)
        return data

    def open_upstream(self, host: str, port: int) -> ssl.SSLSocket:
        ip, uport = self.resolve(host, port)
        raw = socket.create_connection((ip, uport), timeout=self.cfg.timeout)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        raw.settimeout(self.cfg.timeout)
        ctx = ssl.create_default_context(cafile=self.cfg.upstream_cafile)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            ctx.set_alpn_protocols(["http/1.1"])
        except NotImplementedError:
            pass
        return ctx.wrap_socket(raw, server_hostname=host)

    def forward(self, client: ssl.SSLSocket, host: str, port: int, req: Head, body: bytes) -> None:
        url = f"https://{host}{req.path}"
        up = None
        try:
            up = self.open_upstream(host, port)
            up.sendall(build_upstream_request(req, host, body))
            head, leftover = read_head(up, b"", self.cfg.header_max)
            if head is None:
                self._stub(client, url, None, 0, "пустой ответ", b"", as_html=False)
                return
            if not head.startswith(b"HTTP/"):
                abort_socket(up)
                up = None
                self._stub(client, url, None, len(head), "не HTTP/1.1", head[:80], as_html=False)
                return
            resp = parse_response(head)
            if no_body(resp.status, req.method):
                self._relay_buffered(client, resp, b"", url, "без тела")
                return
            decision = decide(
                resp.content_type, url, resp.content_length, resp.content_encoding,
                self.cfg.max_text_bytes, self.cfg.max_any_bytes,
            )
            decision = tighten(decision, free_mb(), self.cfg.min_free_mb, resp.content_length)
            if decision.action == "cut":
                sample, seen = self._sample(up, leftover)
                abort_socket(up)
                up = None
                self._stub(client, url, resp.content_length, seen, decision.reason, sample,
                           as_html=stub_is_html(resp.content_type), status=resp.status)
                return
            if resp.chunked and decision.action == "stream":
                decision = Decision("measure", decision.limit, decision.reason + "; chunked")
            if decision.action == "stream":
                self._stream(client, up, resp, leftover, url)
                return
            self._measure(client, up, resp, leftover, decision, url)
        except Exception as exc:
            self.record({"action": "error", "url": url[:300], "error": type(exc).__name__, "detail": str(exc)[:240]})
            try:
                self._stub(client, url, None, 0, type(exc).__name__, b"", as_html=False)
            except OSError:
                pass
        finally:
            abort_socket(up)

    def _sample(self, sock: socket.socket, leftover: bytes) -> tuple[bytes, int]:
        want = self.cfg.sample_bytes
        sample = bytearray(leftover[:want])
        while len(sample) < want:
            try:
                chunk = sock.recv(want - len(sample))
            except OSError:
                break
            if not chunk:
                break
            sample += chunk
        return bytes(sample), len(sample)

    def _stub(self, client, url, declared, seen, reason, sample, as_html: bool, status: int = 200) -> None:
        ctype, body = build_stub_body(url, declared, seen, reason, as_html)
        send_simple(client, 200 if status < 500 else status, "Shielded", body, ctype)
        self.record({
            "action": "cut",
            "url": url[:300],
            "declared": declared,
            "seen": seen,
            "reason": reason,
            "sample": sample,
        })

    def _stream(self, client, up, resp: Head, leftover: bytes, url: str) -> None:
        if resp.chunked or resp.content_length is None:
            self._measure(client, up, resp, leftover, Decision("measure", self.cfg.max_text_bytes, "chunked"), url)
            return
        length = resp.content_length
        client.sendall(response_head(resp, length, decoded=False))
        seen = 0
        for piece in iter_body(up, leftover, resp):
            client.sendall(piece)
            seen += len(piece)
        self.record({
            "action": "stream", "url": url[:300], "declared": length, "seen": seen,
            "status": resp.status, "content_type": resp.content_type,
        })

    def _measure(self, client, up, resp: Head, leftover: bytes, decision: Decision, url: str) -> None:
        limit = decision.limit
        raw = iter_body(up, leftover, resp)
        pieces = iter_gzip(raw, limit) if decision.action == "decode" else raw
        try:
            buf, truncated = collect_capped(pieces, limit, self.cfg.sample_bytes)
        except zlib.error as exc:
            buf, truncated = BodyBuffer(self.cfg.sample_bytes), True
            decision = Decision("cut", limit, f"gzip: {exc}")
        if truncated or buf.size > limit:
            abort_socket(up)
            if body_class(resp.content_type, url) == "thread" and buf.size > 0:
                raw_head = b"".join(buf.chunks())
                cut_at = max(raw_head.rfind(b">"), raw_head.rfind(b"\n"))
                if cut_at > 0:
                    raw_head = raw_head[:cut_at + 1]
                client.sendall(response_head(resp, len(raw_head), decoded=decision.action == "decode"))
                client.sendall(raw_head)
                self.record({
                    "action": "head",
                    "url": url[:300], "declared": resp.content_length, "seen": len(raw_head),
                    "status": resp.status, "content_type": resp.content_type,
                })
                buf.close()
                return
            self._stub(client, url, resp.content_length, buf.size, decision.reason or "порог",
                       bytes(buf.sample), as_html=stub_is_html(resp.content_type))
            buf.close()
            return
        client.sendall(response_head(resp, buf.size, decoded=decision.action == "decode"))
        for chunk in buf.chunks():
            client.sendall(chunk)
        self.record({
            "action": "measure" if decision.action == "measure" else "decode",
            "url": url[:300], "declared": resp.content_length, "seen": buf.size,
            "status": resp.status, "content_type": resp.content_type,
        })
        buf.close()

    def _relay_buffered(self, client, resp: Head, body: bytes, url: str, how: str) -> None:
        client.sendall(response_head(resp, len(body), decoded=False) + body)
        self.record({"action": "stream", "url": url[:300], "seen": len(body), "reason": how, "status": resp.status})


def build_upstream_request(req: Head, host: str, body: bytes) -> bytes:
    lines = [f"{req.method} {req.path} HTTP/1.1"]
    has_host = False
    for key, value in req.headers:
        if key.lower() in REQUEST_DROP:
            continue
        if key.lower() == "host":
            has_host = True
        lines.append(f"{key}: {value}")
    if not has_host:
        lines.append(f"Host: {host}")
    lines.append("Accept-Encoding: identity")
    lines.append("Connection: close")
    lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1") + body


def response_head(resp: Head, length: int, decoded: bool) -> bytes:
    drop = set(HOP_BY_HOP) | {"content-length"}
    if decoded:
        drop.add("content-encoding")
    lines = [f"HTTP/1.1 {resp.status} {resp.reason or 'OK'}"]
    for key, value in resp.headers:
        if key.lower() in drop:
            continue
        lines.append(f"{key}: {value}")
    lines.append(f"Content-Length: {length}")
    lines.append("Connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1")


def send_simple(sock: socket.socket, status: int, reason: str, body: bytes, ctype: str = "text/plain; charset=utf-8") -> None:
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: {ctype}\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n"
        "Cache-Control: no-store\r\n\r\n"
    ).encode("iso-8859-1")
    sock.sendall(head + body)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8899)
    ap.add_argument("--max-text-bytes", type=int, default=2_000_000)
    ap.add_argument("--max-any-bytes", type=int, default=16_000_000)
    ap.add_argument("--ca-dir", type=Path, default=Path("probe_out/shield_ca"))
    ap.add_argument("--log", type=Path, default=Path("probe_out/shield.jsonl"))
    ap.add_argument("--mitm-suffix", action="append", default=None,
                    help="хост, который подменяется (можно несколько раз)")
    ap.add_argument("--max-conn", type=int, default=16)
    ap.add_argument("--min-free-mb", type=int, default=200)
    ap.add_argument("--init-profile", type=Path, default=None,
                    help="записать user.js и импортировать CA в профиль Firefox")
    ap.add_argument("--init-only", action="store_true", help="только профиль, не слушать")
    ap.add_argument("--allow-remote", action="store_true")
    args = ap.parse_args(argv)

    if args.host not in ("127.0.0.1", "localhost", "::1") and not args.allow_remote:
        print("[shield] отказ: только localhost", file=sys.stderr)
        return 2
    avail = free_mb()
    if avail is not None and avail < 100 and not args.init_only:
        print(f"[shield] отказ: свободно {avail:.0f} МБ", file=sys.stderr)
        return 3

    cfg = Config(
        host=args.host,
        port=args.port,
        max_text_bytes=args.max_text_bytes,
        max_any_bytes=args.max_any_bytes,
        max_conn=args.max_conn,
        min_free_mb=args.min_free_mb,
        mitm_suffixes=tuple(args.mitm_suffix) if args.mitm_suffix else DEFAULT_MITM,
        ca_dir=args.ca_dir,
        log_path=args.log,
        allow_remote=args.allow_remote,
    )
    if args.init_profile:
        ca = CertAuthority(cfg.ca_dir)
        install_profile(args.init_profile, ca.cert_path, args.port)
        print(f"[shield] профиль {args.init_profile}: CA импортирован, HTTP/3 выключен, порт {args.port}")
        if args.init_only:
            return 0
    proxy = ShieldProxy(cfg)
    proxy.start()
    print(
        f"[shield] http://{cfg.host}:{proxy.port}  "
        f"текст ≤ {cfg.max_text_bytes} Б, любое тело ≤ {cfg.max_any_bytes} Б, "
        f"потоков ≤ {cfg.max_conn}"
    )
    print("[shield] журнал:", cfg.log_path)
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        proxy.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
