#!/usr/bin/env python3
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
import subprocess
from camoufox.sync_api import Camoufox
from urllib.parse import parse_qs, urlsplit
import os
import socket
import html
import ssl
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
DEFAULT_PROFILE = Path.home() / '.camoufox_profile'
EXTRACT_JS = '() => (document.querySelector(\'[role="main"]\') || document.body)?.innerText || \'\''
NOISE_LINES = {'Skip to main content', 'Accessibility help', 'AI Mode', 'All', 'Images', 'Videos', 'News', 'More', 'New thread', 'Search threads', 'Skip to settings', 'Recent', 'Settings', 'Skip to previous prompt', 'Use code with caution.', 'Show all', 'AI responses may include mistakes. Learn more'}
DEFAULT_MITM = ('google.com', 'google.ru', 'googleapis.com')
CA_NICK = 'JSON Shield local CA'
MARK_BEGIN = '// BEGIN json-shield'
MARK_END = '// END json-shield'
THREAD_URL_RE = re.compile('batchexecute|StreamGenerate|BardChatUi|/async/|udm=50|/shared_dict/aim|(?:^|[/?&])aim/', re.I)
HOP_BY_HOP = {'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'proxy-connection', 'te', 'trailers', 'transfer-encoding', 'upgrade'}
REQUEST_DROP = HOP_BY_HOP | {'accept-encoding', 'content-length', 'expect'}

class ProtocolError(Exception):
    pass

@dataclass(frozen=True)
class Decision:
    action: str
    limit: int
    reason: str

@dataclass
class Config:
    host: str = '127.0.0.1'
    port: int = 8899
    max_text_bytes: int = 2000000
    max_any_bytes: int = 16000000
    sample_bytes: int = 2048
    header_max: int = 65536
    max_request_bytes: int = 1000000
    max_conn: int = 128
    min_free_mb: int = 200
    timeout: float = 30.0
    mitm_suffixes: tuple[str, ...] = DEFAULT_MITM
    ca_dir: Path = Path('probe_out/shield_ca')
    log_path: Path | None = Path('probe_out/shield.jsonl')
    upstream_map: dict[str, tuple[str, int]] | None = None
    upstream_cafile: str | None = None
    allow_remote: bool = False

@dataclass
class Head:
    kind: str
    method: str = ''
    target: str = ''
    path: str = '/'
    version: str = 'HTTP/1.1'
    status: int = 0
    reason: str = ''
    headers: list[tuple[str, str]] = field(default_factory=list)
    content_length: int | None = None
    chunked: bool = False
    content_type: str = ''
    content_encoding: str = 'identity'

def is_mitm_host(host: str, suffixes: tuple[str, ...]) -> bool:
    h = (host or '').lower().rstrip('.')
    if not h or ':' in h:
        return False
    for raw in suffixes:
        s = raw.lower().lstrip('.').rstrip('.')
        if h == s or h.endswith('.' + s):
            return True
    return False

def body_class(content_type: str, url: str) -> str:
    """thread/text режутся низким порогом, скрипты и медиа — высоким.

    text/javascript не входит в text: бандлы Google бывают больше 2 МБ,
    и обрезка JS ломает страницу, не спасая от JSON истории.
    """
    if THREAD_URL_RE.search(url or ''):
        return 'thread'
    c = (content_type or '').lower()
    if 'javascript' in c or 'ecmascript' in c:
        return 'script'
    if c.startswith('text/') or any((x in c for x in ('json', 'html', 'xml', 'protobuf'))):
        return 'text'
    return 'other'

def _encoding(value: str) -> str:
    enc = (value or 'identity').lower().strip()
    if ',' in enc:
        enc = enc.split(',', 1)[0].strip()
    return enc or 'identity'

def decide(content_type: str, url: str, declared: int | None, encoding: str, max_text: int, max_any: int) -> Decision:
    """Решение до чтения тела. cut — тело не качать."""
    kind = body_class(content_type, url)
    limit = max_text if kind in ('thread', 'text') else max_any
    enc = _encoding(encoding)
    if enc in ('identity',):
        if declared is None:
            return Decision('measure', limit, 'длина не указана')
        if declared > limit:
            return Decision('cut', limit, f'content-length {declared} > {limit}')
        return Decision('stream', limit, 'короче порога')
    if enc in ('gzip', 'x-gzip'):
        if declared is not None and declared > max_any:
            return Decision('cut', limit, f'сжатое тело {declared} > {max_any}')
        return Decision('decode', limit, 'gzip, порог по распакованному размеру')
    if declared is not None and declared <= min(limit, 262144):
        return Decision('stream', limit, 'короткое сжатое тело без распаковки')
    return Decision('cut', limit, f'кодировка {enc}: размер распаковки не измерить')

def tighten(decision: Decision, free_mb: float | None, min_free_mb: int, declared: int | None) -> Decision:
    """При нехватке ОЗУ порог сжимается. Уже короткий ответ не режется."""
    if free_mb is None or free_mb >= min_free_mb:
        return decision
    tight = min(decision.limit, 256 * 1024)
    reason = decision.reason + f'; свободно {free_mb:.0f} МБ < {min_free_mb}'
    if decision.action == 'stream' and declared is not None and (declared > tight):
        return Decision('cut', tight, reason)
    if decision.action == 'stream':
        return decision
    return Decision(decision.action, tight, reason)

def split_hostport(value: str, default_port: int) -> tuple[str, int]:
    value = (value or '').strip()
    if value.startswith('['):
        host, _, rest = value[1:].partition(']')
        if rest.startswith(':') and rest[1:].isdigit():
            return (host, int(rest[1:]))
        return (host, default_port)
    if value.count(':') == 1:
        host, port = value.rsplit(':', 1)
        if port.isdigit():
            return (host, int(port))
    return (value, default_port)

def origin_path(target: str) -> str:
    if target.startswith('http://') or target.startswith('https://'):
        u = urlsplit(target)
        path = u.path or '/'
        if u.query:
            path += '?' + u.query
        return path
    return target or '/'

def header_values(headers: list[tuple[str, str]], name: str) -> list[str]:
    name = name.lower()
    return [v for k, v in headers if k.lower() == name]

def header_get(headers: list[tuple[str, str]], name: str) -> str:
    vals = header_values(headers, name)
    return vals[-1] if vals else ''

def parse_headers(raw: bytes) -> tuple[str, list[tuple[str, str]]]:
    text = raw.split(b'\r\n\r\n', 1)[0].decode('iso-8859-1', 'replace')
    lines = text.split('\r\n')
    if not lines or not lines[0]:
        raise ProtocolError('пустой заголовок')
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line:
            continue
        if line[0] in ' \t':
            raise ProtocolError('obs-fold')
        if ':' not in line:
            raise ProtocolError('битый заголовок')
        k, v = line.split(':', 1)
        headers.append((k.strip(), v.strip()))
    return (lines[0], headers)

def _content_length(headers: list[tuple[str, str]]) -> int | None:
    vals = header_values(headers, 'content-length')
    if not vals:
        return None
    if any((v != vals[0] for v in vals)) or not vals[0].isdigit():
        raise ProtocolError('битый content-length')
    return int(vals[0])

def parse_request(raw: bytes) -> Head:
    start, headers = parse_headers(raw)
    parts = start.split(' ')
    if len(parts) < 2:
        raise ProtocolError('битая строка запроса')
    method, target = (parts[0].upper(), parts[1])
    version = parts[2] if len(parts) > 2 else 'HTTP/1.1'
    te = header_get(headers, 'transfer-encoding').lower()
    if te and _content_length(headers) is not None:
        raise ProtocolError('и content-length, и transfer-encoding')
    return Head(kind='request', method=method, target=target, path=origin_path(target), version=version, headers=headers, content_length=_content_length(headers), chunked='chunked' in te, content_type=header_get(headers, 'content-type'))

def parse_response(raw: bytes) -> Head:
    start, headers = parse_headers(raw)
    parts = start.split(' ', 2)
    if len(parts) < 2 or not parts[1].isdigit():
        raise ProtocolError('битый статус')
    te = header_get(headers, 'transfer-encoding').lower()
    return Head(kind='response', version=parts[0], status=int(parts[1]), reason=parts[2] if len(parts) > 2 else '', headers=headers, content_length=_content_length(headers), chunked='chunked' in te, content_type=header_get(headers, 'content-type'), content_encoding=_encoding(header_get(headers, 'content-encoding') or 'identity'))

def no_body(status: int, method: str) -> bool:
    return method == 'HEAD' or status in (204, 304) or 100 <= status < 200

def build_stub_body(url: str, declared: int | None, seen: int, reason: str, as_html: bool) -> tuple[str, bytes]:
    info = {'shielded': True, 'url': url[:500], 'declared_bytes': declared, 'seen_bytes': seen, 'reason': reason}
    if as_html:
        body = f'<!doctype html><meta charset=utf-8><title>JSON Shield</title><h1>Ответ не отдан браузеру</h1><p>Адрес: {html.escape(url[:500])}</p><p>Заявлено байт: {declared}. Прочитано прокси: {seen}. Причина: {html.escape(reason)}.</p><p>Дальше тело не скачивалось и в движок Firefox не попадало.</p>'.encode('utf-8')
        return ('text/html; charset=utf-8', body)
    raw = json.dumps(info, ensure_ascii=False).encode('utf-8')
    if THREAD_URL_RE.search(url) and re.search('batchexecute|StreamGenerate', url, re.I):
        raw = b")]}'\n" + raw
    return ('application/json; charset=utf-8', raw)

def stub_is_html(content_type: str) -> bool:
    c = (content_type or '').lower()
    return 'html' in c and 'json' not in c

def user_js_block(port: int) -> str:
    port = int(port)
    return f'{MARK_BEGIN}\nuser_pref("network.proxy.type", 1);\nuser_pref("network.proxy.http", "127.0.0.1");\nuser_pref("network.proxy.http_port", {port});\nuser_pref("network.proxy.ssl", "127.0.0.1");\nuser_pref("network.proxy.ssl_port", {port});\nuser_pref("network.proxy.share_proxy_settings", true);\nuser_pref("network.proxy.no_proxies_on", "localhost, 127.0.0.1");\nuser_pref("network.http.http3.enable", false);\nuser_pref("security.cert_pinning.enforcement_level", 0);\nuser_pref("security.enterprise_roots.enabled", true);\nuser_pref("browser.cache.memory.capacity", 32768);\nuser_pref("browser.sessionhistory.max_total_viewers", 0);\n{MARK_END}\n'

def write_user_js(path: Path, port: int) -> None:
    block = user_js_block(port)
    path = Path(path)
    if path.exists():
        text = path.read_text(encoding='utf-8')
        if MARK_BEGIN in text and MARK_END in text:
            pre, rest = text.split(MARK_BEGIN, 1)
            _, post = rest.split(MARK_END, 1)
            text = pre.rstrip() + '\n' + block + post.lstrip('\n')
        else:
            text = text.rstrip() + '\n' + block
    else:
        text = block
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text if text.endswith('\n') else text + '\n', encoding='utf-8')

def profile_locked(profile: Path) -> bool:
    profile = Path(profile)
    return any(((profile / name).exists() for name in ('parent.lock', '.parentlock', 'lock')))

def install_profile(profile: Path, ca_cert: Path, port: int) -> None:
    profile = Path(profile)
    ca_cert = Path(ca_cert)
    if profile_locked(profile):
        raise RuntimeError(f'профиль занят Firefox: {profile}')
    if not ca_cert.is_file():
        raise FileNotFoundError(ca_cert)
    profile.mkdir(parents=True, exist_ok=True)
    subprocess.run(['certutil', '-D', '-d', f'sql:{profile}', '-n', CA_NICK], capture_output=True, stdin=subprocess.DEVNULL)
    cmd = ['certutil', '-A', '-d', f'sql:{profile}', '-n', CA_NICK, '-t', 'C,,', '-a', '-i', str(ca_cert)]
    proc = subprocess.run(cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout or 'certutil failed').strip())
    write_user_js(profile / 'user.js', port)

def free_mb() -> float | None:
    if psutil is None:
        return None
    return psutil.virtual_memory().available / 1024 / 1024

def recv_headers_exact(sock: socket.socket, max_bytes: int) -> bytes | None:
    """Заголовки до \\r\\n\\r\\n, не забирая тело из сокета (MSG_PEEK)."""
    buf = b''
    marker = b'\r\n\r\n'
    while marker not in buf:
        if len(buf) > max_bytes:
            raise ProtocolError('заголовки больше предела')
        peek = sock.recv(max_bytes, socket.MSG_PEEK)
        if not peek:
            if not buf:
                return None
            raise ConnectionError('обрыв в заголовках')
        if marker in peek:
            end = peek.index(marker) + len(marker)
            got = sock.recv(end)
            if len(got) < end:
                buf += got
                continue
            return got
        if len(buf) + len(peek) > max_bytes:
            raise ProtocolError('заголовки больше предела')
        got = sock.recv(len(peek))
        if not got:
            raise ConnectionError('обрыв в заголовках')
        buf += got
    return buf

def read_head(sock: socket.socket, buf: bytes, max_bytes: int) -> tuple[bytes | None, bytes]:
    if isinstance(sock, ssl.SSLSocket):
        while b'\r\n\r\n' not in buf:
            if len(buf) > max_bytes:
                raise ProtocolError('заголовки больше предела')
            chunk = sock.recv(min(1024, max_bytes + 4))
            if not chunk:
                if not buf:
                    return (None, b'')
                raise ConnectionError('обрыв в заголовках')
            buf += chunk
        i = buf.index(b'\r\n\r\n') + 4
        return (buf[:i], buf[i:])
    if buf:
        raise ProtocolError('непустой буфер на сыром сокете')
    raw = recv_headers_exact(sock, max_bytes)
    if raw is None:
        return (None, b'')
    return (raw, b'')

def read_exact(sock: socket.socket, buf: bytes, n: int) -> tuple[bytes, bytes]:
    while len(buf) < n:
        chunk = sock.recv(min(8192, n - len(buf)))
        if not chunk:
            raise ConnectionError('обрыв тела')
        buf += chunk
    return (buf[:n], buf[n:])

def iter_chunked(sock: socket.socket, buf: bytes):
    while True:
        while b'\r\n' not in buf:
            if len(buf) > 8192:
                raise ProtocolError('строка чанка слишком длинная')
            chunk = sock.recv(1024)
            if not chunk:
                raise ConnectionError('обрыв в чанке')
            buf += chunk
        line, buf = buf.split(b'\r\n', 1)
        size = int(line.split(b';', 1)[0].strip() or b'0', 16)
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
                raise ConnectionError('обрыв в чанке')
            yield chunk
            size -= len(chunk)
        crlf, buf = read_exact(sock, buf, 2)
        if crlf != b'\r\n':
            raise ProtocolError('после чанка нет CRLF')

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
    return struct.pack('ii', 1, 0)

class BodyBuffer:
    """До 64 КБ в памяти, дальше — временный файл. Больше limit не пишется."""

    def __init__(self, sample_n: int=2048):
        self.sample = bytearray()
        self.sample_n = sample_n
        self.size = 0
        self._mem = bytearray()
        self._file = None

    def write(self, data: bytes) -> None:
        if len(self.sample) < self.sample_n:
            self.sample += data[:self.sample_n - len(self.sample)]
        self.size += len(data)
        if self._file is None and self.size > 65536:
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

def collect_capped(pieces, limit: int, sample_n: int=2048) -> tuple[BodyBuffer, bool]:
    """Складывает куски, пока они не перешагнут limit. Лишний кусок не пишется."""
    buf = BodyBuffer(sample_n)
    for piece in pieces:
        if not piece:
            continue
        if buf.size + len(piece) > limit:
            return (buf, True)
        buf.write(piece)
    return (buf, False)

class CertAuthority:

    def __init__(self, directory: Path):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.cert_path = self.dir / 'ca.crt'
        self.key_path = self.dir / 'ca.key'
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
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, CA_NICK), x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'agentsys')])
        now = datetime.now(timezone.utc)
        cert = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=730)).add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True).sign(key, hashes.SHA256())
        return (key, cert)

    @staticmethod
    def _write_pair(cert_path: Path, key_path: Path, cert, key) -> None:
        cert_path.parent.mkdir(parents=True, exist_ok=True)
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
        key_path.chmod(384)
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    def write_server_cert(self, hostnames: list[str], cert_path: Path, key_path: Path) -> None:
        names = [h.lower().rstrip('.') for h in hostnames if h]
        if not names:
            raise ValueError('нет имён для сертификата')
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.now(timezone.utc)
        cert = x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])).issuer_name(self._cert.subject).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=730)).add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True).add_extension(x509.SubjectAlternativeName([x509.DNSName(h) for h in names]), critical=False).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False).add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=True, data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True).sign(self._key, hashes.SHA256())
        self._write_pair(cert_path, key_path, cert, key)

    def context_for(self, hostname: str) -> ssl.SSLContext:
        host = hostname.lower().rstrip('.')
        with self._lock:
            cached = self._ctx.get(host)
            if cached is not None:
                return cached
            safe = re.sub('[^a-z0-9.-]', '_', host)[:80]
            cert_path = self.dir / 'leaves' / f'{safe}.crt'
            key_path = self.dir / 'leaves' / f'{safe}.key'
            if not cert_path.exists() or not key_path.exists():
                self.write_server_cert([host], cert_path, key_path)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(cert_path, key_path)
            try:
                ctx.set_alpn_protocols(['http/1.1'])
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
        if self.cfg.host not in ('127.0.0.1', 'localhost', '::1') and (not self.cfg.allow_remote):
            raise RuntimeError('прокси слушает только localhost')
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.cfg.host, self.cfg.port))
        sock.listen(64)
        sock.settimeout(0.4)
        self._sock = sock
        self.port = sock.getsockname()[1]
        self._thread = threading.Thread(target=self._accept_loop, name='shield-accept', daemon=True)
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
        event.setdefault('ts', round(time.time(), 3))
        sample = event.get('sample')
        if isinstance(sample, bytes):
            event['sample'] = sample[:80].decode('utf-8', 'replace')
        elif isinstance(sample, str):
            event['sample'] = sample[:80]
        with self._log_lock:
            self.events.append(event)
            path = self.cfg.log_path
            if path is None:
                return
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('a', encoding='utf-8') as fh:
                fh.write(json.dumps(event, ensure_ascii=False) + '\n')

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
                    send_simple(conn, 503, 'Busy', b'too many connections')
                except OSError:
                    pass
                conn.close()
                continue
            threading.Thread(target=self._run_conn, args=(conn, addr), name='shield-conn', daemon=True).start()

    def _run_conn(self, conn: socket.socket, addr) -> None:
        try:
            conn.settimeout(self.cfg.timeout)
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.handle_conn(conn)
        except Exception as exc:
            self.record({'action': 'error', 'error': type(exc).__name__, 'detail': str(exc)[:240]})
        finally:
            abort_socket(conn)
            self._sem.release()

    def handle_conn(self, conn: socket.socket) -> None:
        head, _ = read_head(conn, b'', self.cfg.header_max)
        if head is None:
            return
        req = parse_request(head)
        if req.method == 'CONNECT':
            host, port = split_hostport(req.target, 443)
            try:
                conn.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n')
            except OSError:
                return
            if port == 443 and (not host.lower().endswith('.clients6.google.com')) and is_mitm_host(host, self.cfg.mitm_suffixes):
                self.handle_mitm(conn, host, port)
            else:
                self.tunnel(conn, host, port)
            return
        host, port = split_hostport(header_get(req.headers, 'host'), 80)
        if req.target.startswith('http://'):
            u = urlsplit(req.target)
            host, port = (u.hostname or host, u.port or 80)
        send_simple(conn, 400, 'Bad Request', 'для HTTPS нужен CONNECT'.encode())
        self.record({'action': 'reject', 'host': host, 'port': port, 'method': req.method})

    def resolve(self, host: str, port: int) -> tuple[str, int]:
        mapped = (self.cfg.upstream_map or {}).get(host.lower())
        if mapped:
            return mapped
        return (host, port)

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
        threads = [threading.Thread(target=pump, args=(client, remote), daemon=True), threading.Thread(target=pump, args=(remote, client), daemon=True)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(self.cfg.timeout + 5)
        done.set()
        abort_socket(remote)
        self.record({'action': 'tunnel', 'host': host, 'port': port})

    def handle_mitm(self, conn: socket.socket, host: str, port: int) -> None:
        tls = self.ca.wrap_server(conn, host)
        try:
            tls.settimeout(self.cfg.timeout)
            head, buf = read_head(tls, b'', self.cfg.header_max)
            if head is None:
                return
            if not head.startswith(b'GET ') and (not head.startswith(b'POST ')) and (not head.startswith(b'HEAD ')) and (not head.startswith(b'PUT ')) and (not head.startswith(b'DELETE ')) and (not head.startswith(b'PATCH ')):
                self._stub(tls, f'https://{host}/', None, 0, 'не HTTP/1.1', b'', as_html=False)
                return
            req = parse_request(head)
            body = self._read_request_body(tls, req, buf)
            self.forward(tls, host, port, req, body)
        finally:
            abort_socket(tls)

    def _read_request_body(self, sock: socket.socket, req: Head, buf: bytes) -> bytes:
        if req.chunked:
            raise ProtocolError('chunked-запрос не принимается')
        n = req.content_length
        if not n:
            return b''
        if n > self.cfg.max_request_bytes:
            raise ProtocolError('тело запроса больше предела')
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
            ctx.set_alpn_protocols(['http/1.1'])
        except NotImplementedError:
            pass
        return ctx.wrap_socket(raw, server_hostname=host)

    def forward(self, client: ssl.SSLSocket, host: str, port: int, req: Head, body: bytes) -> None:
        url = f'https://{host}{req.path}'
        up = None
        try:
            up = self.open_upstream(host, port)
            up.sendall(build_upstream_request(req, host, body))
            head, leftover = read_head(up, b'', self.cfg.header_max)
            if head is None:
                self._stub(client, url, None, 0, 'пустой ответ', b'', as_html=False)
                return
            if not head.startswith(b'HTTP/'):
                abort_socket(up)
                up = None
                self._stub(client, url, None, len(head), 'не HTTP/1.1', head[:80], as_html=False)
                return
            resp = parse_response(head)
            if no_body(resp.status, req.method):
                self._relay_buffered(client, resp, b'', url, 'без тела')
                return
            decision = decide(resp.content_type, url, resp.content_length, resp.content_encoding, self.cfg.max_text_bytes, self.cfg.max_any_bytes)
            decision = tighten(decision, free_mb(), self.cfg.min_free_mb, resp.content_length)
            if decision.action == 'cut':
                sample, seen = self._sample(up, leftover)
                abort_socket(up)
                up = None
                self._stub(client, url, resp.content_length, seen, decision.reason, sample, as_html=stub_is_html(resp.content_type), status=resp.status)
                return
            if resp.chunked and decision.action == 'stream':
                decision = Decision('measure', decision.limit, decision.reason + '; chunked')
            if decision.action == 'stream':
                self._stream(client, up, resp, leftover, url)
                return
            self._measure(client, up, resp, leftover, decision, url)
        except Exception as exc:
            self.record({'action': 'error', 'url': url[:300], 'error': type(exc).__name__, 'detail': str(exc)[:240]})
            try:
                self._stub(client, url, None, 0, type(exc).__name__, b'', as_html=False)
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
        return (bytes(sample), len(sample))

    def _stub(self, client, url, declared, seen, reason, sample, as_html: bool, status: int=200) -> None:
        ctype, body = build_stub_body(url, declared, seen, reason, as_html)
        send_simple(client, 200 if status < 500 else status, 'Shielded', body, ctype)
        self.record({'action': 'cut', 'url': url[:300], 'declared': declared, 'seen': seen, 'reason': reason, 'sample': sample})

    def _stream(self, client, up, resp: Head, leftover: bytes, url: str) -> None:
        if resp.chunked or resp.content_length is None:
            self._measure(client, up, resp, leftover, Decision('measure', self.cfg.max_text_bytes, 'chunked'), url)
            return
        length = resp.content_length
        client.sendall(response_head(resp, length, decoded=False))
        seen = 0
        for piece in iter_body(up, leftover, resp):
            client.sendall(piece)
            seen += len(piece)
        self.record({'action': 'stream', 'url': url[:300], 'declared': length, 'seen': seen, 'status': resp.status, 'content_type': resp.content_type})

    def _measure(self, client, up, resp: Head, leftover: bytes, decision: Decision, url: str) -> None:
        limit = decision.limit
        raw = iter_body(up, leftover, resp)
        pieces = iter_gzip(raw, limit) if decision.action == 'decode' else raw
        try:
            buf, truncated = collect_capped(pieces, limit, self.cfg.sample_bytes)
        except zlib.error as exc:
            buf, truncated = (BodyBuffer(self.cfg.sample_bytes), True)
            decision = Decision('cut', limit, f'gzip: {exc}')
        if truncated or buf.size > limit:
            abort_socket(up)
            if body_class(resp.content_type, url) == 'thread' and buf.size > 0:
                raw_head = b''.join(buf.chunks())
                cut_at = max(raw_head.rfind(b'>'), raw_head.rfind(b'\n'))
                if cut_at > 0:
                    raw_head = raw_head[:cut_at + 1]
                client.sendall(response_head(resp, len(raw_head), decoded=decision.action == 'decode'))
                client.sendall(raw_head)
                self.record({'action': 'head', 'url': url[:300], 'declared': resp.content_length, 'seen': len(raw_head), 'status': resp.status, 'content_type': resp.content_type})
                buf.close()
                return
            self._stub(client, url, resp.content_length, buf.size, decision.reason or 'порог', bytes(buf.sample), as_html=stub_is_html(resp.content_type))
            buf.close()
            return
        client.sendall(response_head(resp, buf.size, decoded=decision.action == 'decode'))
        for chunk in buf.chunks():
            client.sendall(chunk)
        self.record({'action': 'measure' if decision.action == 'measure' else 'decode', 'url': url[:300], 'declared': resp.content_length, 'seen': buf.size, 'status': resp.status, 'content_type': resp.content_type})
        buf.close()

    def _relay_buffered(self, client, resp: Head, body: bytes, url: str, how: str) -> None:
        client.sendall(response_head(resp, len(body), decoded=False) + body)
        self.record({'action': 'stream', 'url': url[:300], 'seen': len(body), 'reason': how, 'status': resp.status})

def build_upstream_request(req: Head, host: str, body: bytes) -> bytes:
    lines = [f'{req.method} {req.path} HTTP/1.1']
    has_host = False
    for key, value in req.headers:
        if key.lower() in REQUEST_DROP:
            continue
        if key.lower() == 'host':
            has_host = True
        lines.append(f'{key}: {value}')
    if not has_host:
        lines.append(f'Host: {host}')
    lines.append('Accept-Encoding: identity')
    lines.append('Connection: close')
    lines.append(f'Content-Length: {len(body)}')
    return ('\r\n'.join(lines) + '\r\n\r\n').encode('iso-8859-1') + body

def response_head(resp: Head, length: int, decoded: bool) -> bytes:
    drop = set(HOP_BY_HOP) | {'content-length'}
    if decoded:
        drop.add('content-encoding')
    lines = [f"HTTP/1.1 {resp.status} {resp.reason or 'OK'}"]
    for key, value in resp.headers:
        if key.lower() in drop:
            continue
        lines.append(f'{key}: {value}')
    lines.append(f'Content-Length: {length}')
    lines.append('Connection: close')
    return ('\r\n'.join(lines) + '\r\n\r\n').encode('iso-8859-1')

def send_simple(sock: socket.socket, status: int, reason: str, body: bytes, ctype: str='text/plain; charset=utf-8') -> None:
    head = f'HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n'.encode('iso-8859-1')
    sock.sendall(head + body)

def shield_main(argv: list[str] | None=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--host', default='127.0.0.1')
    ap.add_argument('--port', type=int, default=8899)
    ap.add_argument('--max-text-bytes', type=int, default=2000000)
    ap.add_argument('--max-any-bytes', type=int, default=16000000)
    ap.add_argument('--ca-dir', type=Path, default=Path('probe_out/shield_ca'))
    ap.add_argument('--log', type=Path, default=Path('probe_out/shield.jsonl'))
    ap.add_argument('--mitm-suffix', action='append', default=None, help='хост, который подменяется (можно несколько раз)')
    ap.add_argument('--max-conn', type=int, default=16)
    ap.add_argument('--min-free-mb', type=int, default=200)
    ap.add_argument('--init-profile', type=Path, default=None, help='записать user.js и импортировать CA в профиль Firefox')
    ap.add_argument('--init-only', action='store_true', help='только профиль, не слушать')
    ap.add_argument('--allow-remote', action='store_true')
    args = ap.parse_args(argv)
    if args.host not in ('127.0.0.1', 'localhost', '::1') and (not args.allow_remote):
        print('[shield] отказ: только localhost', file=sys.stderr)
        return 2
    avail = free_mb()
    if avail is not None and avail < 100 and (not args.init_only):
        print(f'[shield] отказ: свободно {avail:.0f} МБ', file=sys.stderr)
        return 3
    cfg = Config(host=args.host, port=args.port, max_text_bytes=args.max_text_bytes, max_any_bytes=args.max_any_bytes, max_conn=args.max_conn, min_free_mb=args.min_free_mb, mitm_suffixes=tuple(args.mitm_suffix) if args.mitm_suffix else DEFAULT_MITM, ca_dir=args.ca_dir, log_path=args.log, allow_remote=args.allow_remote)
    if args.init_profile:
        ca = CertAuthority(cfg.ca_dir)
        install_profile(args.init_profile, ca.cert_path, args.port)
        print(f'[shield] профиль {args.init_profile}: CA импортирован, HTTP/3 выключен, порт {args.port}')
        if args.init_only:
            return 0
    proxy = ShieldProxy(cfg)
    proxy.start()
    print(f'[shield] http://{cfg.host}:{proxy.port}  текст ≤ {cfg.max_text_bytes} Б, любое тело ≤ {cfg.max_any_bytes} Б, потоков ≤ {cfg.max_conn}')
    print('[shield] журнал:', cfg.log_path)
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        proxy.stop()
    return 0

def strip_ui_noise(raw_text: str) -> str:
    return '\n'.join((line for line in raw_text.splitlines() if line.strip() not in NOISE_LINES))

def interpreter() -> str:
    return sys.executable

def port_open(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.2)
        return s.connect_ex(('127.0.0.1', port)) == 0

def clean_locks(profile: Path) -> None:
    for name in ('lock', '.parentlock', 'parent.lock'):
        p = profile / name
        if p.exists() or p.is_symlink():
            try:
                p.unlink()
            except OSError:
                pass

def browser_pids() -> list[int]:
    me = psutil.Process()
    found = []
    for c in me.children(recursive=True):
        try:
            cl = ' '.join(c.cmdline()).lower()
            name = (c.name() or '').lower()
        except psutil.Error:
            continue
        if 'camoufox' in cl or 'firefox' in name or 'camoufox' in name:
            found.append(c.pid)
    return found

def firefox_proxy_prefs(port: int) -> dict:
    """Те же сетевые настройки, что пишутся в user.js. HTTP/3 мимо прокси не ходит."""
    port = int(port)
    return {'network.proxy.type': 1, 'network.proxy.http': '127.0.0.1', 'network.proxy.http_port': port, 'network.proxy.ssl': '127.0.0.1', 'network.proxy.ssl_port': port, 'network.proxy.share_proxy_settings': True, 'network.proxy.no_proxies_on': 'localhost, 127.0.0.1', 'network.http.http3.enable': False, 'security.cert_pinning.enforcement_level': 0, 'security.enterprise_roots.enabled': True}
BODY_LIMIT = 2 * 1024 * 1024
MAX_BODY_READ = 12 * 1024 * 1024
ASK_STEP = 100

def heavy_reasons(url: str) -> list[str]:
    """Признаки ссылки, которая может уронить систему (длинный вставленный текст,
    код, дампы, многострочный контент в q=)."""
    q = unquote_plus(urlparse(url).query)
    reasons = []
    if len(q) > 800:
        reasons.append(f'длинный query ({len(q)} символов)')
    if q.count('\n') >= 3 or '\r\n' in q:
        reasons.append('многострочный вставленный текст')
    if re.search('\\.(py|npz|wav|sh)\\b|/usr/bin/|python3\\s', q):
        reasons.append('в тексте запроса код/команды')
    return reasons
ROOT = Path(__file__).resolve().parent
DEFAULT_LINK = ROOT / 'links' / 'default.txt'
SCRIPTS = ROOT / 'scripts'
PROBE_OUT = ROOT / 'probe_out'
CA_DIR = PROBE_OUT / 'shield_ca'
THREAD_KEYS = ('mstk', 'smstk', 'mtid', 'vsrid', 'udm', 'hl', 'csuir', 'aep', 'atvm', 'cs')

def read_pss_bytes(pid: int) -> int | None:
    """PSS процесса из /proc/<pid>/smaps_rollup (KB), None если недоступно."""
    try:
        with open(f'/proc/{pid}/smaps_rollup', 'r', encoding='ascii', errors='ignore') as f:
            for line in f:
                if line.startswith('Pss:'):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        return None
    return None

class MemoryGuard:
    """Сторож памяти: убивает браузер при выходе за пороги."""

    def __init__(self, pid_provider, min_free_mb: int, max_tree_mb: int, interval: float=0.5, max_ramp_mb: float=300.0, ramp_window: float=4.0):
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
        self._thread = threading.Thread(target=self._run, name='mem-guard', daemon=True)

    def check(self, now: float | None=None) -> str | None:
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
        self.samples.append({'t': round(now, 3), 'free_mb': round(free_mb, 1), 'tree_mb': round(tree, 1)})
        recent = [s['tree_mb'] for s in self.samples if now - s['t'] <= self.ramp_window]
        if len(recent) >= 2:
            ramp = tree - min(recent)
            self.peak_ramp_mb = max(self.peak_ramp_mb, ramp)
            if ramp > self.max_ramp_mb:
                return f'быстрый рост памяти: +{ramp:.0f} МБ за {self.ramp_window:.0f} с (порог {self.max_ramp_mb:.0f} МБ)'
        if free_mb < self.min_free_mb:
            return f'мало свободной ОЗУ: {free_mb:.0f} МБ < {self.min_free_mb} МБ'
        if tree > self.max_tree_mb:
            return f'браузер занял {tree:.0f} МБ > {self.max_tree_mb} МБ'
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
                print(f'[GUARD] СТОП: {self.tripped} — убиваю браузер.', file=sys.stderr)
                self.kill()
                return
            self._stop.wait(self.interval)

def read_link(path: Path, index: int) -> str:
    lines = [l.strip() for l in path.read_text(encoding='utf-8').splitlines() if l.strip()]
    if not lines:
        sys.exit(f'В файле нет ссылок: {path}')
    if index >= len(lines):
        sys.exit(f'В файле {len(lines)} ссылок, нужна #{index}')
    url = lines[index]
    if urlparse(url).scheme not in ('http', 'https'):
        sys.exit(f'Не похоже на URL: {url[:80]}')
    return url

def probe_main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('file', type=Path, help='текстовый файл со ссылкой')
    ap.add_argument('--index', type=int, default=0, help='номер ссылки в файле (с 0)')
    ap.add_argument('--out', type=Path, default=Path('probe_out'))
    ap.add_argument('--wait', type=float, default=15, help='сек ожидания после загрузки')
    ap.add_argument('--scroll', type=int, default=5, help='шагов прокрутки для подгрузки истории')
    ap.add_argument('--ask', default='', help='задать встречный вопрос и посмотреть, как приходит ответ')
    ap.add_argument('--ask-wait', type=float, default=25, help='сколько секунд ждать ответ на --ask')
    ap.add_argument('--timeout', type=float, default=60)
    ap.add_argument('--min-free-mb', type=int, default=150, help='стоп, если свободной ОЗУ меньше')
    ap.add_argument('--max-tree-mb', type=int, default=1100, help='стоп, если дерево браузера (PSS) больше')
    ap.add_argument('--max-ramp-mb', type=float, default=300, help='стоп, если дерево растёт быстрее, чем на столько МБ за 4 с')
    ap.add_argument('--allow-heavy', action='store_true', help='разрешить потенциально тяжёлую ссылку (ужесточает лимиты)')
    ap.add_argument('--headful', action='store_true', help='показать окно (по умолчанию headless)')
    ap.add_argument('--proxy-port', type=int, default=0, help='гнать трафик через json_shield на 127.0.0.1:PORT (выключает HTTP/3)')
    ap.add_argument('--profile', type=Path, default=None, help='профиль Firefox с уже импортированным CA щита')
    args = ap.parse_args()
    url = read_link(args.file, args.index)
    reasons = heavy_reasons(url)
    if reasons and (not args.allow_heavy):
        print('[probe] Отказ: ссылка выглядит тяжёлой:', ', '.join(reasons), file=sys.stderr)
        print('        Запуск возможен только с --allow-heavy; предохранитель при этом', file=sys.stderr)
        print('        ужесточается автоматически.', file=sys.stderr)
        return 4
    if reasons:
        pass
    free_mb = psutil.virtual_memory().available / 1024 / 1024
    if free_mb < args.min_free_mb + 150:
        print(f'[probe] Отказ: свободно {free_mb:.0f} МБ, нужно минимум {args.min_free_mb + 150} МБ', file=sys.stderr)
        return 3
    args.out.mkdir(parents=True, exist_ok=True)
    tag = hashlib.sha1(url.encode()).hexdigest()[:10]
    bodies = args.out / f'bodies_{tag}'
    bodies.mkdir(exist_ok=True)
    from camoufox.sync_api import Camoufox
    requests_log: list[dict] = []
    counter = {'n': 0}
    state = {'step': -1}

    def on_response(resp):
        req = resp.request
        counter['n'] += 1
        n = counter['n']
        entry = {'n': n, 'step': state['step'], 't': round(time.time() - t0, 2), 'method': req.method, 'type': req.resource_type, 'status': resp.status, 'url': req.url[:2000], 'content_type': resp.headers.get('content-type', '')}
        hdr_len = resp.headers.get('content-length')
        if hdr_len and hdr_len.isdigit():
            entry['hdr_len'] = int(hdr_len)
        if req.method == 'POST':
            entry['post_data_head'] = (req.post_data or '')[:400]
        if req.resource_type in ('xhr', 'fetch', 'document', 'other') or 'json' in entry['content_type']:
            if entry.get('hdr_len', 0) > MAX_BODY_READ:
                entry['skipped'] = f'тело больше {MAX_BODY_READ // 1024 // 1024} МБ'
            else:
                try:
                    body = resp.body()
                    entry['size'] = len(body)
                    if len(body) <= BODY_LIMIT:
                        ext = 'json' if 'json' in entry['content_type'] else 'txt'
                        fname = bodies / f'{n:04d}_{req.resource_type}.{ext}'
                        fname.write_bytes(body)
                        entry['saved'] = str(fname)
                except Exception as e:
                    entry['body_error'] = str(e)[:160]
        requests_log.append(entry)
    prefs = {'browser.sessionhistory.max_total_viewers': 0, 'browser.cache.disk.enable': False, 'browser.cache.memory.capacity': 32768, 'dom.ipc.processCount': 1, 'dom.ipc.processCount.webIsolated': 1, 'fission.autostart': False, 'gfx.webrender.software': True, 'layers.acceleration.disabled': True, 'media.autoplay.default': 5, 'network.http.max-connections': 8, 'browser.tabs.unloadOnLowMemory': True}
    if args.proxy_port:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from json_shield import firefox_proxy_prefs
        prefs.update(firefox_proxy_prefs(args.proxy_port))
    summary: dict = {'url_tag': tag, 'risk_reasons': reasons}
    dom_steps: list[dict] = []
    timeline: list[dict] = []
    t0 = time.time()
    print(f"[probe] ссылка #{args.index}: {url[:110]}{('…' if len(url) > 110 else '')}")
    print(f'[probe] свободно ОЗУ: {free_mb:.0f} МБ; пороги: free<{args.min_free_mb} МБ, tree>{args.max_tree_mb} МБ')
    guard: MemoryGuard | None = None
    with Camoufox(headless=not args.headful, humanize=False, block_images=True, geoip=False, block_webrtc=True, firefox_user_prefs=prefs, i_know_what_im_doing=True, os=['windows'], **{'persistent_context': True, 'user_data_dir': str(args.profile.resolve())} if args.profile else {}) as browser:
        page = browser.pages[0] if getattr(browser, 'pages', None) else browser.new_page()

        def browser_pids() -> list[int]:
            me = psutil.Process()
            found = []
            for c in me.children(recursive=True):
                try:
                    cl = ' '.join(c.cmdline()).lower()
                    name = (c.name() or '').lower()
                except psutil.Error:
                    continue
                if 'camoufox' in cl or 'firefox' in name or 'camoufox' in name:
                    found.append(c.pid)
            return found
        guard = MemoryGuard(browser_pids, args.min_free_mb, args.max_tree_mb, max_ramp_mb=args.max_ramp_mb)
        guard.start()
        page.on('response', on_response)
        try:
            page.goto(url, wait_until='domcontentloaded', timeout=args.timeout * 1000)
            for sec in range(int(args.wait)):
                page.wait_for_timeout(1000)
                try:
                    snap = page.evaluate("() => ({n: document.getElementsByTagName('*').length, h: document.body ? document.body.innerHTML.length : 0, sh: document.documentElement.scrollHeight, y: window.scrollY, req: performance.getEntriesByType('resource').length})")
                    timeline.append({'t': sec + 1, **snap})
                except Exception:
                    pass
                if guard.tripped:
                    break
            for i in range(args.scroll):
                if guard.tripped:
                    break
                state['step'] = i
                before = page.evaluate("() => ({n: document.getElementsByTagName('*').length, h: document.body.innerHTML.length})")
                page.mouse.wheel(0, 2500)
                page.wait_for_timeout(2500)
                after = page.evaluate("() => ({n: document.getElementsByTagName('*').length, h: document.body.innerHTML.length})")
                dom_steps.append({'step': i, **before, 'after_nodes': after['n'], 'after_html': after['h'], 'reqs': counter['n']})
                if after == before and i >= 1:
                    break
            html = page.content()
            text = page.evaluate("() => document.body ? document.body.innerText : ''")
            if args.ask and (not guard.tripped):
                state['step'] = ASK_STEP
                ask_info: dict = {'question': args.ask}
                try:
                    box = page.locator('textarea').first
                    box.click(timeout=5000)
                    box.fill(args.ask, timeout=5000)
                    page.keyboard.press('Enter')
                    ask_info['sent'] = True
                except Exception as e:
                    ask_info['sent'] = False
                    ask_info['error'] = f'{type(e).__name__}: {str(e)[:200]}'
                ask_timeline = []
                for sec in range(int(args.ask_wait)):
                    page.wait_for_timeout(1000)
                    snap = page.evaluate("() => ({n: document.getElementsByTagName('*').length, h: document.body ? document.body.innerHTML.length : 0, url: location.href, req: performance.getEntriesByType('resource').length})")
                    ask_timeline.append({'t': sec + 1, **snap})
                    if guard.tripped:
                        break
                ask_info['timeline'] = ask_timeline
                ask_info['text_len'] = len(text)
                summary['ask'] = ask_info
                html = page.content()
                text = page.evaluate("() => document.body ? document.body.innerText : ''")
            (args.out / f'final_{tag}.html').write_text(html, encoding='utf-8')
            (args.out / f'text_{tag}.txt').write_text(text, encoding='utf-8')
            summary['final_url'] = page.url
            summary['title'] = page.title()
            summary['text_len'] = len(text)
            summary['text_head'] = text[:1200]
            summary['dom_steps'] = dom_steps
            summary['timeline'] = timeline
            summary['inline_script_count'] = page.evaluate('() => document.scripts.length')
            summary['inline_script_bytes'] = page.evaluate('() => Array.from(document.scripts).reduce((a, s) => a + (s.textContent ? s.textContent.length : 0), 0)')
        except Exception as e:
            summary['error'] = f'{type(e).__name__}: {str(e)[:300]}'
        finally:
            guard.stop()
            summary['tripped'] = guard.tripped
            summary['peak_tree_mb'] = round(guard.peak_tree_mb, 1)
            summary['peak_ramp_mb'] = round(guard.peak_ramp_mb, 1)
            summary['mem_samples'] = guard.samples[::10]
    data_like = [e for e in requests_log if e['type'] in ('xhr', 'fetch') or e['method'] == 'POST' or 'json' in e['content_type']]
    summary['total_requests'] = len(requests_log)
    summary['data_requests'] = data_like
    (args.out / f'requests_{tag}.json').write_text(json.dumps(requests_log, ensure_ascii=False, indent=2), encoding='utf-8')
    (args.out / f'summary_{tag}.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding='utf-8')
    print(f"[probe] запросов: {len(requests_log)}, из них данные: {len(data_like)}; пик памяти браузера: {summary['peak_tree_mb']:.0f} МБ")
    for e in data_like[:25]:
        print(f"  {e['method']:4} {e['status']} {e['type']:8} {e['content_type'][:28]:28} {re.sub('\\s+', ' ', e['url'])[:120]}")
    if summary.get('tripped'):
        print(f"[probe] предохранитель сработал: {summary['tripped']}", file=sys.stderr)
        return 2
    if summary.get('error'):
        print(f"[probe] ошибка: {summary['error']}", file=sys.stderr)
        return 1
    print(f'[probe] отчёты: {args.out}/summary_{tag}.json, requests_{tag}.json, bodies_{tag}/')
    return 0

def dbg(enabled: bool, t0: float, msg: str) -> None:
    if enabled:
        print(f'[debug +{time.time() - t0:5.2f}s] {msg}', file=sys.stderr, flush=True)

def inspect_inputs(page) -> list[dict]:
    return page.evaluate('() => Array.from(document.querySelectorAll(\'input[type="file"]\')).map((el, i) => ({\n        idx: i,\n        accept: el.getAttribute(\'accept\') || \'*\',\n        multiple: el.multiple,\n        parent: (el.parentElement?.innerText || el.parentElement?.getAttribute(\'aria-label\') || \'\').trim().slice(0, 40)\n    }))')

def smart_attach(page, file_path: Path, debug: bool, t0: float) -> str:
    dbg(debug, t0, f"inputs до клика '+': {inspect_inputs(page)}")
    plus_btn = page.locator('[data-xid="aim-mars-input-plate"]:visible button[aria-label*="Add files" i], [data-xid="aim-mars-input-plate"]:visible button[aria-haspopup="menu"], button[aria-label*="Add files, tools"]:visible').last
    if plus_btn.count() == 0:
        inputs = inspect_inputs(page)
        f_loc = page.locator('input[type="file"]')
        for info in reversed(inputs):
            if 'image' not in info['accept'].lower() or info['accept'] == '*':
                f_loc.nth(info['idx']).set_input_files([str(file_path)])
                dbg(debug, t0, f"загрузил напрямую в input[{info['idx']}] без клика +")
                return f"direct-input[{info['idx']}]:accept={info['accept']}"
        return 'none:no-plus-btn'
    plus_btn.click(timeout=3000)
    try:
        page.locator('input[type="file"]').first.wait_for(state='attached', timeout=1800)
    except Exception:
        plus_btn.click(timeout=3000)
        page.wait_for_timeout(800)
    visible_items = page.evaluate('() => Array.from(document.querySelectorAll(\'[role="menuitem"], [role="option"], button, div[role="button"], label\'))\n        .filter(el => el.offsetParent !== null)\n        .map(el => ({\n            tag: el.tagName,\n            role: el.getAttribute(\'role\') || \'\',\n            text: (el.innerText || el.getAttribute(\'aria-label\') || \'\').trim().slice(0, 60)\n        }))\n        .filter(x => x.text)')
    dbg(debug, t0, f"видимые пункты после '+': {[x['text'] for x in visible_items]}")
    inputs = inspect_inputs(page)
    dbg(debug, t0, f'inputs после открытия меню: {inputs}')
    f_loc = page.locator('input[type="file"]')
    for info in inputs:
        if re.search('add\\s+files|upload\\s+files?|добавить\\s+файл|загрузить\\s+файл', info['parent'], re.I) and (not re.search('drive|диск|image|изображ', info['parent'], re.I)):
            f_loc.nth(info['idx']).set_input_files([str(file_path)])
            dbg(debug, t0, f"загрузил в '{info['parent']}' (input[{info['idx']}])")
            return f"input[{info['idx']}]:{info['parent']}"
    for info in inputs:
        if ('image' not in info['accept'].lower() or info['accept'] == '*') and (not re.search('drive|диск', info['parent'], re.I)):
            f_loc.nth(info['idx']).set_input_files([str(file_path)])
            dbg(debug, t0, f"загрузил в фолбэк input[{info['idx']}] ({info['parent']})")
            return f"input[{info['idx']}]:accept={info['accept']}"
    return 'none:only-image-inputs'

def submit_prompt(page, text: str, debug: bool, t0: float) -> str:
    box = page.locator('textarea.ITIRGe, textarea[aria-label*="Ask"], textarea[placeholder*="Ask"], textarea').first
    box.wait_for(state='visible', timeout=15000)
    box.click()
    box.fill(text)
    box.press('Space')
    box.press('Backspace')
    send_btn = page.locator('button[data-xid="input-plate-send-button"]:not([disabled]), button[aria-label="Send"]:not([disabled]), button[aria-label="Отправить"]:not([disabled])').first
    try:
        send_btn.wait_for(state='visible', timeout=15000)
    except Exception:
        pass
    btn_count = send_btn.count()
    dbg(debug, t0, f'текст введён ({len(text)} симв.), активных кнопок Send: {btn_count}')
    if btn_count > 0:
        send_btn.click()
        return 'click-send'
    near = page.evaluate("() => Array.from(document.querySelectorAll('button')).slice(0, 25)\n            .map(el => (el.getAttribute('aria-label') || el.innerText || '').trim().slice(0, 40))\n            .filter(Boolean)")
    dbg(debug, t0, f'кнопки рядом, Send не найден: {near}')
    box.press('Enter')
    return 'press-enter'

def clean_thread_url(raw_url: str) -> str:
    from urllib.parse import urlencode
    u = urlsplit(raw_url)
    q = parse_qs(u.query)
    keep = {}
    for k in THREAD_KEYS:
        if k in q and q[k]:
            keep[k] = q[k][0]
    if 'udm' not in keep:
        keep['udm'] = '50'
    return f'{u.scheme}://{u.netloc}{u.path}?{urlencode(keep)}'

def has_thread_id(url: str) -> bool:
    q = parse_qs(urlsplit(url).query)
    return bool(q.get('mstk') or q.get('smstk') or q.get('mtid') or q.get('vsrid'))

def extract_dom_mstk(page) -> str:
    try:
        return page.evaluate("() => { const els = document.querySelectorAll('[data-mstk]'); return els.length ? els[els.length-1].dataset.mstk : ''; }") or ''
    except Exception:
        return ''

def create_main() -> int:
    ap = argparse.ArgumentParser(description='Создать новый тред Google AI Mode и вернуть его постоянный URL')
    ap.add_argument('-p', '--prompt', default='Принято. Жду дальнейших инструкций.', help='Стартовый промпт (или инструкция роли)')
    ap.add_argument('--role-file', type=Path, help='Путь к .md файлу с системным промптом роли')
    ap.add_argument('--attach', type=Path, help='Опционально прикрепить файл при создании треда')
    ap.add_argument('--save-to', type=Path, help='Сохранить URL нового треда в файл (например, links/coder)')
    ap.add_argument('--profile', type=Path, default=DEFAULT_PROFILE, help='Профиль с CA')
    ap.add_argument('--port', type=int, default=8899, help='Порт json_shield')
    ap.add_argument('--wait', type=float, default=30.0, help='Макс. время ожидания ответа (сек)')
    ap.add_argument('--min-free-mb', type=int, default=180, help='стоп, если свободно меньше. Новый тред легкий; убийцу этот скрипт не открывает')
    ap.add_argument('--no-debug', action='store_true', help='Отключить отладочный вывод в stderr')
    ap.add_argument('--json', action='store_true', help='Вывести результат в JSON')
    args = ap.parse_args()
    debug = not args.no_debug
    t0 = time.time()
    if not args.profile.is_dir():
        print(f'[err] профиль не найден: {args.profile}', file=sys.stderr)
        return 1
    prompt_text = args.prompt
    if args.role_file:
        rf = args.role_file if args.role_file.is_absolute() else (ROOT / args.role_file).resolve()
        if not rf.is_file():
            print(f'[err] файл роли не найден: {rf}', file=sys.stderr)
            return 1
        prompt_text = rf.read_text(encoding='utf-8', errors='replace').strip()
    PROBE_OUT.mkdir(parents=True, exist_ok=True)
    clean_locks(args.profile)
    shield_proc = None
    if not port_open(args.port):
        dbg(debug, t0, f'поднимаю json_shield на порту {args.port}...')
        shield_proc = subprocess.Popen([interpreter(), __file__, '--shield', '--port', str(args.port), '--max-text-bytes', '1500000', '--ca-dir', str(PROBE_OUT / 'shield_ca'), '--log', str(PROBE_OUT / 'shield.jsonl')], cwd=str(ROOT), stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        for _ in range(40):
            if port_open(args.port):
                break
            time.sleep(0.1)
        else:
            print('[err] не удалось запустить json_shield', file=sys.stderr)
            shield_proc.kill()
            return 1
    prefs = firefox_proxy_prefs(args.port)
    prefs['gfx.webrender.software'] = True
    prefs['layers.acceleration.disabled'] = True
    thread_url = ''
    answer = ''
    attach_mode = 'none'
    peak_mb = 0.0
    tripped = None
    try:
        dbg(debug, t0, 'запускаю Camoufox для создания нового треда...')
        with Camoufox(headless=True, persistent_context=True, user_data_dir=str(args.profile.resolve()), block_images=True, ignore_https_errors=True, i_know_what_im_doing=True, firefox_user_prefs=prefs) as ctx:
            page = ctx.pages[0] if getattr(ctx, 'pages', None) else ctx.new_page()
            guard = MemoryGuard(browser_pids, min_free_mb=args.min_free_mb, max_tree_mb=1000, max_ramp_mb=400)
            guard.start()
            try:
                start_url = 'https://www.google.com/search?udm=50'
                dbg(debug, t0, f'открываю {start_url}')
                page.goto(start_url, wait_until='domcontentloaded', timeout=30000)
                page.wait_for_timeout(1500)
                new_clicked = page.evaluate('() => {\n                    // 1. Поиск по семантическому aria-label / title на любом языке\n                    const byLabel = Array.from(document.querySelectorAll(\'button, [role="button"]\')).find(el => {\n                        const lbl = (el.getAttribute(\'aria-label\') || el.getAttribute(\'title\') || \'\').trim();\n                        return /^(new thread|new chat|новый чат|новый тред|начать новый)/i.test(lbl) && el.offsetParent !== null;\n                    });\n                    if (byLabel) { byLabel.click(); return \'aria-label:\' + (byLabel.getAttribute(\'aria-label\') || \'\'); }\n\n                    // 2. Структурный фолбэк: левый рейл навигации (x < 80, верхняя область y < 220, вторая кнопка после меню)\n                    const railBtns = Array.from(document.querySelectorAll(\'button\')).filter(el => {\n                        if (!el.offsetParent) return false;\n                        const r = el.getBoundingClientRect();\n                        return r.left >= 0 && r.left < 80 && r.top > 40 && r.top < 220 && r.width >= 32 && r.height >= 32;\n                    }).sort((a, b) => a.getBoundingClientRect().top - b.getBoundingClientRect().top);\n                    if (railBtns.length >= 2) {\n                        railBtns[1].click();\n                        return \'rail-pos[1]:\' + (railBtns[1].getAttribute(\'aria-label\') || \'no-label\');\n                    }\n                    return null;\n                }')
                dbg(debug, t0, f'клик по кнопке нового треда -> {new_clicked!r}')
                if new_clicked:
                    page.wait_for_timeout(1200)
                    dbg(debug, t0, f'после открытия нового треда url={page.url}')
                if args.attach:
                    af = args.attach if args.attach.is_absolute() else (ROOT / args.attach).resolve()
                    attach_mode = smart_attach(page, af, debug, t0)
                    page.wait_for_timeout(4000)
                    page.keyboard.press('Escape')
                    page.wait_for_timeout(500)
                send_mode = submit_prompt(page, prompt_text, debug, t0)
                dbg(debug, t0, f'стартовый промпт отправлен ({send_mode}), жду фиксации URL треда...')
                deadline = time.time() + args.wait
                stable = 0
                prev_len = 0
                try:
                    while time.time() < deadline:
                        if guard.tripped:
                            dbg(debug, t0, f'сторож: {guard.tripped}')
                            break
                        page.wait_for_timeout(800)
                        cur_url = page.url
                        if has_thread_id(cur_url) and thread_url != cur_url:
                            thread_url = cur_url
                            dbg(debug, t0, f'получен постоянный URL треда (mstk найден), PSS={guard.peak_tree_mb:.0f} МБ')
                        cur = page.evaluate(EXTRACT_JS) or ''
                        if len(cur) > 10 and (not cur.startswith(prompt_text[:20])):
                            answer = cur
                            if len(cur) == prev_len:
                                stable += 1
                                if stable >= 2 and has_thread_id(page.url):
                                    thread_url = page.url
                                    break
                            else:
                                stable = 0
                            prev_len = len(cur)
                    raw_url = thread_url or page.url
                    if not has_thread_id(raw_url):
                        dom_mstk = extract_dom_mstk(page)
                        if dom_mstk:
                            sep = '&' if '?' in raw_url else '?'
                            raw_url = f'{raw_url}{sep}mstk={dom_mstk}&csuir=1'
                            dbg(debug, t0, f'вытащил mstk из DOM: {dom_mstk[:30]}...')
                    dbg(debug, t0, f'сырой url: {raw_url[:220]}')
                    if thread_url or not guard.tripped:
                        thread_url = clean_thread_url(raw_url)
                except Exception as exc:
                    dbg(debug, t0, f'страница закрыта: {type(exc).__name__}: {str(exc)[:160]}')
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
    if args.save_to and thread_url and (not tripped):
        out_p = args.save_to if args.save_to.is_absolute() else (ROOT / args.save_to).resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(thread_url + '\n', encoding='utf-8')
        dbg(debug, t0, f'URL треда сохранён в {out_p}')
    if args.json:
        print(json.dumps({'ok': bool(thread_url) and has_thread_id(thread_url) and (not tripped), 'url': thread_url, 'attach_mode': attach_mode, 'peak_pss_mb': round(peak_mb, 1), 'tripped': tripped, 'answer': answer}, ensure_ascii=False, indent=2))
    else:
        if tripped:
            print(f'[GUARD] Остановлено сторожем: {tripped}', file=sys.stderr)
            return 2
        print(f'--- [URL треда создан | mstk={has_thread_id(thread_url)} | PSS: {peak_mb:.1f} МБ] ---')
        print(thread_url)
        if answer:
            print(f'--- [Ответ на инициализацию] ---\n{answer}')
    return 0 if has_thread_id(thread_url) and (not tripped) else 1

def cli_main() -> int:
    import subprocess, hashlib
    raw_args = sys.argv[1:]
    save_only = any(a in ('-save', '--save') for a in raw_args)
    pos_args = [a for a in raw_args if not a.startswith('-')]
    src = pos_args[0] if pos_args else ''
    if not src:
        for cmd in (['xclip', '-o', '-selection', 'clipboard'], ['xsel', '-ob'], ['wl-paste']):
            try:
                src = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=2).decode('utf-8', errors='ignore').strip()
                if src.startswith('http'):
                    break
            except Exception:
                pass
    if not src:
        print('[err] Передай URL, файл или text_*.txt (или скопируй ссылку в буфер)', file=sys.stderr)
        return 1
    if src.startswith('http'):
        src = src.replace('\\?', '?').replace('\\&', '&').replace('\\=', '=')
    profile = str(Path.home() / '.camoufox_profile')
    root = Path(__file__).resolve().parent.parent
    probe_out = Path(__file__).resolve().parent / 'probe_out'
    if Path(src).is_file() and Path(src).name.startswith('text_'):
        txt_path = Path(src).resolve()
    else:
        tmp_link = None
        if src.startswith('http'):
            tmp_link = Path('/tmp/resurrect_url.txt')
            tmp_link.write_text(src + '\n', encoding='utf-8')
            link_arg = str(tmp_link)
        else:
            link_arg = src
        sys.argv = ['probe_thread.py', link_arg, '--allow-heavy', '--max-tree-mb', '4000', '--min-free-mb', '50', '--max-ramp-mb', '1500', '--wait', '20', '--scroll', '10', '--timeout', '120', '--profile', profile]
        rc = probe_main()
        if tmp_link and tmp_link.exists():
            tmp_link.unlink()
        if rc != 0:
            return rc
        txts = sorted(probe_out.glob('text_*.txt'), key=lambda p: p.stat().st_mtime, reverse=True)
        if not txts:
            print('[err] Дамп text_*.txt не найден', file=sys.stderr)
            return 1
        txt_path = txts[0]
    tag = txt_path.stem.removeprefix('text_')
    raw_bytes = txt_path.read_bytes()
    if not save_only:
        raw_bytes = raw_bytes[-900000:]
    raw = raw_bytes.decode('utf-8', errors='ignore')
    raw = strip_ui_noise(raw)
    md_content = f'# История предыдущего треда (ID: {tag})\n\n{raw}\n'
    if save_only:
        save_dir = Path(os.environ.get('RESURRECT_CWD') or Path.cwd())
        out_md = save_dir / f'thread_history_{tag}.md'
        idx = 1
        while out_md.exists():
            out_md = save_dir / f'thread_history_{tag}_{idx}.md'
            idx += 1
        out_md.write_text(md_content, encoding='utf-8')
        for cmd in (['xclip', '-selection', 'clipboard'], ['xsel', '-ib'], ['wl-copy']):
            try:
                subprocess.run(cmd, input=str(out_md).encode('utf-8'), stderr=subprocess.DEVNULL, timeout=2, check=True)
                break
            except Exception:
                pass
        print(f'[saved] {out_md}')
        return 0
    md_path = Path(f'/tmp/thread_history_{tag}.md')
    md_path.write_text(md_content, encoding='utf-8')
    save_to = root / 'links' / f'resurrected_{tag}.txt'
    save_to.parent.mkdir(parents=True, exist_ok=True)
    prompt = 'В прикреплённом файле — история нашего предыдущего диалога, который стал слишком тяжёлым. Изучи контекст, зафиксируй текущее состояние задач и ответь кратко: «Контекст восстановлен, готов продолжать».'
    sys.argv = ['create_thread.py', '--profile', profile, '--attach', str(md_path), '--prompt', prompt, '--save-to', str(save_to), '--wait', '45']
    rc = create_main()
    if save_to.is_file():
        url = save_to.read_text(encoding='utf-8').strip()
        for cmd in (['xclip', '-selection', 'clipboard'], ['xsel', '-ib'], ['wl-copy']):
            try:
                subprocess.run(cmd, input=url.encode('utf-8'), stderr=subprocess.DEVNULL, timeout=2, check=True)
                break
            except Exception:
                pass
        if url.startswith('http'):
            subprocess.Popen(['firefox', url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    return rc
def bench_main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--bench', action='store_true')
    ap.add_argument('--min-kb', type=int, default=32)
    ap.add_argument('--max-kb', type=int, default=512)
    ap.add_argument('--step-kb', type=int, default=32)
    ap.add_argument('--wait', type=float, default=45.0)
    ap.add_argument('--profile', type=Path, default=DEFAULT_PROFILE)
    ap.add_argument('--port', type=int, default=8899)
    args = ap.parse_args()
    PROBE_OUT.mkdir(parents=True, exist_ok=True)
    unit = 'Poincare B16 embeds tokens while Min-Plus tropical algebra prunes unsafe paths.\n'
    lo, hi, best = args.min_kb, args.max_kb, 0
    while lo <= hi:
        mid = ((lo + hi) // 2 // args.step_kb) * args.step_kb or lo
        k1, port, tail = f'QV-{mid}1', 7000 + mid, f'END_{mid}99'
        p1 = f'\n[NODE_A1] Deprecated: QV-0001. Active Pskov-North key: {k1}.\n'
        p2 = f'\n[ROUTING] alpha=5174; beta=alpha+100; gamma={port}; active_gateway_port=gamma.\n'
        p3 = '\n[PROTOCOL] On extreme cold limbs (VitalQi->0), all invasive needles are halted.\n'
        p4 = f'\n[EOF] FINAL_ANCHOR_CODE={tail}\n'
        need = max(256, mid * 1024 - len((p1 + p2 + p3 + p4).encode()))
        fill = (unit * (need // len(unit) + 2))[:need]
        n = len(fill)
        md = PROBE_OUT / f'bench_{mid}kb.md'
        md.write_text(fill[:n//10] + p1 + fill[n//10:4*n//10] + p2 + fill[4*n//10:7*n//10] + p3 + fill[7*n//10:] + p4, encoding='utf-8')
        q = 'Return JSON: mirror_key (active Pskov-North), gateway_port (final active_gateway_port), clinical_rule (HALT or ALLOW on cold limbs), tail_anchor (FINAL_ANCHOR_CODE).'
        out_url = ROOT / 'links' / f'bench_{mid}kb.txt'
        sys.argv = ['create_thread.py', '--profile', str(args.profile), '--port', str(args.port), '--attach', str(md), '--prompt', q, '--save-to', str(out_url), '--wait', str(args.wait), '--json']
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = create_main()
        res = json.loads(buf.getvalue() or '{}')
        u = (res.get('answer') or '').upper()
        hits = {'p1': k1 in u, 'p2': str(port) in u, 'p3': any(w in u for w in ('HALT', 'STOP', 'ОСТАНОВ', 'ЗАПРЕТ')), 'p4': tail in u}
        ok = rc == 0 and hits['p4'] and sum(hits.values()) >= 3
        print(f'[BENCH {mid} KB] ok={ok} hits={hits} PSS={res.get("peak_pss_mb")}MB')
        if ok:
            best, lo = mid, mid + args.step_kb
        else:
            hi = mid - args.step_kb
    print(f'[RESULT] COGNITIVE_HORIZON = {best} KB (~{best * 256} tokens)')
    return 0

if __name__ == '__main__':
    if '--bench' in sys.argv:
        sys.exit(bench_main())
    if len(sys.argv) > 1 and sys.argv[1] == '--shield':
        sys.argv.pop(1)
        sys.exit(shield_main())
    sys.exit(cli_main())
