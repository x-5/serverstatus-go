"""Pure-stdlib mock HTTP/HTTPS report server, HTTPS reverse proxy, HTTP/CONNECT & SOCKS5 proxies, and TCP fixtures."""

from __future__ import annotations

import base64
import http.client
import http.server
import select
import socket
import socketserver
import ssl
import struct
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional, Sequence

from .config import format_host_port
from .json_schema import validate_http_json_request
from .proto_wire import validate_http_protobuf_request


class PortReservation:
    """Binds a TCP port without listen(), guaranteeing immediate ECONNREFUSED and zero port-steal race."""

    def __init__(self, host: str = "127.0.0.1") -> None:
        self.host = host
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self._sock = socket.socket(family, socket.SOCK_STREAM)
        # Intentionally DO NOT set SO_REUSEADDR: on Linux, a non-listening TCP_CLOSE socket
        # with SO_REUSEADDR=1 allows another SO_REUSEADDR socket to bind the same port.
        # Without SO_REUSEADDR, the kernel blocks both plain and SO_REUSEADDR steals while
        # held, and closing a non-listening socket immediately frees the port on release().
        self._sock.bind((host, 0))
        self.port: int = self._sock.getsockname()[1]
        self._released = False

    def release(self) -> None:
        if not self._released:
            self._released = True
            try:
                self._sock.close()
            except OSError:
                pass

    def __enter__(self) -> "PortReservation":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.release()


def alloc_closed_port(host: str = "127.0.0.1") -> int:
    """Allocate a local ephemeral port and immediately close it so TCP connect yields ECONNREFUSED."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.bind((host, 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def _read_http_body(handler: http.server.BaseHTTPRequestHandler) -> bytes:
    """Read HTTP/1.1 request body supporting both Content-Length and Transfer-Encoding: chunked."""
    te = (handler.headers.get("Transfer-Encoding") or "").lower()
    if "chunked" in te:
        chunks = bytearray()
        while True:
            line = handler.rfile.readline()
            if not line:
                break
            size_str = line.split(b";", 1)[0].strip()
            if not size_str:
                continue
            chunk_len = int(size_str, 16)
            if chunk_len == 0:
                # Consume trailing headers + final CRLF
                while True:
                    trailer = handler.rfile.readline()
                    if not trailer or trailer in (b"\r\n", b"\n"):
                        break
                break
            data = handler.rfile.read(chunk_len)
            chunks.extend(data)
            # Consume CRLF after chunk
            handler.rfile.read(2)
        return bytes(chunks)

    cl = handler.headers.get("Content-Length")
    if cl:
        return handler.rfile.read(int(cl))
    return b""


def _parse_basic_auth(auth_header: Optional[str]) -> tuple[Optional[str], Optional[str]]:
    if not auth_header:
        return None, None
    parts = auth_header.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "basic":
        return None, None
    try:
        decoded = base64.b64decode(parts[1].strip()).decode("utf-8")
    except Exception:
        return None, None
    if ":" not in decoded:
        return None, None
    user, pwd = decoded.split(":", 1)
    return user, pwd


def _relay_bidirectional(sock_a: socket.socket, sock_b: socket.socket, idle_timeout: float = 15.0) -> None:
    """Bidirectional TCP byte relay using select.select until EOF or idle timeout."""
    sockets = [sock_a, sock_b]
    try:
        while True:
            readable, _, exceptional = select.select(sockets, [], sockets, idle_timeout)
            if exceptional or not readable:
                break
            for s in readable:
                other = sock_b if s is sock_a else sock_a
                try:
                    data = s.recv(65536)
                except OSError:
                    return
                if not data:
                    return
                try:
                    other.sendall(data)
                except OSError:
                    return
    except (OSError, ValueError):
        pass


class _DualStackThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls,
        *,
        ssl_context: Optional[ssl.SSLContext] = None,
    ) -> None:
        host = server_address[0]
        self.address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self._ssl_context = ssl_context
        super().__init__(server_address, handler_cls)

    def finish_request(self, request, client_address) -> None:
        if self._ssl_context is not None:
            request.settimeout(5.0)
            try:
                tls_conn = self._ssl_context.wrap_socket(request, server_side=True)
            except (ssl.SSLError, OSError):
                try:
                    request.close()
                except OSError:
                    pass
                return
            tls_conn.settimeout(None)
            try:
                self.RequestHandlerClass(tls_conn, client_address, self)
            finally:
                try:
                    tls_conn.close()
                except OSError:
                    pass
        else:
            self.RequestHandlerClass(request, client_address, self)

    def handle_error(self, request, client_address) -> None:
        # Suppress noisy tracebacks on expected negative TLS handshake / abrupt client shutdowns
        pass


@dataclass
class CapturedHTTPRequest:
    """Single HTTP POST /report captured by MockHTTPReportServer."""

    method: str
    path: str
    headers: dict[str, str]
    body: bytes
    timestamp: float
    basic_user: Optional[str]
    basic_pass: Optional[str]
    ssr_auth: Optional[str]
    content_type: str
    content_encoding: str
    decoded_json: Optional[dict[str, Any]] = None
    decoded_proto: Optional[dict[str, Any]] = None
    proto_tags: set[int] = field(default_factory=set)
    validation_error: Optional[str] = None
    response_status: int = 200


def require_valid_json(req: CapturedHTTPRequest, *, context: str = "") -> dict[str, Any]:
    """Assert HTTP report passed strict JSON validation and return decoded_json dict."""
    prefix = f"{context}: " if context else ""
    assert req.validation_error is None, f"{prefix}{req.validation_error}"
    assert req.decoded_json is not None, (
        f"{prefix}Expected decoded_json dict (Content-Type={req.content_type!r}, body_len={len(req.body)})"
    )
    return req.decoded_json


def require_valid_proto(req: CapturedHTTPRequest, *, context: str = "") -> dict[str, Any]:
    """Assert HTTP report passed strict Protobuf validation and return decoded_proto dict."""
    prefix = f"{context}: " if context else ""
    assert req.validation_error is None, f"{prefix}{req.validation_error}"
    assert req.decoded_proto is not None, (
        f"{prefix}Expected decoded_proto dict (Content-Type={req.content_type!r}, body_len={len(req.body)})"
    )
    return req.decoded_proto


class MockHTTPReportServer:
    """Ephemeral HTTP/HTTPS mock receiver for POST /report with wire validation and fault injection."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        ssl_context: Optional[ssl.SSLContext] = None,
        status_code: int = 200,
        status_sequence: Optional[Sequence[int]] = None,
        expected_single_auth: Optional[Mapping[str, str]] = None,
        expected_group_auth: Optional[Mapping[str, str]] = None,
        delay_s: float = 0.0,
        auto_validate: bool = True,
    ) -> None:
        self.host = host
        self._req_port = port
        self._ssl_context = ssl_context
        self.status_code = status_code
        self._status_seq = list(status_sequence) if status_sequence else []
        self._seq_idx = 0
        self.expected_single_auth = dict(expected_single_auth) if expected_single_auth else None
        self.expected_group_auth = dict(expected_group_auth) if expected_group_auth else None
        self.delay_s = delay_s
        self.auto_validate = auto_validate

        self._cond = threading.Condition()
        self._requests: list[CapturedHTTPRequest] = []
        self._server: Optional[_DualStackThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.port: int = 0

    @property
    def scheme(self) -> str:
        return "https" if self._ssl_context is not None else "http"

    @property
    def base_url(self) -> str:
        return f"{self.scheme}://{format_host_port(self.host, self.port)}"

    @property
    def report_url(self) -> str:
        return f"{self.base_url}/report"

    def _next_status(self) -> int:
        if self._status_seq:
            idx = min(self._seq_idx, len(self._status_seq) - 1)
            self._seq_idx += 1
            return self._status_seq[idx]
        return self.status_code

    def _check_auth(self, user: Optional[str], pwd: Optional[str], ssr_auth: Optional[str]) -> bool:
        if self.expected_single_auth is None and self.expected_group_auth is None:
            return True
        if user is None or pwd is None:
            return False
        if (ssr_auth or "").strip() == "group":
            return bool(self.expected_group_auth and self.expected_group_auth.get(user) == pwd)
        return bool(self.expected_single_auth and self.expected_single_auth.get(user) == pwd)

    def start(self) -> "MockHTTPReportServer":
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args) -> None:
                pass

            def _handle_any(self) -> None:
                if parent.delay_s > 0:
                    time.sleep(parent.delay_s)
                body = _read_http_body(self)
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                user, pwd = _parse_basic_auth(hdrs.get("authorization"))
                ssr_auth = hdrs.get("ssr-auth")
                ct = hdrs.get("content-type", "")
                ce = hdrs.get("content-encoding", "")

                decoded_json = None
                decoded_proto = None
                proto_tags: set[int] = set()
                val_err: Optional[str] = None

                if parent.auto_validate and self.command == "POST":
                    if not body:
                        val_err = "Empty HTTP POST /report request body"
                    elif ct.lower().startswith("application/json"):
                        try:
                            decoded_json = validate_http_json_request(hdrs, body)
                        except AssertionError as exc:
                            val_err = str(exc)
                    elif ct.lower().startswith("application/octet-stream"):
                        try:
                            decoded_proto, proto_tags = validate_http_protobuf_request(hdrs, body)
                        except AssertionError as exc:
                            val_err = str(exc)
                    else:
                        val_err = f"Unsupported Content-Type for POST /report: {ct!r}"

                with parent._cond:
                    if not parent._check_auth(user, pwd, ssr_auth):
                        resp_status = 401
                    else:
                        resp_status = parent._next_status()
                    rec = CapturedHTTPRequest(
                        method=self.command,
                        path=self.path,
                        headers=hdrs,
                        body=body,
                        timestamp=time.monotonic(),
                        basic_user=user,
                        basic_pass=pwd,
                        ssr_auth=ssr_auth,
                        content_type=ct,
                        content_encoding=ce,
                        decoded_json=decoded_json,
                        decoded_proto=decoded_proto,
                        proto_tags=proto_tags,
                        validation_error=val_err,
                        response_status=resp_status,
                    )
                    parent._requests.append(rec)
                    parent._cond.notify_all()

                self.send_response(resp_status)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()

            do_POST = _handle_any
            do_GET = _handle_any
            do_PUT = _handle_any
            do_HEAD = _handle_any

        self._server = _DualStackThreadingHTTPServer(
            (self.host, self._req_port),
            Handler,
            ssl_context=self._ssl_context,
        )
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def get_requests(self) -> list[CapturedHTTPRequest]:
        with self._cond:
            return list(self._requests)

    def clear_requests(self) -> None:
        with self._cond:
            self._requests.clear()

    def wait_for_requests(self, min_count: int = 1, timeout: float = 12.0) -> list[CapturedHTTPRequest]:
        deadline = time.monotonic() + timeout
        with self._cond:
            while len(self._requests) < min_count:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise AssertionError(
                        f"Timed out after {timeout:.1f}s waiting for {min_count} HTTP request(s) "
                        f"on {self.report_url}; received {len(self._requests)}"
                    )
                self._cond.wait(timeout=min(remaining, 0.2))
            return list(self._requests)

    def __enter__(self) -> "MockHTTPReportServer":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()


class MockHTTPSReverseProxy:
    """TLS-terminating HTTPS reverse proxy forwarding requests verbatim to a local HTTP upstream."""

    def __init__(
        self,
        upstream_host: str,
        upstream_port: int,
        ssl_context: ssl.SSLContext,
        *,
        host: str = "127.0.0.1",
    ) -> None:
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self._ssl_context = ssl_context
        self.host = host
        self.port: int = 0
        self._lock = threading.Lock()
        self._forwarded: list[tuple[str, str, int, int]] = []
        self._server: Optional[_DualStackThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def base_url(self) -> str:
        return f"https://{format_host_port(self.host, self.port)}"

    @property
    def report_url(self) -> str:
        return f"{self.base_url}/report"

    @property
    def forwarded_count(self) -> int:
        with self._lock:
            return len(self._forwarded)

    @property
    def forwarded_requests(self) -> list[tuple[str, str, int, int]]:
        with self._lock:
            return list(self._forwarded)

    def start(self) -> "MockHTTPSReverseProxy":
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args) -> None:
                pass

            def _forward(self) -> None:
                body = _read_http_body(self)
                fwd_headers: dict[str, str] = {}
                for k, v in self.headers.items():
                    kl = k.lower()
                    if kl in ("host", "connection", "content-length", "transfer-encoding"):
                        continue
                    fwd_headers[k] = v
                fwd_headers["Content-Length"] = str(len(body))

                with parent._lock:
                    entry_idx = len(parent._forwarded)
                    parent._forwarded.append((self.command, self.path, 0, len(body)))

                conn = http.client.HTTPConnection(
                    parent.upstream_host,
                    parent.upstream_port,
                    timeout=10,
                )
                try:
                    conn.request(self.command, self.path, body=body, headers=fwd_headers)
                    resp = conn.getresponse()
                    resp_body = resp.read()
                    status = resp.status
                    resp_headers = resp.getheaders()
                except (OSError, http.client.HTTPException) as exc:
                    with parent._lock:
                        if entry_idx < len(parent._forwarded):
                            parent._forwarded[entry_idx] = (self.command, self.path, 502, len(body))
                    self.send_error(502, "Bad Gateway", f"Upstream forward failed: {exc}")
                    return
                finally:
                    conn.close()

                with parent._lock:
                    if entry_idx < len(parent._forwarded):
                        parent._forwarded[entry_idx] = (self.command, self.path, status, len(body))

                self.send_response(status)
                upstream_cl: Optional[str] = None
                for k, v in resp_headers:
                    kl = k.lower()
                    if kl == "content-length":
                        if upstream_cl is None:
                            upstream_cl = v
                        continue
                    if kl in ("transfer-encoding", "connection"):
                        continue
                    self.send_header(k, v)
                if self.command == "HEAD":
                    if upstream_cl is not None:
                        self.send_header("Content-Length", upstream_cl)
                else:
                    self.send_header("Content-Length", str(len(resp_body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if resp_body and self.command != "HEAD":
                    self.wfile.write(resp_body)

            do_POST = _forward
            do_GET = _forward
            do_PUT = _forward
            do_HEAD = _forward

        self._server = _DualStackThreadingHTTPServer(
            (self.host, 0),
            Handler,
            ssl_context=self._ssl_context,
        )
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> "MockHTTPSReverseProxy":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()


def _split_host_port(authority: str, default_port: int) -> tuple[str, int]:
    authority = authority.strip()
    if authority.startswith("["):
        end_bracket = authority.find("]")
        if end_bracket == -1:
            raise ValueError(f"Invalid IPv6 authority: {authority!r}")
        host = authority[1:end_bracket]
        rest = authority[end_bracket + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise ValueError(f"Invalid IPv6 authority: {authority!r}")
            port = int(rest[1:])
        else:
            port = default_port
    elif ":" in authority:
        host, p = authority.rsplit(":", 1)
        port = int(p)
    else:
        host, port = authority, default_port
    if not host or not (1 <= port <= 65535):
        raise ValueError(f"Invalid authority host/port: {authority!r}")
    return host, port


class MockHTTPForwardProxy:
    """Pure-stdlib HTTP/1.1 forward proxy + HTTPS CONNECT tunnel with exact request counters."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        host_rewrite: Optional[Mapping[str, str]] = None,
    ) -> None:
        self.host = host
        self.host_rewrite = dict(host_rewrite) if host_rewrite else {}
        self.port: int = 0
        self._lock = threading.Lock()
        self.http_requests: list[tuple[str, str, int]] = []
        self.connect_tunnels: list[tuple[str, int]] = []
        self._server: Optional[_DualStackThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def proxy_url(self) -> str:
        return f"http://{format_host_port(self.host, self.port)}"

    @property
    def forward_count(self) -> int:
        with self._lock:
            return len(self.http_requests)

    @property
    def connect_count(self) -> int:
        with self._lock:
            return len(self.connect_tunnels)

    @property
    def total_requests(self) -> int:
        with self._lock:
            return len(self.http_requests) + len(self.connect_tunnels)

    def start(self) -> "MockHTTPForwardProxy":
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args) -> None:
                pass

            def do_CONNECT(self) -> None:
                try:
                    target_host, target_port = _split_host_port(self.path, 443)
                except ValueError as exc:
                    self.send_error(400, "Bad Request", f"Invalid CONNECT authority: {exc}")
                    return
                dial_host = parent.host_rewrite.get(target_host, target_host)
                try:
                    upstream = socket.create_connection((dial_host, target_port), timeout=10.0)
                except OSError as exc:
                    self.send_error(502, "Bad Gateway", f"CONNECT failed: {exc}")
                    return
                with parent._lock:
                    parent.connect_tunnels.append((target_host, target_port))
                try:
                    self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    self.wfile.flush()
                    self.close_connection = True
                    _relay_bidirectional(self.connection, upstream)
                finally:
                    try:
                        upstream.close()
                    except OSError:
                        pass

            def _handle_http_forward(self) -> None:
                try:
                    parsed = urllib.parse.urlsplit(self.path)
                    target_host = parsed.hostname
                    target_port = parsed.port or (443 if parsed.scheme == "https" else 80)
                except ValueError as exc:
                    self.send_error(400, "Bad Request", f"Invalid proxy URI: {exc}")
                    return
                if not target_host:
                    self.send_error(400, "Bad Request", "Expected absolute URI for HTTP proxy request")
                    return
                dial_host = parent.host_rewrite.get(target_host, target_host)
                rel_path = parsed.path or "/"
                if parsed.query:
                    rel_path += "?" + parsed.query

                body = _read_http_body(self)
                fwd_headers: dict[str, str] = {}
                for k, v in self.headers.items():
                    kl = k.lower()
                    if kl in ("proxy-connection", "connection", "content-length", "transfer-encoding"):
                        continue
                    fwd_headers[k] = v
                fwd_headers["Content-Length"] = str(len(body))

                with parent._lock:
                    entry_idx = len(parent.http_requests)
                    parent.http_requests.append((self.command, self.path, 0))

                conn = http.client.HTTPConnection(dial_host, target_port, timeout=10)
                try:
                    conn.request(self.command, rel_path, body=body, headers=fwd_headers)
                    resp = conn.getresponse()
                    resp_body = resp.read()
                    status = resp.status
                    resp_headers = resp.getheaders()
                except (OSError, http.client.HTTPException) as exc:
                    with parent._lock:
                        if entry_idx < len(parent.http_requests):
                            parent.http_requests[entry_idx] = (self.command, self.path, 502)
                    self.send_error(502, "Bad Gateway", f"Upstream forward failed: {exc}")
                    return
                finally:
                    conn.close()

                with parent._lock:
                    if entry_idx < len(parent.http_requests):
                        parent.http_requests[entry_idx] = (self.command, self.path, status)

                self.send_response(status)
                upstream_cl: Optional[str] = None
                for k, v in resp_headers:
                    kl = k.lower()
                    if kl == "content-length":
                        if upstream_cl is None:
                            upstream_cl = v
                        continue
                    if kl in ("transfer-encoding", "connection"):
                        continue
                    self.send_header(k, v)
                if self.command == "HEAD":
                    if upstream_cl is not None:
                        self.send_header("Content-Length", upstream_cl)
                else:
                    self.send_header("Content-Length", str(len(resp_body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if resp_body and self.command != "HEAD":
                    self.wfile.write(resp_body)

            do_GET = _handle_http_forward
            do_POST = _handle_http_forward
            do_PUT = _handle_http_forward
            do_HEAD = _handle_http_forward

        self._server = _DualStackThreadingHTTPServer((self.host, 0), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> "MockHTTPForwardProxy":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("Unexpected EOF on socket")
        buf.extend(chunk)
    return bytes(buf)


class _DualStackTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, server_address: tuple[str, int], handler_cls) -> None:
        self.address_family = socket.AF_INET6 if ":" in server_address[0] else socket.AF_INET
        super().__init__(server_address, handler_cls)

    def handle_error(self, request, client_address) -> None:
        pass


class MockSOCKS5Proxy:
    """Pure-stdlib RFC 1928 + RFC 1929 SOCKS5 proxy supporting no-auth and username/password auth."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        username: Optional[str] = None,
        password: Optional[str] = None,
        host_rewrite: Optional[Mapping[str, str]] = None,
    ) -> None:
        self.host = host
        self.username = username
        self.password = password
        self.host_rewrite = dict(host_rewrite) if host_rewrite else {}
        self.port: int = 0
        self._lock = threading.Lock()
        self.proxied_targets: list[tuple[str, int]] = []
        self._server: Optional[_DualStackTCPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def proxy_url(self) -> str:
        if self.username is not None and self.password is not None:
            u = urllib.parse.quote(self.username, safe="")
            p = urllib.parse.quote(self.password, safe="")
            return f"socks5://{u}:{p}@{format_host_port(self.host, self.port)}"
        return f"socks5://{format_host_port(self.host, self.port)}"

    @property
    def connect_count(self) -> int:
        with self._lock:
            return len(self.proxied_targets)

    def start(self) -> "MockSOCKS5Proxy":
        parent = self
        require_auth = parent.username is not None

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                sock: socket.socket = self.request
                sock.settimeout(10.0)
                try:
                    ver, nmethods = struct.unpack("!BB", _recv_exact(sock, 2))
                    if ver != 5:
                        return
                    methods = _recv_exact(sock, nmethods)
                    if require_auth:
                        if 0x02 not in methods:
                            sock.sendall(b"\x05\xff")
                            return
                        sock.sendall(b"\x05\x02")
                        # RFC 1929 subnegotiation
                        aver, ulen = struct.unpack("!BB", _recv_exact(sock, 2))
                        uname = _recv_exact(sock, ulen).decode("utf-8", errors="replace")
                        plen = _recv_exact(sock, 1)[0]
                        passwd = _recv_exact(sock, plen).decode("utf-8", errors="replace")
                        if aver != 1 or uname != parent.username or passwd != parent.password:
                            sock.sendall(b"\x01\x01")
                            return
                        sock.sendall(b"\x01\x00")
                    else:
                        if 0x00 not in methods:
                            sock.sendall(b"\x05\xff")
                            return
                        sock.sendall(b"\x05\x00")

                    # Request header: VER CMD RSV ATYP
                    ver, cmd, _rsv, atyp = struct.unpack("!BBBB", _recv_exact(sock, 4))
                    if ver != 5 or cmd != 1:
                        sock.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                        return
                    if atyp == 1:
                        target_host = socket.inet_ntop(socket.AF_INET, _recv_exact(sock, 4))
                    elif atyp == 3:
                        dlen = _recv_exact(sock, 1)[0]
                        target_host = _recv_exact(sock, dlen).decode("utf-8")
                    elif atyp == 4:
                        target_host = socket.inet_ntop(socket.AF_INET6, _recv_exact(sock, 16))
                    else:
                        sock.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                        return
                    target_port = struct.unpack("!H", _recv_exact(sock, 2))[0]

                    dial_host = parent.host_rewrite.get(target_host, target_host)
                    try:
                        upstream = socket.create_connection((dial_host, target_port), timeout=10.0)
                    except OSError:
                        sock.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                        return

                    with parent._lock:
                        parent.proxied_targets.append((target_host, target_port))
                    try:
                        sock.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                        sock.settimeout(None)
                        upstream.settimeout(None)
                        _relay_bidirectional(sock, upstream)
                    finally:
                        try:
                            upstream.close()
                        except OSError:
                            pass
                except (EOFError, OSError):
                    return

        self._server = _DualStackTCPServer((self.host, 0), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> "MockSOCKS5Proxy":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()


class MockTCPTarget:
    """Lightweight TCP accept-and-close target for TCPing (--cu/--ct/--cm) and online probe tests."""

    def __init__(self, *, host: str = "127.0.0.1") -> None:
        self.host = host
        self.port: int = 0
        self._lock = threading.Lock()
        self._connect_count = 0
        self._server: Optional[_DualStackTCPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def addr(self) -> str:
        return format_host_port(self.host, self.port)

    @property
    def connect_count(self) -> int:
        with self._lock:
            return self._connect_count

    def start(self) -> "MockTCPTarget":
        parent = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                with parent._lock:
                    parent._connect_count += 1

        self._server = _DualStackTCPServer((self.host, 0), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> "MockTCPTarget":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()
