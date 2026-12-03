"""Tier 5 Opaque-Box Adversarial E2E Verification Suite for stat_client_go.

Runs independently via `run_e2e.py --tier 5` (never alters Tiers 1-4 counts under `--tier all`).
100% pure Python 3 stdlib, strictly opaque-box, offline deterministic, zero silent skips.
"""

from __future__ import annotations

import concurrent.futures
import http.server
import json
import os
import re
import select
import signal
import socket
import ssl
import stat
import subprocess
import tempfile
import threading
import time
import unicodedata
import urllib.parse
from typing import Callable, Optional

from e2e_tests.lib.busybox_shim import TemporarySysIdGuard
from e2e_tests.lib.config import (
    E2EConfig,
    detect_ipv6_loopback,
    discover_non_loopback_ip,
    format_host_port,
)
from e2e_tests.lib.elf_audit import audit_shell_script
from e2e_tests.lib.json_schema import (
    validate_ip_info_json,
    validate_server_stats_entry,
)
from e2e_tests.lib.mock_h2_grpc import MockH2GRPCServer
from e2e_tests.lib.mock_servers import (
    MockHTTPReportServer,
    require_valid_json,
    require_valid_proto,
)
from e2e_tests.lib.process import (
    ManagedProcess,
    run_cli,
    stop_and_assert_clean,
    wait_until,
)
from e2e_tests.lib.registry import TestCase
from e2e_tests.lib.stat_server import StatServerFixture
from e2e_tests.lib.tls_certs import generate_cert_bundle

TIER5_TESTS: list[TestCase] = []
_TIER5_SEEN: set[str] = set()


def register_tier5(
    test_id: str,
    feature: str,
    name: str,
    description: str = "",
) -> Callable[[Callable[[E2EConfig], None]], Callable[[E2EConfig], None]]:
    """Register an opaque-box Tier 5 adversarial E2E test without altering Tiers 1-4 registry."""
    if test_id in _TIER5_SEEN:
        raise ValueError(f"Duplicate Tier 5 test_id: {test_id!r}")

    def decorator(fn: Callable[[E2EConfig], None]) -> Callable[[E2EConfig], None]:
        _TIER5_SEEN.add(test_id)
        doc_lines = (fn.__doc__ or "").strip().splitlines()
        desc = description or (doc_lines[0] if doc_lines else "")
        TIER5_TESTS.append(
            TestCase(
                test_id=test_id,
                tier=5,
                feature=feature,
                name=name,
                description=desc,
                fn=fn,
            )
        )
        return fn

    return decorator


def select_tier5_tests(filter_pattern: Optional[str] = None) -> list[TestCase]:
    """Return Tier 5 tests filtered by optional case-insensitive regex or substring."""
    selected = list(TIER5_TESTS)
    if filter_pattern:
        try:
            rx = re.compile(filter_pattern, re.IGNORECASE)
        except re.error:
            rx = re.compile(re.escape(filter_pattern), re.IGNORECASE)
        selected = [
            tc
            for tc in selected
            if rx.search(tc.test_id)
            or rx.search(tc.feature)
            or rx.search(tc.name)
            or rx.search(tc.description)
        ]
    return selected


# ---------------------------------------------------------------------------
# Local Pure-Stdlib Adversarial Mock Fixtures (Strictly Offline & Ephemeral)
# ---------------------------------------------------------------------------


class _ThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        addr: tuple[str, int],
        handler_cls,
        *,
        ssl_context: Optional[ssl.SSLContext] = None,
    ) -> None:
        self._ssl_context = ssl_context
        super().__init__(addr, handler_cls)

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
        pass


class _RedirectFixture:
    """Minimal local HTTP/HTTPS server issuing deterministic 3xx redirects to a target URL."""

    def __init__(
        self,
        *,
        status_code: int,
        location: str,
        ssl_context: Optional[ssl.SSLContext] = None,
    ) -> None:
        self.status_code = status_code
        self.location = location
        self.ssl_context = ssl_context
        self._lock = threading.Lock()
        self.hits = 0
        self._srv: Optional[_ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.port = 0

    def start(self) -> "_RedirectFixture":
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args) -> None:
                pass

            def do_POST(self) -> None:
                cl = int(self.headers.get("Content-Length") or 0)
                if cl > 0:
                    _ = self.rfile.read(cl)
                with parent._lock:
                    parent.hits += 1
                body = b"redirecting"
                self.send_response(parent.status_code)
                self.send_header("Location", parent.location)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._srv = _ThreadingHTTPServer(("127.0.0.1", 0), Handler, ssl_context=self.ssl_context)
        self.port = self._srv.server_address[1]
        self._thread = threading.Thread(target=self._srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()
        return self

    @property
    def report_url(self) -> str:
        scheme = "https" if self.ssl_context is not None else "http"
        return f"{scheme}://127.0.0.1:{self.port}/report"

    def hit_count(self) -> int:
        with self._lock:
            return self.hits

    def stop(self) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
            self._srv = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> "_RedirectFixture":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()


class _SinkHTTPServer:
    """Plaintext HTTP sink recording any unexpected requests (e.g. forbidden redirect target)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.requests: list[dict] = []
        self._srv: Optional[_ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.port = 0

    def start(self) -> "_SinkHTTPServer":
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args) -> None:
                pass

            def _record(self) -> None:
                cl = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(cl) if cl > 0 else b""
                with parent._lock:
                    parent.requests.append(
                        {
                            "method": self.command,
                            "path": self.path,
                            "auth": self.headers.get("Authorization", ""),
                            "ssr_auth": self.headers.get("ssr-auth", ""),
                            "body_len": len(body),
                        }
                    )
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            do_GET = _record
            do_POST = _record

        self._srv = _ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._srv.server_address[1]
        self._thread = threading.Thread(target=self._srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()
        return self

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def snapshot(self) -> list[dict]:
        with self._lock:
            return list(self.requests)

    def stop(self) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
            self._srv = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> "_SinkHTTPServer":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()


class _OfflineGeoIPProxy:
    """Local HTTP forward proxy serving deterministic offline ip-api.com responses (zero internet)."""

    def __init__(self, payload: dict) -> None:
        self.payload = payload
        self.fail_mode = False
        self._lock = threading.Lock()
        self.geoip_gets = 0
        self.other_requests = 0
        self._srv: Optional[_ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.port = 0

    def start(self) -> "_OfflineGeoIPProxy":
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args) -> None:
                pass

            def do_GET(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                host = (parsed.hostname or "").lower()
                if host == "ip-api.com" and parsed.path.startswith("/json"):
                    with parent._lock:
                        parent.geoip_gets += 1
                        fail = parent.fail_mode
                    if fail:
                        body = b"upstream failure"
                        self.send_response(500)
                        self.send_header("Content-Type", "text/plain")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    body = json.dumps(parent.payload).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                with parent._lock:
                    parent.other_requests += 1
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_POST(self) -> None:
                cl = int(self.headers.get("Content-Length") or 0)
                if cl > 0:
                    _ = self.rfile.read(cl)
                with parent._lock:
                    parent.other_requests += 1
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self._srv = _ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._srv.server_address[1]
        self._thread = threading.Thread(target=self._srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()
        return self

    @property
    def proxy_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def reset_counts(self) -> None:
        with self._lock:
            self.geoip_gets = 0
            self.other_requests = 0

    def counts(self) -> tuple[int, int]:
        with self._lock:
            return self.geoip_gets, self.other_requests

    def stop(self) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
            self._srv = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> "_OfflineGeoIPProxy":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()


# ---------------------------------------------------------------------------
# Tier 5 Adversarial E2E Test Cases (T5-01 .. T5-08)
# ---------------------------------------------------------------------------


@register_tier5(
    "T5-01",
    feature="FA6",
    name="Flash-corrupted --sys-id-file heals on HTTP PB & gRPC + --sys-info strips ANSI/control chars",
)
def test_t5_01_corrupt_sys_id_healing_and_ansi_stripping(cfg: E2EConfig) -> None:
    """Verify non-UTF-8, all-NUL, and oversized sys-id files self-heal and register online on real stat_server."""
    router_bin = cfg.require_router()
    srv_bin = cfg.require_stat_server()

    with TemporarySysIdGuard(), tempfile.TemporaryDirectory(prefix="ssr_t5_01_") as tmp:
        with StatServerFixture(
            srv_bin,
            hosts_group=[{"gid": "g_heal", "password": "gp1"}],
        ) as srv:
            # 1. Non-UTF-8 flash corruption over HTTP Protobuf -> heals to 32-hex MD5 & registers online
            id_nonutf8 = os.path.join(tmp, "sys_id_nonutf8")
            with open(id_nonutf8, "wb") as fh:
                fh.write(b"\x00\xff\xfe\x80flashcorrupt\x81\x82")

            with ManagedProcess(
                [
                    router_bin,
                    "-a", srv.http_report_url,
                    "-g", "g_heal", "-p", "gp1",
                    "--alias", "heal-http",
                    "--sys-id-file", id_nonutf8,
                    "--interval", "1",
                    "--disable-ping", "--disable-extra",
                    "-o", "1",
                ],
                cwd=tmp,
            ) as proc:
                entry = srv.wait_for_host(
                    lambda s: s.get("gid") == "g_heal" and s.get("alias") == "heal-http" and s.get("online4") is True,
                    timeout=12.0,
                    desc="healed HTTP Protobuf group node",
                )
                stop_and_assert_clean(proc)

            with open(id_nonutf8, "rb") as fh:
                healed_http = fh.read().decode("utf-8")
            assert re.fullmatch(r"[0-9a-f]{32}", healed_http), f"Expected healed 32-hex MD5, got {healed_http!r}"
            assert entry["name"] == healed_http, f"Server registered {entry['name']!r} != healed {healed_http!r}"

            # 2. All-NUL NOR flash corruption over gRPC -> heals to 32-hex MD5 & registers online
            id_nul = os.path.join(tmp, "sys_id_nul")
            with open(id_nul, "wb") as fh:
                fh.write(b"\x00" * 32)

            with ManagedProcess(
                [
                    router_bin,
                    "-a", srv.grpc_url,
                    "-g", "g_heal", "-p", "gp1",
                    "--alias", "heal-grpc",
                    "--sys-id-file", id_nul,
                    "--interval", "1",
                    "--disable-ping", "--disable-extra",
                    "-o", "1",
                ],
                cwd=tmp,
            ) as proc:
                entry_g = srv.wait_for_host(
                    lambda s: s.get("gid") == "g_heal" and s.get("alias") == "heal-grpc" and s.get("online4") is True,
                    timeout=12.0,
                    desc="healed gRPC group node",
                )
                stop_and_assert_clean(proc)

            with open(id_nul, "rb") as fh:
                healed_grpc = fh.read().decode("utf-8")
            assert re.fullmatch(r"[0-9a-f]{32}", healed_grpc), f"Expected healed 32-hex MD5, got {healed_grpc!r}"
            assert entry_g["name"] == healed_grpc

            # 3. Oversized (>4 KiB) sys-id file + ANSI/BEL control chars in --sys-info
            id_big = os.path.join(tmp, "sys_id_big")
            with open(id_big, "wb") as fh:
                fh.write(b"A" * 65536)

            res = run_cli(
                [
                    router_bin,
                    "--sys-info",
                    "--sys-id-file", id_big,
                    "-u", "router\x07\x1b[31mred",
                ],
                cwd=tmp,
                timeout=10.0,
            )
            res.assert_no_panic()
            assert res.returncode == 0, f"--sys-info failed: {res.combined}"
            assert len(res.stdout) < 8192, f"Oversized sys-id caused stdout amplification: {len(res.stdout)} bytes"
            for ch in res.stdout:
                if ch != "\n" and unicodedata.category(ch) == "Cc":
                    raise AssertionError(f"--sys-info leaked control char U+{ord(ch):04X} in:\n{res.stdout!r}")
            with open(id_big, "rb") as fh:
                healed_big = fh.read().decode("utf-8")
            assert re.fullmatch(r"[0-9a-f]{32}", healed_big), f"Oversized file not healed: {healed_big!r}"

            # 4. FIFO (writable dir + read-only 0555 dir) and /dev/null --sys-id-file must return fast
            #    with rc=0, valid 32-hex sys_id, persistence warning on stderr, and FIFO intact.
            fifo_w = os.path.join(tmp, "sysid_writable.fifo")
            os.mkfifo(fifo_w, 0o644)
            ro_dir = os.path.join(tmp, "ro_fifo_dir")
            os.makedirs(ro_dir, exist_ok=True)
            fifo_ro = os.path.join(ro_dir, "sysid_ro.fifo")
            os.mkfifo(fifo_ro, 0o644)
            os.chmod(ro_dir, 0o555)
            try:
                for label, nonreg_path in (
                    ("fifo_writable", fifo_w),
                    ("fifo_readonly", fifo_ro),
                    ("dev_null", "/dev/null"),
                ):
                    r_nr = run_cli(
                        [router_bin, "--sys-info", "--sys-id-file", nonreg_path],
                        cwd=tmp,
                        timeout=5.0,
                    )
                    r_nr.assert_no_panic()
                    assert r_nr.returncode == 0, f"--sys-info on {label} failed: {r_nr.combined}"
                    assert re.search(r"\|\s*Sys ID\s*\|\s*[0-9a-f]{32}\s*\|", r_nr.stdout), (
                        f"Expected valid 32-hex Sys ID on {label}, got:\n{r_nr.stdout}"
                    )
                    assert "failed to persist sys_id" in r_nr.stderr, (
                        f"Expected persistence warning on stderr for {label}, got:\n{r_nr.stderr!r}"
                    )
                assert stat.S_ISFIFO(os.lstat(fifo_w).st_mode), "Writable-dir FIFO was altered or replaced"
                assert stat.S_ISFIFO(os.lstat(fifo_ro).st_mode), "RO-dir FIFO was altered or replaced"
            finally:
                os.chmod(ro_dir, 0o755)


@register_tier5(
    "T5-02",
    feature="FA3",
    name="Non-UTF-8 --alias and --location bytes succeed on HTTP Protobuf & gRPC against real stat_server",
)
def test_t5_02_non_utf8_cli_fields_http_protobuf_and_grpc(cfg: E2EConfig) -> None:
    """Verify non-UTF-8 bytes in --alias/--location are sanitized for Proto3 so real stat_server accepts them."""
    router_bin = cfg.require_router()
    general_bin = cfg.require_general()
    srv_bin = cfg.require_stat_server()

    # PEP 383 surrogateescape encodes exact raw bytes b"\xff\xfe" into Linux execve argv.
    bad_alias_http = os.fsdecode(b"alias-http-\xff\xfe")
    bad_alias_grpc = os.fsdecode(b"alias-grpc-\xff\xfe")
    bad_loc = os.fsdecode(b"loc-\x80\xff")

    with TemporarySysIdGuard(), tempfile.TemporaryDirectory(prefix="ssr_t5_02_") as tmp:
        with StatServerFixture(
            srv_bin,
            hosts_group=[{"gid": "g_utf8", "password": "gp1"}],
        ) as srv:
            # Phase A: HTTP Protobuf
            id_http = os.path.join(tmp, "id_http")
            with ManagedProcess(
                [
                    router_bin,
                    "-a", srv.http_report_url,
                    "-g", "g_utf8", "-p", "gp1",
                    "-u", "u_http_utf8",
                    "--alias", bad_alias_http,
                    "--location", bad_loc,
                    "--sys-id-file", id_http,
                    "--interval", "1",
                    "--disable-ping", "--disable-extra",
                    "-o", "1",
                ],
                cwd=tmp,
            ) as proc:
                entry = srv.wait_for_host(
                    lambda s: s.get("name") == "u_http_utf8" and s.get("online4") is True,
                    timeout=12.0,
                    desc="HTTP Protobuf host with non-UTF-8 --alias/--location",
                )
                stop_and_assert_clean(proc)
            assert "\ufffd" in entry["alias"], f"Expected U+FFFD replacement in HTTP alias, got {entry['alias']!r}"
            assert "\ufffd" in entry["location"], f"Expected U+FFFD replacement in HTTP location, got {entry['location']!r}"

            # Phase B: gRPC h2c
            id_grpc = os.path.join(tmp, "id_grpc")
            with ManagedProcess(
                [
                    general_bin,
                    "-a", srv.grpc_url,
                    "-g", "g_utf8", "-p", "gp1",
                    "-u", "u_grpc_utf8",
                    "--alias", bad_alias_grpc,
                    "--location", bad_loc,
                    "--sys-id-file", id_grpc,
                    "--interval", "1",
                    "--disable-ping", "--disable-extra",
                    "-o", "1",
                ],
                cwd=tmp,
            ) as proc:
                entry_g = srv.wait_for_host(
                    lambda s: s.get("name") == "u_grpc_utf8" and s.get("online4") is True,
                    timeout=12.0,
                    desc="gRPC host with non-UTF-8 --alias/--location",
                )
                stop_and_assert_clean(proc)
            assert "\ufffd" in entry_g["alias"], f"Expected U+FFFD replacement in gRPC alias, got {entry_g['alias']!r}"
            assert "\ufffd" in entry_g["location"], f"Expected U+FFFD replacement in gRPC location, got {entry_g['location']!r}"


@register_tier5(
    "T5-03",
    feature="FA5",
    name="HTTP 307 HTTPS->HTTP downgrade & 302 captive portal redirects rejected with zero leaks",
)
def test_t5_03_http_redirect_downgrade_and_captive_portal_rejected(cfg: E2EConfig) -> None:
    """Verify compiled Router & General binaries refuse 307 HTTPS->HTTP downgrade and 302 captive portal."""
    router_bin = cfg.require_router()
    general_bin = cfg.require_general()
    openssl_bin = cfg.require_openssl()

    with TemporarySysIdGuard(), tempfile.TemporaryDirectory(prefix="ssr_t5_03_") as tmp:
        with generate_cert_bundle(openssl_bin=openssl_bin) as certs, _SinkHTTPServer() as sink:
            # Phase A: Router Edition vs HTTPS 307 -> plaintext HTTP downgrade on same host
            with _RedirectFixture(
                status_code=307,
                location=f"{sink.base_url}/steal",
                ssl_context=certs.make_server_ssl_context(mtls=False),
            ) as redir_307:
                with ManagedProcess(
                    [
                        router_bin,
                        "-a", redir_307.report_url,
                        "--ca-cert", certs.ca_cert,
                        "-u", "h1", "-p", "TOPSECRET_307_PASS",
                        "--interval", "1",
                        "--disable-ping", "--disable-extra",
                        "--sys-id-file", os.path.join(tmp, "id_307"),
                        "-o", "1",
                    ],
                    cwd=tmp,
                ) as proc:
                    wait_until(
                        lambda: redir_307.hit_count() >= 1,
                        timeout=8.0,
                        desc="307 HTTPS redirector receiving report attempt",
                    )
                    time.sleep(0.4)
                    assert proc.is_running(), f"Router client exited on 307: {proc.combined_output}"
                    stop_and_assert_clean(proc)
                    assert "307" in proc.stderr_text, f"Expected 307 error logged to stderr, got: {proc.stderr_text!r}"

            assert len(sink.snapshot()) == 0, f"HTTPS->HTTP 307 leaked request to plaintext sink: {sink.snapshot()}"

            # Phase B: General Edition vs HTTP 302 captive portal (must NOT silently drop metrics)
            with _RedirectFixture(
                status_code=302,
                location=f"{sink.base_url}/portal-login",
            ) as redir_302:
                with ManagedProcess(
                    [
                        general_bin,
                        "-a", redir_302.report_url,
                        "--json",
                        "-u", "h1", "-p", "TOPSECRET_302_PASS",
                        "--interval", "1",
                        "--disable-ping", "--disable-extra",
                        "--sys-id-file", os.path.join(tmp, "id_302"),
                        "-o", "1",
                    ],
                    cwd=tmp,
                ) as proc:
                    wait_until(
                        lambda: redir_302.hit_count() >= 1,
                        timeout=8.0,
                        desc="302 captive portal redirector receiving report attempt",
                    )
                    time.sleep(0.4)
                    assert proc.is_running(), f"General client exited on 302: {proc.combined_output}"
                    stop_and_assert_clean(proc)
                    assert "302" in proc.stderr_text, f"Expected 302 error logged to stderr, got: {proc.stderr_text!r}"

            assert len(sink.snapshot()) == 0, f"302 captive portal was followed: {sink.snapshot()}"


@register_tier5(
    "T5-04",
    feature="FA8",
    name="Explicit -o 2 on IPv4 (HTTP & gRPC) and -o 1 on IPv6 [::1] preserved across >=3 reports",
)
def test_t5_04_online_override_preserved_across_multiple_reports(cfg: E2EConfig) -> None:
    """Verify MarkConnectedIP never overrides explicit -o 1 or -o 2 across consecutive reports."""
    router_bin = cfg.require_router()
    general_bin = cfg.require_general()

    with TemporarySysIdGuard(), tempfile.TemporaryDirectory(prefix="ssr_t5_04_") as tmp:
        # 1. -o 2 on IPv4 HTTP JSON (Router Edition)
        with MockHTTPReportServer(host="127.0.0.1") as srv_http:
            with ManagedProcess(
                [
                    router_bin,
                    "-a", srv_http.report_url,
                    "--json",
                    "-u", "h1", "-p", "p1",
                    "-o", "2",
                    "--interval", "1",
                    "--disable-ping", "--disable-extra",
                    "--sys-id-file", os.path.join(tmp, "id_v4_http"),
                ],
                cwd=tmp,
            ) as proc:
                reqs = srv_http.wait_for_requests(min_count=3, timeout=12.0)
                stop_and_assert_clean(proc)
            assert len(reqs) >= 3
            for idx, r in enumerate(reqs[:3], 1):
                obj = require_valid_json(r, context=f"HTTP -o 2 report #{idx}")
                assert obj["online4"] is False and obj["online6"] is True, (
                    f"HTTP -o 2 report #{idx} mutated: online4={obj['online4']} online6={obj['online6']}"
                )

        # 2. -o 2 on IPv4 gRPC h2c (General Edition)
        with MockH2GRPCServer(host="127.0.0.1") as srv_grpc:
            with ManagedProcess(
                [
                    general_bin,
                    "-a", srv_grpc.grpc_url,
                    "-u", "h1", "-p", "p1",
                    "-o", "2",
                    "--interval", "1",
                    "--disable-ping", "--disable-extra",
                    "--sys-id-file", os.path.join(tmp, "id_v4_grpc"),
                ],
                cwd=tmp,
            ) as proc:
                greqs = srv_grpc.wait_for_requests(min_count=3, timeout=12.0)
                stop_and_assert_clean(proc)
            assert len(greqs) >= 3
            for idx, r in enumerate(greqs[:3], 1):
                assert r.validation_error is None and r.decoded_proto is not None, r.validation_error
                o4 = r.decoded_proto.get("online4", False)
                o6 = r.decoded_proto.get("online6", False)
                assert o4 is False and o6 is True, f"gRPC -o 2 report #{idx} mutated: online4={o4} online6={o6}"

        # 3. -o 1 on IPv6 [::1] HTTP Protobuf (Router Edition)
        assert detect_ipv6_loopback(), "IPv6 loopback [::1] required to verify -o 1 over IPv6"
        with MockHTTPReportServer(host="::1") as srv_v6:
            with ManagedProcess(
                [
                    router_bin,
                    "-a", srv_v6.report_url,
                    "-u", "h1", "-p", "p1",
                    "-o", "1",
                    "--interval", "1",
                    "--disable-ping", "--disable-extra",
                    "--sys-id-file", os.path.join(tmp, "id_v6_http"),
                ],
                cwd=tmp,
            ) as proc:
                v6_reqs = srv_v6.wait_for_requests(min_count=3, timeout=12.0)
                stop_and_assert_clean(proc)
            assert len(v6_reqs) >= 3
            for idx, r in enumerate(v6_reqs[:3], 1):
                dec = require_valid_proto(r, context=f"IPv6 -o 1 report #{idx}")
                o4 = dec.get("online4", False)
                o6 = dec.get("online6", False)
                assert o4 is True and o6 is False, f"IPv6 -o 1 report #{idx} mutated: online4={o4} online6={o6}"


@register_tier5(
    "T5-05",
    feature="FA5",
    name="--mtls strictly pins server CA to <tls-dir>/ca.pem and rejects rogue SSL_CERT_FILE CA",
)
def test_t5_05_mtls_pins_ca_and_rejects_rogue_system_ca(cfg: E2EConfig) -> None:
    """Verify both General & Router --mtls reject a rogue grpcs:// server trusted only via SSL_CERT_FILE."""
    general_bin = cfg.require_general()
    router_bin = cfg.require_router()
    openssl_bin = cfg.require_openssl()

    with TemporarySysIdGuard(), tempfile.TemporaryDirectory(prefix="ssr_t5_05_") as tmp:
        empty_cert_dir = os.path.join(tmp, "empty_certs")
        os.makedirs(empty_cert_dir, exist_ok=True)

        with generate_cert_bundle(openssl_bin=openssl_bin) as certs:
            # Rogue HTTP/2 gRPC server signed by certs.untrusted_ca_cert (NOT certs.ca_cert)
            rogue_ssl = certs.make_server_ssl_context(
                mtls=False,
                alpn_protocols=("h2",),
                untrusted=True,
            )
            with MockH2GRPCServer(host="127.0.0.1", ssl_context=rogue_ssl) as rogue_grpc:
                for label, binary in (("general", general_bin), ("router", router_bin)):
                    env = os.environ.copy()
                    env["SSL_CERT_FILE"] = certs.untrusted_ca_cert
                    env["SSL_CERT_DIR"] = empty_cert_dir

                    with ManagedProcess(
                        [
                            binary,
                            "-a", rogue_grpc.grpc_url,
                            "--mtls", "--tls-dir", certs.tls_dir,
                            "-u", "h1", "-p", "MTLS_PIN_SECRET",
                            "--interval", "1",
                            "--disable-ping", "--disable-extra",
                            "--sys-id-file", os.path.join(tmp, f"id_{label}"),
                            "-o", "1",
                        ],
                        env=env,
                        cwd=tmp,
                    ) as proc:
                        # Allow >=2 connection attempts (initial + 1s backoff retry) before clean stop.
                        time.sleep(2.5)
                        assert proc.is_running(), f"{label} --mtls exited unexpectedly: {proc.combined_output}"
                        stop_and_assert_clean(proc)
                        err_lower = proc.stderr_text.lower()
                        assert "report error" in err_lower, (
                            f"{label} --mtls did not log expected TLS report error: {proc.stderr_text!r}"
                        )
                        assert ("certificate" in err_lower or "x509" in err_lower or "tls" in err_lower), (
                            f"{label} --mtls error was not a TLS verification rejection: {proc.stderr_text!r}"
                        )

                assert len(rogue_grpc.get_requests()) == 0, (
                    f"Rogue CA server received {len(rogue_grpc.get_requests())} mTLS request(s)!"
                )


@register_tier5(
    "T5-06",
    feature="FA2",
    name="Invalid credentialed --proxy and --addr URLs fail fast without leaking passwords to stderr",
)
def test_t5_06_invalid_credentialed_urls_redact_passwords(cfg: E2EConfig) -> None:
    """Verify misconfigured credentialed --proxy/--addr (CLI + SSR_* env) fail fast with zero secret leakage while preserving non-credentialed diagnostics."""
    general_bin = cfg.require_general()
    router_bin = cfg.require_router()

    secret_proxy = "TOPSECRET_PROXY_PW_9911"
    secret_addr = "TOPSECRET_ADDR_PW_8822"
    prefix_tok = "PRE_TOK_7733"
    api_token = "MY-SECRET-TOKEN"
    bearer_tok = "TOKEN_BEARER_7788"

    # Baseline CLI cases (preserved verbatim for backward compatibility)
    legacy_cases = [
        (["--proxy", f"socks5://alice:{secret_proxy}@127.0.0.1:0"], (secret_proxy,)),
        (["--proxy", f"http://alice:{secret_proxy}@127.0.0.1:8080/unexpected"], (secret_proxy,)),
        (["--proxy", f"socks5:alice:{secret_proxy}@127.0.0.1:1080"], (secret_proxy,)),
        (["--proxy", f"socks5:alice:{secret_proxy}\n@127.0.0.1:1080"], (secret_proxy,)),
        (["--proxy", f"http:/alice:{secret_proxy}@127.0.0.1:8080"], (secret_proxy,)),
        (["--proxy", f"alice:{secret_proxy}@127.0.0.1:1080"], (secret_proxy,)),
        (["--proxy", f"socks5://alice:{prefix_tok}/{secret_proxy}@127.0.0.1:1080"], (prefix_tok, secret_proxy)),
        (["--proxy", f"socks5://alice:1234/{secret_proxy}@127.0.0.1:1080"], ("1234", secret_proxy)),
        (["--proxy", f"socks5://alice:{prefix_tok}?{secret_proxy}@127.0.0.1:1080"], (prefix_tok, secret_proxy)),
        (["--proxy", f"socks5://alice:{prefix_tok}#{secret_proxy}@127.0.0.1:1080"], (prefix_tok, secret_proxy)),
        (["--proxy", f"socks5://alice:1234/{secret_proxy}?TAIL_P@127.0.0.1:1080"], ("1234", secret_proxy, "TAIL_P")),
        (["--proxy", f"socks5://alice:1234/{secret_proxy}#FRAG_P@127.0.0.1:1080"], ("1234", secret_proxy, "FRAG_P")),
        (["--proxy", f"socks5://alice:{prefix_tok}@mid/{secret_proxy}?TAIL_P@127.0.0.1:1080"], (prefix_tok, secret_proxy, "TAIL_P")),
        (["--proxy", f"socks5://alice:{prefix_tok}@mid/{secret_proxy}#FRAG_P@127.0.0.1:1080"], (prefix_tok, secret_proxy, "FRAG_P")),
        (["--proxy", f"socks5://alice:{prefix_tok}@[bad:{secret_proxy}]/x@127.0.0.1:1080"], (prefix_tok, secret_proxy)),
        (["--proxy", f"socks5://alice:{prefix_tok}@[fe80::1%25MY!SECRET]/x@127.0.0.1:1080"], (prefix_tok, "MY!SECRET")),
        (["--proxy", f"socks5://alice:{prefix_tok}@mid:99999/{secret_proxy}@127.0.0.1:1080"], (prefix_tok, "99999", secret_proxy)),
        (["--proxy", f"socks5://alice:{prefix_tok}@a:b:1234/{secret_proxy}@127.0.0.1:1080"], (prefix_tok, "a:b:1234", secret_proxy)),
        (["--proxy", f"socks5://alice:{prefix_tok}@mid:abc/{secret_proxy}@127.0.0.1:1080"], (prefix_tok, "abc", secret_proxy)),
        (["-a", f"http://alice:{secret_addr}@127.0.0.1:0/report"], (secret_addr,)),
        (["-a", f"ftp://alice:{secret_addr}@127.0.0.1:8080/report"], (secret_addr,)),
        (["-a", f"http://alice:{secret_addr}@[::1/report"], (secret_addr,)),
        (["-a", f"http:alice:{secret_addr}@127.0.0.1:8080/report"], (secret_addr,)),
        (["-a", f"https:/alice:{secret_addr}@127.0.0.1:8443/report"], (secret_addr,)),
        (["-a", f"alice:{secret_addr}@127.0.0.1:8080/report"], (secret_addr,)),
        (["-a", f"u:{secret_addr}\nTAIL_ADDR@127.0.0.1:8080/report"], (secret_addr, "TAIL_ADDR")),
        (["-a", f"http://u:{secret_addr}?TAIL_ADDR@127.0.0.1:8080/report"], (secret_addr, "TAIL_ADDR")),
        (["-a", f"https://u:{secret_addr}#FRAG_ADDR@127.0.0.1:8443/report"], (secret_addr, "FRAG_ADDR")),
        (["-a", f"grpcs://u:{secret_addr}/PATH_ADDR@127.0.0.1:9394"], (secret_addr, "PATH_ADDR")),
        (["-a", f"http://alice:{prefix_tok}@[bad:{secret_addr}]/x@127.0.0.1:8080/report"], (prefix_tok, secret_addr)),
        (["-a", f"http://alice:{prefix_tok}@[fe80::1%25MY!SECRET]/x@127.0.0.1:8080/report"], (prefix_tok, "MY!SECRET")),
        (["-a", f"http://alice:{prefix_tok}@mid:99999/{secret_addr}@127.0.0.1:8080/report"], (prefix_tok, "99999", secret_addr)),
        (["-a", f"http://alice:{prefix_tok}@a:b:1234/{secret_addr}@127.0.0.1:8080/report"], (prefix_tok, "a:b:1234", secret_addr)),
        (["-a", f"http://alice:{prefix_tok}@[bad:{secret_addr}]/x?TAIL_A@127.0.0.1:8080/report"], (prefix_tok, secret_addr, "TAIL_A")),
    ]

    # Expanded dual-channel (CLI flag + SSR_* env) matrix covering all 26 unique
    # R2B-REV1-01/R2B-REV2-01 vectors plus Round 2c fail-closed bonus vectors.
    dual_channel_cases = [
        # Proxy channel (--proxy & SSR_PROXY)
        ("--proxy", "SSR_PROXY", f"socks5://DOMAIN/alice:{secret_proxy}@127.0.0.1:1080", (secret_proxy,)),
        ("--proxy", "SSR_PROXY", f"http://DOMAIN/alice:{secret_proxy}@127.0.0.1:8080", (secret_proxy,)),
        ("--proxy", "SSR_PROXY", f"socks5://alice?x:{secret_proxy}@127.0.0.1:1080", (secret_proxy,)),
        ("--proxy", "SSR_PROXY", f"socks5://alice#x:{secret_proxy}@127.0.0.1:1080", (secret_proxy,)),
        ("--proxy", "SSR_PROXY", f"socks5://alice@mid/foo:{secret_proxy}@127.0.0.1:1080", (secret_proxy,)),
        ("--proxy", "SSR_PROXY", f"http:alice/bob:{secret_proxy}@127.0.0.1:8080", (secret_proxy,)),
        ("--proxy", "SSR_PROXY", f"DOMAIN/alice:{secret_proxy}@127.0.0.1:1080", (secret_proxy,)),
        ("--proxy", "SSR_PROXY", f"socks5:{secret_proxy}:EXTRA_P@127.0.0.1:1080", (secret_proxy, "EXTRA_P")),
        ("--proxy", "SSR_PROXY", f"socks5://{bearer_tok}@127.0.0.1:0", (bearer_tok,)),
        # Target channel (-a & SSR_ADDR)
        ("-a", "SSR_ADDR", f"ftp://DOMAIN/alice:{secret_addr}@127.0.0.1:8080/report", (secret_addr,)),
        ("-a", "SSR_ADDR", f"http://DOM!AIN/alice:{secret_addr}@127.0.0.1:8080/report", (secret_addr,)),
        ("-a", "SSR_ADDR", f"http:alice/bob:{secret_addr}@127.0.0.1:8080/report", (secret_addr,)),
        ("-a", "SSR_ADDR", f"http:/alice/bob:{secret_addr}@127.0.0.1:8080/report", (secret_addr,)),
        ("-a", "SSR_ADDR", f"DOMAIN/alice:{secret_addr}@127.0.0.1:8080/report", (secret_addr,)),
        ("-a", "SSR_ADDR", f"http://[::1]:{secret_addr}/x@127.0.0.1:8080/report", (secret_addr,)),
        ("-a", "SSR_ADDR", f"http://:1234/{secret_addr}?TAIL_A@127.0.0.1:8080/report", ("1234", secret_addr, "TAIL_A")),
        ("-a", "SSR_ADDR", f"http://:1234/{secret_addr}#FRAG_A@127.0.0.1:8080/report", ("1234", secret_addr, "FRAG_A")),
        ("-a", "SSR_ADDR", f"grpc://:1234/{secret_addr}?TAIL_A@127.0.0.1:9394", ("1234", secret_addr, "TAIL_A")),
        ("-a", "SSR_ADDR", f"http://:1234/?{secret_addr}@127.0.0.1:8080/report", ("1234", secret_addr)),
        ("-a", "SSR_ADDR", f"http://alice+1:1234/{secret_addr}?TAIL_A@127.0.0.1:8080/report", ("1234", secret_addr, "TAIL_A")),
        ("-a", "SSR_ADDR", f"grpcs://alice!1:1234/{secret_addr}#FRAG_A@127.0.0.1:9394", ("1234", secret_addr, "FRAG_A")),
        ("-a", "SSR_ADDR", f"http://alice:1234/MY {secret_addr}?TAIL_A@127.0.0.1:8080/report", ("1234", secret_addr, "TAIL_A")),
        ("-a", "SSR_ADDR", f"http://alice:1234/{secret_addr}?A B@127.0.0.1:8080/report", ("1234", secret_addr, "A B")),
        ("-a", "SSR_ADDR", f"http://alice:1234/{secret_addr}\u00a0?TAIL_A@127.0.0.1:8080/report", ("1234", secret_addr, "TAIL_A")),
        ("-a", "SSR_ADDR", f"http://[::1]:99999/{secret_addr}@127.0.0.1:8080/report", ("99999", secret_addr)),
        ("-a", "SSR_ADDR", f"http://[::1]extra:1234/{secret_addr}@127.0.0.1:8080/report", ("1234", secret_addr)),
        ("-a", "SSR_ADDR", f"http://[fe80::1%25MY!SECRET]:8080/{secret_addr}@127.0.0.1:8080/report", ("MY!SECRET", secret_addr)),
        ("-a", "SSR_ADDR", f"http://[::1]:8080/MY {secret_addr}@127.0.0.1:8080/report", (secret_addr,)),
        # Round 2c bonus vectors (opaque colon, unknown scheme://, schemeless token, query-prefix)
        ("-a", "SSR_ADDR", f"http:{secret_addr}:EXTRA_A@127.0.0.1:8080/report", (secret_addr, "EXTRA_A")),
        ("-a", "SSR_ADDR", f"alice://{secret_addr}:EXTRA_A@127.0.0.1:8080/report", (secret_addr, "EXTRA_A")),
        ("-a", "SSR_ADDR", f"alice://{secret_addr}@127.0.0.1:8080/report", (secret_addr,)),
        ("-a", "SSR_ADDR", f"{api_token}:{secret_addr}@127.0.0.1:8080/report", (api_token, secret_addr)),
        ("-a", "SSR_ADDR", f"{api_token}:@127.0.0.1:8080/report", (api_token,)),
        ("-a", "SSR_ADDR", f"http://?alice:{secret_addr}@127.0.0.1:8080/report", (secret_addr,)),
    ]

    # Non-credentialed diagnostic preservation & valid query-'@' checks
    preservation_cases = [
        (["-a", "http://127.0.0.1:99999/report"], False, ('"99999"',), ()),
        (["-a", "http://127.0.0.1:abc/report"], False, (":abc",), ()),
        (["--proxy", "socks5://127.0.0.1:1080/badpath"], False, ("/badpath",), ()),
        (["--proxy", "socks5://alice:KEEP_PW_MASKED@127.0.0.1:1080/badpath"], False, ("/badpath",), ("KEEP_PW_MASKED",)),
        (["-a", "ftp://127.0.0.1:8080/report?email=a@b"], False, ("ftp://127.0.0.1:8080/report?email=a@b",), ()),
        (["-a", "http://127.0.0.1:8080/report?email=a@b", "--sys-info"], True, (), ()),
        (["-a", "http://[::1]:8080/report?email=a@b", "--sys-info"], True, (), ()),
    ]

    base_env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("SSR_ADDR", "SSR_PROXY", "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")
    }

    def _unused_loopback_port(family: int, bind_host: str) -> int:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.bind((bind_host, 0))
            return int(sock.getsockname()[1])

    dead_v4_port = _unused_loopback_port(socket.AF_INET, "127.0.0.1")
    runtime_cases: list[tuple[str, tuple[str, ...], tuple[str, ...]]] = [
        (f"http://127.0.0.1:{dead_v4_port}/alice:RT_SECRET_1@127.0.0.1:8080/report", ("RT_SECRET_1",), ()),
        (f"http://127.0.0.1:{dead_v4_port}/RT_SECRET_2@127.0.0.1:8080/report", ("RT_SECRET_2",), ()),
        (f"http://127.0.0.1:{dead_v4_port}?x:RT_SECRET_4@127.0.0.1:8080/report", ("RT_SECRET_4",), ()),
        (f"http://127.0.0.1:{dead_v4_port}#x:RT_SECRET_5@127.0.0.1:8080/report", ("RT_SECRET_5",), ()),
        (f"http://alice:RT_PRE_6@127.0.0.1:{dead_v4_port}/RT_POST_6@127.0.0.1:8080/report", ("RT_PRE_6", "RT_POST_6"), ()),
        (f"http://alice:RT_PRE_7@127.0.0.1:{dead_v4_port}?RT_POST_7@127.0.0.1:8080/report", ("RT_PRE_7", "RT_POST_7"), ()),
        (f"http://alice:RT_PRE_8@127.0.0.1:{dead_v4_port}#RT_POST_8@127.0.0.1:8080/report", ("RT_PRE_8", "RT_POST_8"), ()),
        (f"http://127.0.0.1:{dead_v4_port}/foo?x=http://alice:RT_SECRET_9@127.0.0.1:8080/report", ("RT_SECRET_9",), ()),
        (f"http://127.0.0.1:{dead_v4_port}/report?email=a@b", (), (f"http://127.0.0.1:{dead_v4_port}/report?email=a@b",)),
    ]
    if detect_ipv6_loopback():
        dead_v6_port = _unused_loopback_port(socket.AF_INET6, "::1")
        runtime_cases.append(
            (f"http://[::1]:{dead_v6_port}/RT_SECRET_3@127.0.0.1:8080/report", ("RT_SECRET_3",), ())
        )

    with TemporarySysIdGuard(), tempfile.TemporaryDirectory(prefix="ssr_t5_06_") as tmp:
        def _run_reject_case(binary: str, args: list[str], extra_env: dict[str, str], secrets: tuple[str, ...]) -> None:
            run_env = base_env if not extra_env else {**base_env, **extra_env}
            res = run_cli([binary, *args], env=run_env, cwd=tmp, timeout=10.0)
            res.assert_no_panic()
            assert res.returncode != 0, f"Expected non-zero exit for {args} env={extra_env}, got 0"
            assert res.stderr.strip() != "", f"Expected diagnostic stderr for {args} env={extra_env}"
            combined_lower = res.combined.lower()
            for secret in secrets:
                assert secret.lower() not in combined_lower, (
                    f"Cleartext secret {secret!r} leaked in output for {args} env={extra_env}:\n{res.combined}"
                )

        def _run_preserve_case(
            binary: str,
            args: list[str],
            expect_ok: bool,
            must_contain: tuple[str, ...],
            must_omit: tuple[str, ...],
        ) -> None:
            res = run_cli([binary, *args], env=base_env, cwd=tmp, timeout=10.0)
            res.assert_no_panic()
            if expect_ok:
                assert res.returncode == 0, f"Expected exit 0 for {args}, got {res.returncode}:\n{res.combined}"
            else:
                assert res.returncode != 0, f"Expected non-zero exit for {args}, got 0"
                for tok in must_contain:
                    assert tok in res.stderr, f"Expected diagnostic {tok!r} in stderr for {args}, got:\n{res.stderr}"
                for tok in must_omit:
                    assert tok.lower() not in res.combined.lower(), (
                        f"Secret {tok!r} leaked in preservation check for {args}:\n{res.combined}"
                    )

        def _run_runtime_case(
            binary: str,
            target_url: str,
            secrets: tuple[str, ...],
            must_contain: tuple[str, ...],
            sid_path: str,
        ) -> None:
            proc = subprocess.Popen(
                [
                    binary,
                    "-a", target_url,
                    "--disable-ping", "--disable-extra",
                    "-o", "1", "-d",
                    "--sys-id-file", sid_path,
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=base_env,
                cwd=tmp,
                start_new_session=True,
            )
            err_chunks: list[bytes] = []
            deadline = time.monotonic() + 4.0
            try:
                assert proc.stderr is not None
                err_fd = proc.stderr.fileno()
                while time.monotonic() < deadline:
                    remaining = max(0.01, deadline - time.monotonic())
                    ready, _, _ = select.select([err_fd], [], [], min(0.1, remaining))
                    if ready:
                        chunk = os.read(err_fd, 4096)
                        if not chunk:
                            break
                        err_chunks.append(chunk)
                        if b"report error" in b"".join(err_chunks).lower():
                            break
                    elif proc.poll() is not None:
                        break
            finally:
                if proc.poll() is None:
                    try:
                        os.killpg(proc.pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                try:
                    out_b, tail_err_b = proc.communicate(timeout=5.0)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    out_b, tail_err_b = proc.communicate(timeout=2.0)

            stdout_text = out_b.decode("utf-8", errors="replace")
            stderr_text = (b"".join(err_chunks) + tail_err_b).decode("utf-8", errors="replace")
            combined_text = stdout_text + ("\n" if stdout_text and stderr_text else "") + stderr_text
            for marker in ("panic:", "runtime error:", "fatal error:"):
                assert marker not in combined_text, (
                    f"Go crash marker {marker!r} during runtime check for {target_url}:\n{combined_text}"
                )
            assert proc.returncode == 0, (
                f"Expected clean SIGTERM exit 0 for {target_url}, got rc={proc.returncode}:\n{combined_text}"
            )
            combined_lower = combined_text.lower()
            assert "report error" in stderr_text.lower(), (
                f"Expected runtime report error for {target_url}, got:\n{combined_text}"
            )
            for secret in secrets:
                assert secret.lower() not in combined_lower, (
                    f"Runtime cleartext secret {secret!r} leaked for {target_url}:\n{combined_text}"
                )
            if secrets:
                assert "xxxxx" in stderr_text, (
                    f"Expected active runtime redaction marker 'xxxxx' for {target_url}, got:\n{stderr_text}"
                )
            for tok in must_contain:
                assert tok in stderr_text, (
                    f"Expected preserved URL {tok!r} in runtime stderr for {target_url}, got:\n{stderr_text}"
                )

        tasks: list[Callable[[], None]] = []
        for bin_idx, binary in enumerate((general_bin, router_bin)):
            for args, secrets in legacy_cases:
                tasks.append(lambda b=binary, a=args, s=secrets: _run_reject_case(b, a, {}, s))
            for flag, env_key, raw_url, secrets in dual_channel_cases:
                tasks.append(lambda b=binary, f=flag, u=raw_url, s=secrets: _run_reject_case(b, [f, u], {}, s))
                tasks.append(lambda b=binary, ek=env_key, u=raw_url, s=secrets: _run_reject_case(b, [], {ek: u}, s))
            for case_idx, (args, expect_ok, must_contain, must_omit) in enumerate(preservation_cases):
                run_args = (
                    [*args, "--sys-id-file", os.path.join(tmp, f"sid_preserve_{bin_idx}_{case_idx}")]
                    if expect_ok
                    else args
                )
                tasks.append(
                    lambda b=binary, a=run_args, ok=expect_ok, mc=must_contain, mo=must_omit: _run_preserve_case(
                        b, a, ok, mc, mo
                    )
                )
            for rt_idx, (target_url, secrets, must_contain) in enumerate(runtime_cases):
                sid_path = os.path.join(tmp, f"sid_rt_{bin_idx}_{rt_idx}")
                tasks.append(
                    lambda b=binary, u=target_url, s=secrets, mc=must_contain, sp=sid_path: _run_runtime_case(
                        b, u, s, mc, sp
                    )
                )

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            futures = [pool.submit(fn) for fn in tasks]
            for fut in futures:
                fut.result()


@register_tier5(
    "T5-07",
    feature="FA7",
    name="Offline proxied GeoIP: --ip-info CLI (200 & 500) and live 13-field ip_info in real stat_server",
)
def test_t5_07_offline_proxied_geoip_cli_and_live_stat_server(cfg: E2EConfig) -> None:
    """Verify --ip-info CLI success/failure and live 13-field ip_info ingestion with --no-proxy report bypass."""
    router_bin = cfg.require_router()
    srv_bin = cfg.require_stat_server()

    geoip_payload = {
        "status": "success",
        "continent": "Asia",
        "country": "Singapore",
        "regionName": "Central Singapore",
        "city": "Singapore",
        "isp": "Offline Test ISP",
        "org": "Offline Test Org",
        "as": "AS64512 Offline",
        "asname": "OFFLINE-AS",
        "lat": 1.3521,
        "lon": 103.8198,
        "timezone": "Asia/Singapore",
        "query": "203.0.113.199",
    }

    with TemporarySysIdGuard(), tempfile.TemporaryDirectory(prefix="ssr_t5_07_") as tmp:
        with _OfflineGeoIPProxy(geoip_payload) as proxy:
            # Phase A: --ip-info CLI success (exit 0, strict 13-field JSON)
            res_ok = run_cli(
                [
                    router_bin,
                    "--ip-info",
                    "--ip-source", "ip-api.com",
                    "--proxy", proxy.proxy_url,
                ],
                cwd=tmp,
                timeout=10.0,
            )
            res_ok.assert_no_panic()
            assert res_ok.returncode == 0, f"--ip-info failed: {res_ok.combined}"
            parsed = json.loads(res_ok.stdout)
            validate_ip_info_json(parsed)
            assert parsed["query"] == "203.0.113.199"
            assert parsed["source"] == "ip-api.com"
            assert parsed["country"] == "Singapore"
            assert parsed["city"] == "Singapore"
            assert abs(parsed["lat"] - 1.3521) < 1e-6
            assert abs(parsed["lon"] - 103.8198) < 1e-6
            assert parsed["timezone"] == "Asia/Singapore"
            gets, others = proxy.counts()
            assert gets >= 1 and others == 0, f"Unexpected proxy counts on --ip-info: gets={gets} others={others}"

            # Phase B: --ip-info CLI upstream HTTP 500 failure (exit 1, non-empty stderr)
            proxy.fail_mode = True
            res_fail = run_cli(
                [
                    router_bin,
                    "--ip-info",
                    "--ip-source", "ip-api.com",
                    "--proxy", proxy.proxy_url,
                ],
                cwd=tmp,
                timeout=10.0,
            )
            res_fail.assert_no_panic()
            assert res_fail.returncode == 1, f"Expected exit 1 on GeoIP HTTP 500, got {res_fail.returncode}"
            assert res_fail.stderr.strip() != "", "Expected error message on stderr for GeoIP HTTP 500"

            # Phase C: Live daemon with --proxy + --no-proxy <srv_ip> against real stat_server
            proxy.fail_mode = False
            proxy.reset_counts()
            srv_ip = discover_non_loopback_ip() or "127.0.0.1"
            with StatServerFixture(
                srv_bin,
                hosts=[{"name": "geo_node", "password": "p1", "alias": "geo_node"}],
                bind_host=srv_ip,
            ) as srv:
                with ManagedProcess(
                    [
                        router_bin,
                        "-a", srv.http_report_url,
                        "-u", "geo_node", "-p", "p1",
                        "--ip-source", "ip-api.com",
                        "--proxy", proxy.proxy_url,
                        "--no-proxy", srv_ip,
                        "--interval", "1",
                        "--disable-ping",
                        "--sys-id-file", os.path.join(tmp, "id_geo_live"),
                        "-o", "1",
                    ],
                    cwd=tmp,
                ) as proc:
                    adm_entry = srv.wait_for_host(
                        lambda s: s.get("name") == "geo_node" and isinstance(s.get("ip_info"), dict),
                        admin=True,
                        timeout=12.0,
                        desc="live 13-field ip_info in stat_server /api/admin/stats.json",
                    )
                    stop_and_assert_clean(proc)

                validate_server_stats_entry(adm_entry, admin=True)
                ip_info = validate_ip_info_json(adm_entry["ip_info"])
                assert ip_info["query"] == "203.0.113.199"
                assert ip_info["source"] == "ip-api.com"
                assert ip_info["country"] == "Singapore"
                assert ip_info["timezone"] == "Asia/Singapore"
                gets2, others2 = proxy.counts()
                assert gets2 >= 1, f"Expected GeoIP GET via proxy, got {gets2}"
                assert others2 == 0, f"POST /report did not bypass proxy via --no-proxy {srv_ip}: others={others2}"


@register_tier5(
    "T5-08",
    feature="FA9",
    name="Router scripts harden corrupt PIDs (0/00/1/abc) & forward custom USER when GID is set",
)
def test_t5_08_router_scripts_pid_safety_and_gid_user_forwarding(cfg: E2EConfig) -> None:
    """Verify Padavan PID corruption never signals process group/PID 1, and both scripts forward custom USER under GID."""
    scripts_dir = cfg.require_scripts_dir()
    sh_bin = cfg.require_sh()

    openwrt_init = cfg.require_file(
        os.path.join(scripts_dir, "openwrt", "stat_client.init"),
        "openwrt stat_client.init",
    )
    padavan_sh = cfg.require_file(
        os.path.join(scripts_dir, "padavan", "start_stat_client.sh"),
        "padavan start_stat_client.sh",
    )

    # 1. Strict POSIX sh -n, LF-only, zero CR/NUL audit on both scripts
    audit_shell_script(openwrt_init, sh_bin=sh_bin)
    audit_shell_script(padavan_sh, sh_bin=sh_bin)

    with tempfile.TemporaryDirectory(prefix="ssr_t5_08_") as tmp:
        # 2. Padavan corrupted PID files (0, 00, 1, abc, empty) must NEVER signal process group or PID 1
        pid_file = os.path.join(tmp, "client.pid")
        wd_pid_file = os.path.join(tmp, "wd.pid")
        log_file = os.path.join(tmp, "padavan.log")
        conf_empty = os.path.join(tmp, "empty.conf")
        with open(conf_empty, "w", encoding="utf-8") as fh:
            fh.write("")

        for corrupt in ("0\n", "00\n", "1\n", "abc\n", ""):
            with open(pid_file, "w", encoding="utf-8") as fh:
                fh.write(corrupt)
            with open(wd_pid_file, "w", encoding="utf-8") as fh:
                fh.write(corrupt)

            harness = (
                "sleep 30 &\n"
                "CANARY=$!\n"
                f"CONF_FILE='{conf_empty}' PID_FILE='{pid_file}' WATCHDOG_PID_FILE='{wd_pid_file}' "
                f"LOG_FILE='{log_file}' '{sh_bin}' '{padavan_sh}' status >/dev/null 2>&1\n"
                "STATUS_RC=$?\n"
                f"CONF_FILE='{conf_empty}' PID_FILE='{pid_file}' WATCHDOG_PID_FILE='{wd_pid_file}' "
                f"LOG_FILE='{log_file}' '{sh_bin}' '{padavan_sh}' stop >/dev/null 2>&1\n"
                "STOP_RC=$?\n"
                "if kill -0 $CANARY 2>/dev/null; then echo CANARY_ALIVE=1; else echo CANARY_ALIVE=0; fi\n"
                "kill -TERM $CANARY 2>/dev/null || true\n"
                "wait $CANARY 2>/dev/null || true\n"
                "echo STATUS_RC=$STATUS_RC STOP_RC=$STOP_RC\n"
            )
            res = run_cli([sh_bin, "-c", harness], cwd=tmp, timeout=10.0)
            assert res.returncode == 0, f"Corrupt PID {corrupt!r} harness crashed (rc={res.returncode}): {res.combined}"
            assert "CANARY_ALIVE=1" in res.stdout, f"Corrupt PID {corrupt!r} killed sibling canary: {res.combined}"
            assert "STATUS_RC=3 STOP_RC=0" in res.stdout, f"Corrupt PID {corrupt!r} bad rcs: {res.combined}"

        # 3. OpenWrt stat_client.init: GID + custom USER forwards -u; GID + default h1 omits -u
        fake_bin = os.path.join(tmp, "fake_stat_client")
        with open(fake_bin, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\nsleep 30\n")
        os.chmod(fake_bin, 0o755)

        def run_openwrt_harness(user_val: str) -> list[str]:
            out_file = os.path.join(tmp, f"openwrt_args_{user_val}.txt")
            script = (
                "set -u\n"
                "procd_open_instance() { :; }\n"
                "procd_close_instance() { :; }\n"
                "procd_add_reload_trigger() { :; }\n"
                "procd_set_param() {\n"
                '  if [ "$1" = "command" ]; then\n'
                "    shift\n"
                f"    printf '%s\\n' \"$@\" > '{out_file}'\n"
                "  fi\n"
                "}\n"
                f". '{openwrt_init}'\n"
                f"PROG='{fake_bin}'\n"
                "GID='home_grp'\n"
                f"USER='{user_val}'\n"
                "ALIAS='Living Room AP'\n"
                "start_service\n"
            )
            r = run_cli([sh_bin, "-c", script], cwd=tmp, timeout=10.0)
            assert r.returncode == 0, f"OpenWrt harness failed for USER={user_val!r}: {r.combined}"
            with open(out_file, "r", encoding="utf-8") as fh:
                return fh.read().splitlines()

        ow_custom = run_openwrt_harness("custom_router_id")
        assert "-g" in ow_custom and ow_custom[ow_custom.index("-g") + 1] == "home_grp", ow_custom
        assert "-u" in ow_custom and ow_custom[ow_custom.index("-u") + 1] == "custom_router_id", ow_custom
        assert "--alias" in ow_custom and ow_custom[ow_custom.index("--alias") + 1] == "Living Room AP", ow_custom

        ow_default = run_openwrt_harness("h1")
        assert "-g" in ow_default and ow_default[ow_default.index("-g") + 1] == "home_grp", ow_default
        assert "-u" not in ow_default, f"OpenWrt should omit -u when GID set and USER=h1: {ow_default}"

        # 4. Padavan start_stat_client.sh: GID + custom USER forwards -u; GID + default h1 omits -u
        def run_padavan_argv_capture(conf_user: str) -> list[str]:
            argv_file = os.path.join(tmp, f"padavan_argv_{conf_user}.txt")
            stub_bin = os.path.join(tmp, f"stub_bin_{conf_user}")
            with open(stub_bin, "w", encoding="utf-8") as fh:
                fh.write(
                    "#!/bin/sh\n"
                    f"printf '%s\\n' \"$@\" > '{argv_file}'\n"
                    "trap 'exit 0' TERM INT\n"
                    "sleep 30 &\n"
                    "wait $!\n"
                )
            os.chmod(stub_bin, 0o755)

            conf_p = os.path.join(tmp, f"padavan_{conf_user}.conf")
            with open(conf_p, "w", encoding="utf-8") as fh:
                fh.write(
                    f'GID="home_grp"\n'
                    f'USER="{conf_user}"\n'
                    f'ALIAS="Padavan AP"\n'
                    f'BIN="{stub_bin}"\n'
                )
            pf = os.path.join(tmp, f"p_{conf_user}.pid")
            wf = os.path.join(tmp, f"w_{conf_user}.pid")
            lf = os.path.join(tmp, f"l_{conf_user}.log")
            env = os.environ.copy()
            env.update(
                {
                    "USER": "root",  # ambient login USER must NOT leak
                    "CONF_FILE": conf_p,
                    "PID_FILE": pf,
                    "WATCHDOG_PID_FILE": wf,
                    "LOG_FILE": lf,
                }
            )
            env.pop("SSR_USER", None)
            try:
                r_start = run_cli([sh_bin, padavan_sh, "start"], env=env, cwd=tmp, timeout=10.0)
                assert r_start.returncode == 0, f"Padavan start failed: {r_start.combined}"
                wait_until(
                    lambda: os.path.isfile(argv_file) and os.path.getsize(argv_file) > 0,
                    timeout=5.0,
                    desc=f"Padavan stub argv capture for {conf_user}",
                )
                with open(argv_file, "r", encoding="utf-8") as fh:
                    return fh.read().splitlines()
            finally:
                run_cli([sh_bin, padavan_sh, "stop"], env=env, cwd=tmp, timeout=15.0)

        pd_custom = run_padavan_argv_capture("custom_padavan_id")
        assert "-g" in pd_custom and pd_custom[pd_custom.index("-g") + 1] == "home_grp", pd_custom
        assert "-u" in pd_custom and pd_custom[pd_custom.index("-u") + 1] == "custom_padavan_id", pd_custom
        assert "--alias" in pd_custom and pd_custom[pd_custom.index("--alias") + 1] == "Padavan AP", pd_custom

        pd_default = run_padavan_argv_capture("h1")
        assert "-g" in pd_default and pd_default[pd_default.index("-g") + 1] == "home_grp", pd_default
        assert "-u" not in pd_default, f"Padavan should omit -u when GID set and USER=h1: {pd_default}"
