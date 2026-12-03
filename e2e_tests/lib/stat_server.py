"""Real upstream zdz/ServerStatus-Rust stat_server fixture with isolated temp CWD and JWT/Basic API helpers."""

from __future__ import annotations

import base64
import json
import os
import shutil
import socket
import tempfile
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Mapping, Optional, Sequence

from .config import MissingBinaryError, format_host_port
from .process import ManagedProcess, wait_until
from .tls_certs import CertBundle


def _toml_escape(value: str) -> str:
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


def generate_config_toml(
    *,
    http_addr: str,
    grpc_addr: str,
    hosts: Sequence[Mapping[str, Any]] = (),
    hosts_group: Sequence[Mapping[str, Any]] = (),
    grpc_tls: int = 0,
    tls_dir: str = "",
    admin_user: str = "e2e_admin",
    admin_pass: str = "e2e_admin_pass",
    jwt_secret: str = "e2e_jwt_secret_0123456789abcdef",
    offline_threshold: int = 30,
    notify_interval: int = 30,
    group_gc: int = 30,
) -> str:
    """Generate a clean, isolated config.toml for upstream zdz/ServerStatus-Rust stat_server."""
    lines = [
        f"http_addr = {_toml_escape(http_addr)}",
        f"grpc_addr = {_toml_escape(grpc_addr)}",
        f"grpc_tls = {int(grpc_tls)}",
    ]
    if tls_dir:
        lines.append(f"tls_dir = {_toml_escape(tls_dir)}")
    lines.extend(
        [
            f"admin_user = {_toml_escape(admin_user)}",
            f"admin_pass = {_toml_escape(admin_pass)}",
            f"jwt_secret = {_toml_escape(jwt_secret)}",
            f"offline_threshold = {int(offline_threshold)}",
            f"notify_interval = {int(notify_interval)}",
            f"group_gc = {int(group_gc)}",
            "",
        ]
    )

    for host in hosts:
        lines.append("[[hosts]]")
        lines.append(f"name = {_toml_escape(str(host['name']))}")
        lines.append(f"password = {_toml_escape(str(host['password']))}")
        if "alias" in host and host["alias"] is not None:
            lines.append(f"alias = {_toml_escape(str(host['alias']))}")
        if "location" in host and host["location"] is not None:
            lines.append(f"location = {_toml_escape(str(host['location']))}")
        if "type" in host and host["type"] is not None:
            lines.append(f"type = {_toml_escape(str(host['type']))}")
        if "notify" in host:
            lines.append(f"notify = {'true' if host['notify'] else 'false'}")
        if "labels" in host and host["labels"] is not None:
            lines.append(f"labels = {_toml_escape(str(host['labels']))}")
        lines.append("")

    for grp in hosts_group:
        lines.append("[[hosts_group]]")
        lines.append(f"gid = {_toml_escape(str(grp['gid']))}")
        lines.append(f"password = {_toml_escape(str(grp['password']))}")
        if "location" in grp and grp["location"] is not None:
            lines.append(f"location = {_toml_escape(str(grp['location']))}")
        if "type" in grp and grp["type"] is not None:
            lines.append(f"type = {_toml_escape(str(grp['type']))}")
        if "notify" in grp:
            lines.append(f"notify = {'true' if grp['notify'] else 'false'}")
        if "labels" in grp and grp["labels"] is not None:
            lines.append(f"labels = {_toml_escape(str(grp['labels']))}")
        lines.append("")

    return "\n".join(lines) + "\n"


def _alloc_free_port(host: str, exclude: Optional[set[int]] = None) -> int:
    excl = exclude or set()
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    for _ in range(32):
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.bind((host, 0))
            port = sock.getsockname()[1]
            if port not in excl:
                return port
        finally:
            sock.close()
    raise RuntimeError(f"Failed to allocate free ephemeral port on {host}")


class StatServerFixture:
    """Manages a real upstream stat_server process with ephemeral ports and isolated temp CWD.

    CRITICAL: Spawns stat_server with cwd=ephemeral_tmpdir so its 500ms/60s ./stats.json save
    never pollutes /home/antigravity or leaks monthly baselines between tests.
    """

    def __init__(
        self,
        server_bin: str,
        *,
        hosts: Optional[Sequence[Mapping[str, Any]]] = None,
        hosts_group: Optional[Sequence[Mapping[str, Any]]] = None,
        grpc_tls: int = 0,
        cert_bundle: Optional[CertBundle] = None,
        tls_dir: Optional[str] = None,
        bind_host: str = "127.0.0.1",
        http_bind_host: Optional[str] = None,
        grpc_bind_host: Optional[str] = None,
        http_port: Optional[int] = None,
        grpc_port: Optional[int] = None,
        admin_user: str = "e2e_admin",
        admin_pass: str = "e2e_admin_pass",
        jwt_secret: str = "e2e_jwt_secret_0123456789abcdef",
        offline_threshold: int = 30,
        group_gc: int = 30,
    ) -> None:
        self.server_bin = server_bin
        self.hosts = list(hosts) if hosts is not None else [
            {"name": "h1", "password": "p1", "alias": "h1", "location": "cn", "type": "kvm", "notify": True, "labels": ""}
        ]
        self.hosts_group = list(hosts_group) if hosts_group is not None else [
            {"gid": "g1", "password": "pp", "location": "", "type": "", "notify": True, "labels": ""}
        ]
        self.grpc_tls = grpc_tls
        self.cert_bundle = cert_bundle
        self.tls_dir = tls_dir or (cert_bundle.tls_dir if cert_bundle is not None else "")
        self.bind_host = bind_host
        self.http_bind_host = http_bind_host or bind_host
        self.grpc_bind_host = grpc_bind_host or bind_host
        self._explicit_http_port = http_port
        self._explicit_grpc_port = grpc_port
        self.admin_user = admin_user
        self.admin_pass = admin_pass
        self.jwt_secret = jwt_secret
        self.offline_threshold = offline_threshold
        self.group_gc = group_gc

        self.tmpdir: str = ""
        self.config_path: str = ""
        self.http_port: int = 0
        self.grpc_port: int = 0
        self._proc: Optional[ManagedProcess] = None
        self._cached_jwt: Optional[str] = None
        # Always bypass ambient HTTP_PROXY/HTTPS_PROXY when querying our local stat_server
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    @property
    def http_base_url(self) -> str:
        return f"http://{format_host_port(self.http_bind_host, self.http_port)}"

    @property
    def http_report_url(self) -> str:
        return f"{self.http_base_url}/report"

    @property
    def grpc_url(self) -> str:
        scheme = "grpcs" if self.grpc_tls > 0 else "grpc"
        return f"{scheme}://{format_host_port(self.grpc_bind_host, self.grpc_port)}"

    def start(self) -> "StatServerFixture":
        if not self.server_bin or not os.path.isfile(self.server_bin) or not os.access(self.server_bin, os.X_OK):
            raise MissingBinaryError(f"MISSING REQUIRED BINARY [STAT_SERVER_BIN]: {self.server_bin!r}")

        self.tmpdir = tempfile.mkdtemp(prefix="ssr_e2e_srv_")
        try:
            self.http_port = (
                self._explicit_http_port
                if self._explicit_http_port is not None
                else _alloc_free_port(self.http_bind_host)
            )
            self.grpc_port = (
                self._explicit_grpc_port
                if self._explicit_grpc_port is not None
                else _alloc_free_port(self.grpc_bind_host, exclude={self.http_port})
            )

            toml_str = generate_config_toml(
                http_addr=format_host_port(self.http_bind_host, self.http_port),
                grpc_addr=format_host_port(self.grpc_bind_host, self.grpc_port),
                hosts=self.hosts,
                hosts_group=self.hosts_group,
                grpc_tls=self.grpc_tls,
                tls_dir=self.tls_dir if self.grpc_tls > 0 else "",
                admin_user=self.admin_user,
                admin_pass=self.admin_pass,
                jwt_secret=self.jwt_secret,
                offline_threshold=self.offline_threshold,
                group_gc=self.group_gc,
            )
            self.config_path = os.path.join(self.tmpdir, "config.toml")
            with open(self.config_path, "w", encoding="utf-8") as fh:
                fh.write(toml_str)

            self._proc = ManagedProcess(
                [self.server_bin, "-c", self.config_path],
                cwd=self.tmpdir,
            )
            self._wait_ready(timeout=12.0)
            return self
        except Exception:
            self.stop()
            raise

    def _wait_ready(self, timeout: float = 12.0) -> None:
        deadline = time.monotonic() + timeout
        last_err = ""
        while time.monotonic() < deadline:
            if self._proc is not None and self._proc.poll() is not None:
                raise AssertionError(
                    f"stat_server exited prematurely (rc={self._proc.returncode}):\n"
                    f"stdout={self._proc.stdout_text[-1500:]}\n"
                    f"stderr={self._proc.stderr_text[-1500:]}"
                )
            try:
                stats = self.get_public_stats(timeout=1.5)
                if isinstance(stats, dict) and "servers" in stats:
                    # Also verify gRPC listener is accepting TCP connections
                    with socket.create_connection((self.grpc_bind_host, self.grpc_port), timeout=1.5):
                        return
            except Exception as exc:
                last_err = f"{type(exc).__name__}: {exc}"
            time.sleep(0.15)
        logs = self._proc.combined_output[-1500:] if self._proc else ""
        raise AssertionError(
            f"stat_server failed to become ready within {timeout:.1f}s (last_err={last_err})\n{logs}"
        )

    def _http_request(
        self,
        method: str,
        path: str,
        *,
        headers: Optional[Mapping[str, str]] = None,
        body: Optional[bytes] = None,
        timeout: float = 5.0,
    ) -> tuple[int, bytes]:
        url = f"{self.http_base_url}{path}"
        req = urllib.request.Request(url, data=body, method=method)
        if headers:
            for k, v in headers.items():
                req.add_header(k, v)
        with self._opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read()

    def get_public_stats(self, *, timeout: float = 5.0) -> dict[str, Any]:
        """GET /json/stats.json (public dashboard JSON feed)."""
        status, data = self._http_request("GET", "/json/stats.json", timeout=timeout)
        if status != 200:
            raise AssertionError(f"GET /json/stats.json returned HTTP {status}")
        return json.loads(data.decode("utf-8"))

    def get_admin_token(self, *, force_refresh: bool = False) -> str:
        """POST /api/admin/authorize -> returns resp['access_token'] (NOT 'token'!)."""
        if self._cached_jwt and not force_refresh:
            return self._cached_jwt
        payload = json.dumps({"username": self.admin_user, "password": self.admin_pass}).encode("utf-8")
        status, data = self._http_request(
            "POST",
            "/api/admin/authorize",
            headers={"Content-Type": "application/json"},
            body=payload,
        )
        if status != 200:
            raise AssertionError(f"POST /api/admin/authorize returned HTTP {status}: {data!r}")
        parsed = json.loads(data.decode("utf-8"))
        token = parsed.get("access_token")
        if not token or not isinstance(token, str):
            raise AssertionError(
                f"POST /api/admin/authorize response missing 'access_token': {parsed!r}"
            )
        self._cached_jwt = token
        return token

    def get_admin_stats(self, *, timeout: float = 5.0) -> dict[str, Any]:
        """GET /api/admin/stats.json with Bearer JWT (contains sys_info & ip_info, NOT disks)."""
        token = self.get_admin_token()
        status, data = self._http_request(
            "GET",
            "/api/admin/stats.json",
            headers={"Authorization": f"Bearer {token}"},
            timeout=timeout,
        )
        if status != 200:
            raise AssertionError(f"GET /api/admin/stats.json returned HTTP {status}")
        return json.loads(data.decode("utf-8"))

    def get_detail_html(self, *, timeout: float = 5.0) -> str:
        """GET /detail with HTTP Basic Auth (exposes disks table + sys_info + ip_info)."""
        b64 = base64.b64encode(f"{self.admin_user}:{self.admin_pass}".encode("utf-8")).decode("ascii")
        status, data = self._http_request(
            "GET",
            "/detail",
            headers={"Authorization": f"Basic {b64}"},
            timeout=timeout,
        )
        if status != 200:
            raise AssertionError(f"GET /detail returned HTTP {status}")
        return data.decode("utf-8", errors="replace")

    def find_host(
        self,
        *,
        name: Optional[str] = None,
        gid: Optional[str] = None,
        alias: Optional[str] = None,
        admin: bool = False,
    ) -> Optional[dict[str, Any]]:
        data = self.get_admin_stats() if admin else self.get_public_stats()
        for srv in data.get("servers", []):
            if name is not None and srv.get("name") != name:
                continue
            if gid is not None and srv.get("gid") != gid:
                continue
            if alias is not None and srv.get("alias") != alias:
                continue
            return srv
        return None

    def wait_for_host(
        self,
        predicate: Callable[[dict[str, Any]], bool],
        *,
        timeout: float = 15.0,
        interval: float = 0.25,
        admin: bool = False,
        desc: str = "matching host in stat_server",
    ) -> dict[str, Any]:
        """Poll stat_server until a server entry satisfies predicate(entry)."""
        last_snapshot: dict[str, Any] = {}

        def _check() -> Optional[dict[str, Any]]:
            nonlocal last_snapshot
            last_snapshot = self.get_admin_stats() if admin else self.get_public_stats()
            for srv in last_snapshot.get("servers", []):
                if predicate(srv):
                    return srv
            return None

        try:
            return wait_until(_check, timeout=timeout, interval=interval, desc=desc)
        except AssertionError as exc:
            srv_logs = self._proc.combined_output[-1200:] if self._proc else ""
            raise AssertionError(
                f"{exc}\nLast stats snapshot: {json.dumps(last_snapshot, ensure_ascii=False)[:1500]}\n"
                f"stat_server logs:\n{srv_logs}"
            ) from exc

    def wait_for_servers(
        self,
        predicate: Callable[[list[dict[str, Any]]], bool],
        *,
        timeout: float = 15.0,
        interval: float = 0.25,
        admin: bool = False,
        desc: str = "servers condition in stat_server",
    ) -> list[dict[str, Any]]:
        """Poll stat_server until the full servers list satisfies predicate(servers)."""
        last_snapshot: dict[str, Any] = {}

        def _check() -> Optional[list[dict[str, Any]]]:
            nonlocal last_snapshot
            last_snapshot = self.get_admin_stats() if admin else self.get_public_stats()
            srvs = last_snapshot.get("servers", [])
            if predicate(srvs):
                return srvs
            return None

        try:
            return wait_until(_check, timeout=timeout, interval=interval, desc=desc)
        except AssertionError as exc:
            srv_logs = self._proc.combined_output[-1200:] if self._proc else ""
            raise AssertionError(
                f"{exc}\nLast stats snapshot: {json.dumps(last_snapshot, ensure_ascii=False)[:1500]}\n"
                f"stat_server logs:\n{srv_logs}"
            ) from exc

    def stop(self) -> None:
        if self._proc is not None:
            self._proc.stop(timeout=4.0)
            self._proc = None
        if self.tmpdir and os.path.isdir(self.tmpdir):
            shutil.rmtree(self.tmpdir, ignore_errors=True)
            self.tmpdir = ""

    def __enter__(self) -> "StatServerFixture":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()
