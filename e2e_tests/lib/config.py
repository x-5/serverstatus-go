"""Configuration, binary/tool resolution (strict fail-on-missing), and host discovery."""

from __future__ import annotations

import os
import re
import shutil
import socket
from dataclasses import dataclass
from typing import Mapping, Optional, Sequence


class MissingBinaryError(AssertionError):
    """Raised when a required test target binary/artifact is missing or not executable."""


class MissingToolError(AssertionError):
    """Raised when a required external verification tool (e.g. QEMU, objdump) is missing."""


DEFAULT_DIST_DIR = "/home/antigravity/stat_client_go/dist"
DEFAULT_SCRIPTS_DIR = "/home/antigravity/stat_client_go/scripts"
DEFAULT_STAT_SERVER_BIN = "/home/antigravity/upstream_ref/bin/stat_server"

DEFAULT_PATHS = {
    "GENERAL_BIN": f"{DEFAULT_DIST_DIR}/stat_client-general-linux-amd64",
    "ROUTER_BIN": f"{DEFAULT_DIST_DIR}/stat_client-router-linux-amd64",
    "ROUTER_MIPSLE_BIN": f"{DEFAULT_DIST_DIR}/stat_client-router-linux-mipsle-softfloat",
    "ROUTER_MIPSLE_UPX_BIN": f"{DEFAULT_DIST_DIR}/stat_client-router-linux-mipsle-softfloat-upx",
    "GENERAL_MIPSLE_BIN": f"{DEFAULT_DIST_DIR}/stat_client-general-linux-mipsle-softfloat",
    "GENERAL_MIPSLE_UPX_BIN": f"{DEFAULT_DIST_DIR}/stat_client-general-linux-mipsle-softfloat-upx",
    "DIST_DIR": DEFAULT_DIST_DIR,
    "SCRIPTS_DIR": DEFAULT_SCRIPTS_DIR,
    "STAT_SERVER_BIN": DEFAULT_STAT_SERVER_BIN,
    "QEMU_BIN": "qemu-mipsel",
    "OBJDUMP_BIN": "mipsel-linux-gnu-objdump",
}

DEFAULT_EXCLUDE_IFACES = ("lo", "docker", "vnet", "veth", "vmbr", "kube", "br-")


@dataclass(frozen=True)
class MountInfo:
    """Host mount table entry enriched with os.statvfs capacities."""

    device: str
    mount_point: str
    fs_type: str
    total_bytes: int
    used_bytes: int
    free_bytes: int
    total_mib: int


@dataclass
class E2EConfig:
    """Resolved binary/tool configuration for E2E test execution."""

    general_bin: str = DEFAULT_PATHS["GENERAL_BIN"]
    router_bin: str = DEFAULT_PATHS["ROUTER_BIN"]
    router_mipsle_bin: str = DEFAULT_PATHS["ROUTER_MIPSLE_BIN"]
    router_mipsle_upx_bin: str = DEFAULT_PATHS["ROUTER_MIPSLE_UPX_BIN"]
    general_mipsle_bin: str = DEFAULT_PATHS["GENERAL_MIPSLE_BIN"]
    general_mipsle_upx_bin: str = DEFAULT_PATHS["GENERAL_MIPSLE_UPX_BIN"]
    dist_dir: str = DEFAULT_PATHS["DIST_DIR"]
    scripts_dir: str = DEFAULT_PATHS["SCRIPTS_DIR"]
    stat_server_bin: str = DEFAULT_PATHS["STAT_SERVER_BIN"]
    qemu_bin: str = DEFAULT_PATHS["QEMU_BIN"]
    objdump_bin: str = DEFAULT_PATHS["OBJDUMP_BIN"]
    verbose: bool = False

    @classmethod
    def from_env_and_args(
        cls,
        args: object | None = None,
        env: Mapping[str, str] | None = None,
    ) -> "E2EConfig":
        """Build E2EConfig with strict precedence: CLI arg > env var > PROJECT.md default."""
        env_map = os.environ if env is None else env

        def pick(attr: str, env_key: str) -> str:
            cli_val = getattr(args, attr, None) if args is not None else None
            if cli_val:
                return str(cli_val)
            env_val = env_map.get(env_key)
            if env_val:
                return str(env_val)
            return DEFAULT_PATHS[env_key]

        verbose = bool(getattr(args, "verbose", False)) if args is not None else False
        return cls(
            general_bin=pick("general_bin", "GENERAL_BIN"),
            router_bin=pick("router_bin", "ROUTER_BIN"),
            router_mipsle_bin=pick("router_mipsle_bin", "ROUTER_MIPSLE_BIN"),
            router_mipsle_upx_bin=pick("router_mipsle_upx_bin", "ROUTER_MIPSLE_UPX_BIN"),
            general_mipsle_bin=pick("general_mipsle_bin", "GENERAL_MIPSLE_BIN"),
            general_mipsle_upx_bin=pick("general_mipsle_upx_bin", "GENERAL_MIPSLE_UPX_BIN"),
            dist_dir=pick("dist_dir", "DIST_DIR"),
            scripts_dir=pick("scripts_dir", "SCRIPTS_DIR"),
            stat_server_bin=pick("stat_server_bin", "STAT_SERVER_BIN"),
            qemu_bin=pick("qemu_bin", "QEMU_BIN"),
            objdump_bin=pick("objdump_bin", "OBJDUMP_BIN"),
            verbose=verbose,
        )

    def require_binary(self, path: str, label: str = "binary") -> str:
        """Return path if it is an executable regular file, else raise MissingBinaryError."""
        if not path or not os.path.isfile(path):
            raise MissingBinaryError(
                f"MISSING REQUIRED BINARY [{label}]: {path!r} does not exist"
            )
        if not os.access(path, os.X_OK):
            raise MissingBinaryError(
                f"MISSING REQUIRED BINARY [{label}]: {path!r} is not executable"
            )
        return os.path.abspath(path)

    def require_file(self, path: str, label: str = "file") -> str:
        """Return path if it is an existing regular file, else raise MissingBinaryError."""
        if not path or not os.path.isfile(path):
            raise MissingBinaryError(
                f"MISSING REQUIRED FILE [{label}]: {path!r} does not exist"
            )
        return os.path.abspath(path)

    def require_dir(self, path: str, label: str = "directory") -> str:
        """Return path if it is an existing directory, else raise MissingBinaryError."""
        if not path or not os.path.isdir(path):
            raise MissingBinaryError(
                f"MISSING REQUIRED DIR [{label}]: {path!r} does not exist"
            )
        return os.path.abspath(path)

    def require_tool(
        self,
        tool_spec: str,
        label: str = "tool",
        fallbacks: Sequence[str] = (),
    ) -> str:
        """Resolve an executable tool path or raise MissingToolError (never silently skip)."""
        if not tool_spec:
            raise MissingToolError(f"MISSING REQUIRED TOOL [{label}]: empty tool path")
        if os.sep in tool_spec or (os.altsep and os.altsep in tool_spec):
            if os.path.isfile(tool_spec) and os.access(tool_spec, os.X_OK):
                return os.path.abspath(tool_spec)
            raise MissingToolError(
                f"MISSING REQUIRED TOOL [{label}]: {tool_spec!r} not found or not executable"
            )
        found = shutil.which(tool_spec)
        if found:
            return os.path.abspath(found)
        for fb in fallbacks:
            found_fb = shutil.which(fb)
            if found_fb:
                return os.path.abspath(found_fb)
        tried = ", ".join([tool_spec, *fallbacks])
        raise MissingToolError(
            f"MISSING REQUIRED TOOL [{label}]: none of [{tried}] found on PATH"
        )

    def require_general(self) -> str:
        return self.require_binary(self.general_bin, "GENERAL_BIN")

    def require_router(self) -> str:
        return self.require_binary(self.router_bin, "ROUTER_BIN")

    def require_router_mipsle(self) -> str:
        return self.require_binary(self.router_mipsle_bin, "ROUTER_MIPSLE_BIN")

    def require_router_mipsle_upx(self) -> str:
        return self.require_binary(self.router_mipsle_upx_bin, "ROUTER_MIPSLE_UPX_BIN")

    def require_general_mipsle(self) -> str:
        return self.require_binary(self.general_mipsle_bin, "GENERAL_MIPSLE_BIN")

    def require_general_mipsle_upx(self) -> str:
        return self.require_binary(self.general_mipsle_upx_bin, "GENERAL_MIPSLE_UPX_BIN")

    def require_stat_server(self) -> str:
        return self.require_binary(self.stat_server_bin, "STAT_SERVER_BIN")

    def require_dist_dir(self) -> str:
        return self.require_dir(self.dist_dir, "DIST_DIR")

    def require_scripts_dir(self) -> str:
        return self.require_dir(self.scripts_dir, "SCRIPTS_DIR")

    def require_qemu(self) -> str:
        fallbacks = ("qemu-mipsel-static",) if self.qemu_bin == "qemu-mipsel" else ()
        return self.require_tool(self.qemu_bin, "QEMU_BIN", fallbacks=fallbacks)

    def require_objdump(self) -> str:
        return self.require_tool(self.objdump_bin, "OBJDUMP_BIN")

    def require_openssl(self) -> str:
        return self.require_tool("openssl", "openssl")

    def require_sh(self) -> str:
        return self.require_tool("sh", "sh")


def format_host_port(host: str, port: int) -> str:
    """Format host:port safely for both IPv4/hostnames and IPv6 literals."""
    if ":" in host and not (host.startswith("[") and host.endswith("]")):
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def detect_ipv6_loopback() -> bool:
    """Return True if IPv6 loopback (::1) can be bound locally."""
    if not socket.has_ipv6:
        return False
    sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        sock.bind(("::1", 0))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def _can_bind_ipv4(ip: str) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((ip, 0))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def discover_non_loopback_ip() -> Optional[str]:
    """Discover a locally bindable non-loopback IPv4 address (for Go proxy bypass safety).

    Go's httpproxy.Config automatically bypasses 127.0.0.0/8 and localhost even when
    NO_PROXY is empty. Binding proxy targets to a non-loopback local IP guarantees
    --proxy is honored and --no-proxy <ip> genuinely tests bypass.
    """
    candidates: list[str] = []

    # UDP connect() never transmits packets; it queries kernel route table for egress IP.
    for probe_ip in ("192.0.2.1", "198.51.100.1", "10.255.255.1"):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect((probe_ip, 80))
            local_ip = sock.getsockname()[0]
            if local_ip and not local_ip.startswith("127.") and local_ip != "0.0.0.0":
                candidates.append(local_ip)
        except OSError:
            pass
        finally:
            sock.close()

    # Fallback: inspect /proc/net/fib_trie for local unicast addresses
    try:
        with open("/proc/net/fib_trie", "r", encoding="utf-8") as fh:
            lines = fh.readlines()
        for idx, line in enumerate(lines):
            if "/32 host LOCAL" in line and idx > 0:
                m = re.search(r"(\d+\.\d+\.\d+\.\d+)", lines[idx - 1])
                if m:
                    ip = m.group(1)
                    if not ip.startswith("127.") and ip != "0.0.0.0":
                        candidates.append(ip)
    except OSError:
        pass

    seen: set[str] = set()
    for ip in candidates:
        if ip in seen:
            continue
        seen.add(ip)
        if _can_bind_ipv4(ip):
            return ip
    return None


def discover_host_net_ifaces() -> dict[str, tuple[int, int]]:
    """Parse /proc/net/dev and return {iface_name: (rx_bytes, tx_bytes)}."""
    result: dict[str, tuple[int, int]] = {}
    with open("/proc/net/dev", "r", encoding="utf-8") as fh:
        for line in fh.readlines()[2:]:
            if ":" not in line:
                continue
            iface_raw, rest = line.split(":", 1)
            iface = iface_raw.strip()
            cols = rest.split()
            if len(cols) >= 9:
                try:
                    rx_bytes = int(cols[0])
                    tx_bytes = int(cols[8])
                    result[iface] = (rx_bytes, tx_bytes)
                except ValueError:
                    continue
    return result


def pick_active_net_iface(
    exclude_substrings: Sequence[str] = DEFAULT_EXCLUDE_IFACES,
) -> Optional[tuple[str, int, int]]:
    """Return (iface, rx_bytes, tx_bytes) for the most active non-excluded interface."""
    ifaces = discover_host_net_ifaces()
    best: Optional[tuple[str, int, int]] = None
    best_total = 0
    for name, (rx, tx) in ifaces.items():
        if any(sub in name for sub in exclude_substrings):
            continue
        total = rx + tx
        if total > best_total:
            best_total = total
            best = (name, rx, tx)
    return best


def _unescape_mount_path(raw: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), raw)


def discover_host_mounts() -> list[MountInfo]:
    """Parse /proc/mounts and enrich each accessible mount with os.statvfs metrics."""
    mounts: list[MountInfo] = []
    with open("/proc/mounts", "r", encoding="utf-8") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) < 3:
                continue
            dev = _unescape_mount_path(parts[0])
            mp = _unescape_mount_path(parts[1])
            fs = parts[2]
            try:
                st = os.statvfs(mp)
            except OSError:
                continue
            frsize = st.f_frsize or st.f_bsize or 4096
            total = st.f_blocks * frsize
            free = st.f_bfree * frsize
            avail = st.f_bavail * frsize
            used = max(0, total - free)
            mounts.append(
                MountInfo(
                    device=dev,
                    mount_point=mp,
                    fs_type=fs,
                    total_bytes=total,
                    used_bytes=used,
                    free_bytes=avail,
                    total_mib=total // (1024 * 1024),
                )
            )
    return mounts


def discover_host_meminfo() -> dict[str, int]:
    """Parse /proc/meminfo into {key: kib_int}."""
    info: dict[str, int] = {}
    with open("/proc/meminfo", "r", encoding="utf-8") as fh:
        for line in fh:
            if ":" not in line:
                continue
            key, val = line.split(":", 1)
            tokens = val.strip().split()
            if tokens:
                try:
                    info[key.strip()] = int(tokens[0])
                except ValueError:
                    continue
    return info


def discover_host_uptime() -> float:
    """Return host uptime in seconds from /proc/uptime."""
    with open("/proc/uptime", "r", encoding="utf-8") as fh:
        return float(fh.read().split()[0])


def discover_host_loadavg() -> tuple[float, float, float]:
    """Return (load_1, load_5, load_15) from /proc/loadavg."""
    with open("/proc/loadavg", "r", encoding="utf-8") as fh:
        parts = fh.read().split()
        return (float(parts[0]), float(parts[1]), float(parts[2]))


def discover_host_proc_count() -> int:
    """Count numeric PID directories currently visible in /proc."""
    return sum(1 for entry in os.listdir("/proc") if entry.isdigit())
