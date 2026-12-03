#!/bin/sh
# Reproducible Side-by-Side Empirical Comparison Harness
# Compares Go (General + Router, amd64 + mipsle-softfloat Raw/UPX under qemu-mipsel -cpu 24KEc)
# against unmodified upstream Rust stat_client on the same real unmodified stat_server.
#
# Strict POSIX /bin/sh (dash compatible). Zero host pollution: all servers, clients,
# certs, BusyBox shims, and sys_id files run inside an isolated mktemp -d cleaned on exit.

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)

OUT_DIR="$REPO_ROOT/docs/benchmark_results"
DIST_DIR="$REPO_ROOT/dist"
UPSTREAM_BIN_DIR="/home/antigravity/upstream_ref/bin"
QEMU_BIN=""

usage() {
	printf 'Usage: %s [OPTIONS]\n' "$0"
	printf '  --out-dir DIR           Output directory (default: %s)\n' "$OUT_DIR"
	printf '  --dist-dir DIR          Built Go binaries dir (default: %s)\n' "$DIST_DIR"
	printf '  --upstream-bin-dir DIR  Upstream Rust binaries dir (default: %s)\n' "$UPSTREAM_BIN_DIR"
	printf '  --qemu-bin PATH         Path to qemu-mipsel (default: auto-detect)\n'
	printf '  -h, --help              Show this help\n'
}

while [ $# -gt 0 ]; do
	case "$1" in
		--out-dir)
			[ $# -ge 2 ] || { printf 'ERROR: --out-dir requires an argument\n' >&2; exit 2; }
			OUT_DIR="$2"
			shift 2
			;;
		--dist-dir)
			[ $# -ge 2 ] || { printf 'ERROR: --dist-dir requires an argument\n' >&2; exit 2; }
			DIST_DIR="$2"
			shift 2
			;;
		--upstream-bin-dir)
			[ $# -ge 2 ] || { printf 'ERROR: --upstream-bin-dir requires an argument\n' >&2; exit 2; }
			UPSTREAM_BIN_DIR="$2"
			shift 2
			;;
		--qemu-bin)
			[ $# -ge 2 ] || { printf 'ERROR: --qemu-bin requires an argument\n' >&2; exit 2; }
			QEMU_BIN="$2"
			shift 2
			;;
		-h|--help)
			usage
			exit 0
			;;
		*)
			printf 'ERROR: unknown option: %s\n' "$1" >&2
			usage >&2
			exit 2
			;;
	esac
done

if [ -z "$QEMU_BIN" ]; then
	if command -v qemu-mipsel >/dev/null 2>&1; then
		QEMU_BIN=$(command -v qemu-mipsel)
	elif command -v qemu-mipsel-static >/dev/null 2>&1; then
		QEMU_BIN=$(command -v qemu-mipsel-static)
	fi
fi

# Verify required tools
for _tool in python3 openssl curl stat sha256sum wc timeout awk sed; do
	if ! command -v "$_tool" >/dev/null 2>&1; then
		printf 'ERROR: required tool not found in PATH: %s\n' "$_tool" >&2
		exit 1
	fi
done

if [ -z "$QEMU_BIN" ] || [ ! -x "$QEMU_BIN" ]; then
	printf 'ERROR: qemu-mipsel not found or not executable\n' >&2
	exit 1
fi

STAT_SERVER_BIN="$UPSTREAM_BIN_DIR/stat_server"
RUST_RAW_BIN="$UPSTREAM_BIN_DIR/stat_client_rust_x86_64"
RUST_UPX_BIN="$UPSTREAM_BIN_DIR/stat_client_rust_x86_64_upx"

GO_GEN_AMD64_RAW="$DIST_DIR/stat_client-general-linux-amd64"
GO_RTR_AMD64_RAW="$DIST_DIR/stat_client-router-linux-amd64"
GO_GEN_MIPS_RAW="$DIST_DIR/stat_client-general-linux-mipsle-softfloat"
GO_RTR_MIPS_RAW="$DIST_DIR/stat_client-router-linux-mipsle-softfloat"
GO_GEN_MIPS_UPX="$DIST_DIR/stat_client-general-linux-mipsle-softfloat-upx"
GO_RTR_MIPS_UPX="$DIST_DIR/stat_client-router-linux-mipsle-softfloat-upx"

for _bin in \
	"$STAT_SERVER_BIN" "$RUST_RAW_BIN" "$RUST_UPX_BIN" \
	"$GO_GEN_AMD64_RAW" "$GO_RTR_AMD64_RAW" \
	"$GO_GEN_MIPS_RAW" "$GO_RTR_MIPS_RAW" \
	"$GO_GEN_MIPS_UPX" "$GO_RTR_MIPS_UPX"; do
	if [ ! -x "$_bin" ]; then
		printf 'ERROR: required binary missing or not executable: %s\n' "$_bin" >&2
		exit 1
	fi
done

mkdir -p "$OUT_DIR"
OUT_DIR=$(CDPATH='' cd -- "$OUT_DIR" && pwd)
DIST_DIR=$(CDPATH='' cd -- "$DIST_DIR" && pwd)
UPSTREAM_BIN_DIR=$(CDPATH='' cd -- "$UPSTREAM_BIN_DIR" && pwd)

# Re-resolve binary paths after canonicalizing dirs
STAT_SERVER_BIN="$UPSTREAM_BIN_DIR/stat_server"
RUST_RAW_BIN="$UPSTREAM_BIN_DIR/stat_client_rust_x86_64"
RUST_UPX_BIN="$UPSTREAM_BIN_DIR/stat_client_rust_x86_64_upx"
GO_GEN_AMD64_RAW="$DIST_DIR/stat_client-general-linux-amd64"
GO_RTR_AMD64_RAW="$DIST_DIR/stat_client-router-linux-amd64"
GO_GEN_MIPS_RAW="$DIST_DIR/stat_client-general-linux-mipsle-softfloat"
GO_RTR_MIPS_RAW="$DIST_DIR/stat_client-router-linux-mipsle-softfloat"
GO_GEN_MIPS_UPX="$DIST_DIR/stat_client-general-linux-mipsle-softfloat-upx"
GO_RTR_MIPS_UPX="$DIST_DIR/stat_client-router-linux-mipsle-softfloat-upx"

WORKDIR=$(mktemp -d "${TMPDIR:-/tmp}/ssr_bench.XXXXXX")
chmod 700 "$WORKDIR"
TRACKED_PIDS=""
PHASE_PIDS=""
LAST_BG_PID=""

stop_pids() {
	for _p in "$@"; do
		if [ -n "$_p" ] && kill -0 "$_p" 2>/dev/null; then
			kill -TERM "$_p" 2>/dev/null || true
		fi
	done
	sleep 0.3
	for _p in "$@"; do
		if [ -n "$_p" ] && kill -0 "$_p" 2>/dev/null; then
			kill -KILL "$_p" 2>/dev/null || true
		fi
	done
	for _p in "$@"; do
		if [ -n "$_p" ]; then
			wait "$_p" 2>/dev/null || true
		fi
	done
}

cleanup() {
	_rc=$?
	# Intentional word splitting of space-delimited numeric PIDs
	# shellcheck disable=SC2086
	stop_pids $TRACKED_PIDS
	if [ -n "${WORKDIR:-}" ] && [ -d "$WORKDIR" ]; then
		rm -rf "$WORKDIR"
	fi
	exit "$_rc"
}
trap cleanup EXIT INT TERM

stop_phase_pids() {
	# shellcheck disable=SC2086
	stop_pids $PHASE_PIDS
	PHASE_PIDS=""
	TRACKED_PIDS=""
}

# start_bg_in_dir <cwd> <stdout> <stderr> <cmd...>
start_bg_in_dir() {
	_dir="$1"
	_out="$2"
	_err="$3"
	shift 3
	mkdir -p "$_dir"
	(
		cd "$_dir" || exit 127
		exec "$@"
	) >"$_out" 2>"$_err" </dev/null &
	LAST_BG_PID=$!
	TRACKED_PIDS="$TRACKED_PIDS $LAST_BG_PID"
	PHASE_PIDS="$PHASE_PIDS $LAST_BG_PID"
}

# Resolve amd64 UPX binaries (from dist/ if shipped, otherwise ephemeral control in WORKDIR)
AMD64_UPX_SOURCE="dist"
if [ -x "$DIST_DIR/stat_client-general-linux-amd64-upx" ] && [ -x "$DIST_DIR/stat_client-router-linux-amd64-upx" ]; then
	GO_GEN_AMD64_UPX="$DIST_DIR/stat_client-general-linux-amd64-upx"
	GO_RTR_AMD64_UPX="$DIST_DIR/stat_client-router-linux-amd64-upx"
else
	AMD64_UPX_SOURCE="ephemeral_upx_control"
	mkdir -p "$WORKDIR/amd64_upx"
	GO_GEN_AMD64_UPX="$WORKDIR/amd64_upx/stat_client-general-linux-amd64-upx"
	GO_RTR_AMD64_UPX="$WORKDIR/amd64_upx/stat_client-router-linux-amd64-upx"
	upx -q --best --lzma -o "$GO_GEN_AMD64_UPX" "$GO_GEN_AMD64_RAW"
	upx -q --best --lzma -o "$GO_RTR_AMD64_UPX" "$GO_RTR_AMD64_RAW"
	chmod 0755 "$GO_GEN_AMD64_UPX" "$GO_RTR_AMD64_UPX"
fi

# Generate self-contained stdlib Python helper inside $WORKDIR (auto-deleted on exit)
HELPER="$WORKDIR/bench_helper.py"
cat <<'PYEOF' > "$HELPER"
#!/usr/bin/env python3
import base64
import glob
import hashlib
import html
import http.client
import http.server
import json
import os
import re
import socket
import socketserver
import statistics
import sys
import threading
import time
import urllib.error
import urllib.request


NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http_get_bytes(url, headers=None, timeout=5.0):
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    with NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
        return resp.status, resp.read()


def http_post_json(url, payload, timeout=5.0):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def cmd_alloc_ports(args):
    n = int(args[0])
    socks = []
    ports = []
    try:
        for _ in range(n):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            ports.append(s.getsockname()[1])
            socks.append(s)
    finally:
        for s in socks:
            s.close()
    print(" ".join(str(p) for p in ports))


def cmd_wait_server(args):
    port = int(args[0])
    timeout_s = float(args[1])
    deadline = time.monotonic() + timeout_s
    url = f"http://127.0.0.1:{port}/json/stats.json"
    last_err = None
    while time.monotonic() < deadline:
        try:
            status, body = http_get_bytes(url, timeout=1.5)
            if status == 200:
                json.loads(body.decode("utf-8"))
                return
        except Exception as e:
            last_err = e
        time.sleep(0.15)
    sys.stderr.write(f"ERROR: stat_server on port {port} not ready in {timeout_s}s: {last_err}\n")
    sys.exit(1)


def find_host(servers, spec):
    if spec.startswith("alias:"):
        target = spec[6:]
        for s in servers:
            if s.get("alias") == target:
                return s
        return None
    for s in servers:
        if s.get("name") == spec:
            return s
    return None


def cmd_wait_hosts(args):
    port = int(args[0])
    timeout_s = float(args[1])
    min_ticks = int(args[2])
    hosts = args[3:]
    seen_ts = {h: set() for h in hosts}
    deadline = time.monotonic() + timeout_s
    url = f"http://127.0.0.1:{port}/json/stats.json"
    first_online_t = {}
    t_start = time.monotonic()

    while time.monotonic() < deadline:
        try:
            status, body = http_get_bytes(url, timeout=2.0)
            if status == 200:
                data = json.loads(body.decode("utf-8"))
                servers = data.get("servers", [])
                all_ok = True
                for h in hosts:
                    rec = find_host(servers, h)
                    if rec and rec.get("online4") and int(rec.get("latest_ts", 0)) > 0:
                        ts = int(rec["latest_ts"])
                        seen_ts[h].add(ts)
                        if h not in first_online_t:
                            first_online_t[h] = round(time.monotonic() - t_start, 3)
                    if len(seen_ts[h]) < min_ticks:
                        all_ok = False
                if all_ok:
                    print(json.dumps({"ok": True, "first_online_sec": first_online_t}))
                    return
        except Exception:
            pass
        time.sleep(0.25)

    missing = {h: len(seen_ts[h]) for h in hosts if len(seen_ts[h]) < min_ticks}
    sys.stderr.write(f"ERROR: timed out waiting for hosts on port {port}: {missing}\n")
    sys.exit(1)


def get_admin_token(port, user, password):
    status, data = http_post_json(
        f"http://127.0.0.1:{port}/api/admin/authorize",
        {"username": user, "password": password},
        timeout=3.0,
    )
    if status != 200 or "access_token" not in data:
        raise RuntimeError(f"admin authorize failed: status={status} data={data}")
    return data["access_token"]


def cmd_wait_admin_sysinfo(args):
    port = int(args[0])
    admin_user = args[1]
    admin_pass = args[2]
    timeout_s = float(args[3])
    hosts = args[4:]
    deadline = time.monotonic() + timeout_s
    token = get_admin_token(port, admin_user, admin_pass)
    url = f"http://127.0.0.1:{port}/api/admin/stats.json"
    headers = {"Authorization": f"Bearer {token}"}

    while time.monotonic() < deadline:
        try:
            status, body = http_get_bytes(url, headers=headers, timeout=2.0)
            if status == 200:
                data = json.loads(body.decode("utf-8"))
                servers = data.get("servers", [])
                all_ok = True
                for h in hosts:
                    rec = find_host(servers, h)
                    if not (
                        rec
                        and rec.get("online4")
                        and int(rec.get("latest_ts", 0)) > 0
                        and isinstance(rec.get("sys_info"), dict)
                    ):
                        all_ok = False
                        break
                if all_ok:
                    return
        except Exception:
            pass
        time.sleep(0.3)

    sys.stderr.write(f"ERROR: timed out waiting for admin sys_info on port {port} for {hosts}\n")
    sys.exit(1)


def cmd_fetch_server_views(args):
    port = int(args[0])
    admin_user = args[1]
    admin_pass = args[2]
    out_stats = args[3]
    out_admin = args[4]
    out_detail = args[5]

    st1, body1 = http_get_bytes(f"http://127.0.0.1:{port}/json/stats.json", timeout=5.0)
    if st1 != 200:
        raise RuntimeError(f"/json/stats.json HTTP {st1}")
    with open(out_stats, "wb") as f:
        f.write(body1)

    token = get_admin_token(port, admin_user, admin_pass)
    st2, body2 = http_get_bytes(
        f"http://127.0.0.1:{port}/api/admin/stats.json",
        headers={"Authorization": f"Bearer {token}"},
        timeout=5.0,
    )
    if st2 != 200:
        raise RuntimeError(f"/api/admin/stats.json HTTP {st2}")
    with open(out_admin, "wb") as f:
        f.write(body2)

    basic = base64.b64encode(f"{admin_user}:{admin_pass}".encode("utf-8")).decode("ascii")
    st3, body3 = http_get_bytes(
        f"http://127.0.0.1:{port}/detail",
        headers={"Authorization": f"Basic {basic}"},
        timeout=5.0,
    )
    if st3 != 200:
        raise RuntimeError(f"/detail HTTP {st3}")
    with open(out_detail, "wb") as f:
        f.write(body3)


def decode_varint(buf, idx):
    shift = 0
    val = 0
    while idx < len(buf):
        b = buf[idx]
        idx += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, idx
        shift += 7
        if shift > 70:
            raise ValueError("varint overflow")
    raise ValueError("truncated varint")


def parse_proto3_stat_request(raw):
    idx = 0
    n = len(raw)
    name = ""
    alias = ""
    has_sys_info = False
    has_ip_info = False
    disk_count = 0
    forbidden_tag5_count = 0
    tags_seen = []

    while idx < n:
        key, idx = decode_varint(raw, idx)
        field_num = key >> 3
        wire_type = key & 0x07
        tags_seen.append(field_num)
        if field_num == 5:
            forbidden_tag5_count += 1
        if wire_type == 0:
            _, idx = decode_varint(raw, idx)
        elif wire_type == 1:
            idx += 8
        elif wire_type == 2:
            length, idx = decode_varint(raw, idx)
            end = idx + length
            if end > n:
                raise ValueError("truncated length-delimited field")
            chunk = raw[idx:end]
            idx = end
            if field_num == 1:
                name = chunk.decode("utf-8", errors="replace")
            elif field_num == 37:
                has_sys_info = True
            elif field_num == 38:
                has_ip_info = True
            elif field_num == 40:
                alias = chunk.decode("utf-8", errors="replace")
            elif field_num == 46:
                disk_count += 1
        elif wire_type == 5:
            idx += 4
        else:
            raise ValueError(f"unsupported wire_type {wire_type}")

    return {
        "host_name": name,
        "alias": alias,
        "has_sys_info": has_sys_info,
        "has_ip_info": has_ip_info,
        "disk_count": disk_count,
        "forbidden_tag5_count": forbidden_tag5_count,
        "field_count": len(tags_seen),
    }


def cmd_wire_tap(args):
    listen_port = int(args[0])
    upstream_port = int(args[1])
    phase_label = args[2]
    jsonl_path = args[3]
    lock = threading.Lock()

    class ThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    class TapHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *a):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            ctype = self.headers.get("Content-Type", "")
            cenc = self.headers.get("Content-Encoding", "")
            ssr_auth = self.headers.get("ssr-auth", "")

            fwd_headers = {}
            for k in ("Authorization", "Content-Type", "Content-Encoding", "ssr-auth", "User-Agent"):
                v = self.headers.get(k)
                if v is not None:
                    fwd_headers[k] = v

            conn = http.client.HTTPConnection("127.0.0.1", upstream_port, timeout=5.0)
            try:
                conn.request("POST", self.path, body=body, headers=fwd_headers)
                resp = conn.getresponse()
                resp_body = resp.read()
                resp_status = resp.status
                resp_ctype = resp.getheader("Content-Type", "application/json")
            finally:
                conn.close()

            meta = {
                "ts": round(time.time(), 3),
                "phase": phase_label,
                "path": self.path,
                "status": resp_status,
                "content_type": ctype,
                "content_encoding": cenc,
                "ssr_auth": ssr_auth,
                "body_bytes": len(body),
            }

            if "application/json" in ctype.lower():
                meta["wire_format"] = "json"
                try:
                    obj = json.loads(body.decode("utf-8"))
                    meta["host_name"] = obj.get("name", "")
                    meta["alias"] = obj.get("alias", "")
                    meta["has_sys_info"] = obj.get("sys_info") is not None
                    meta["has_ip_info"] = obj.get("ip_info") is not None
                    disks = obj.get("disks")
                    meta["disk_count"] = len(disks) if isinstance(disks, list) else 0
                    meta["forbidden_tag5_count"] = 0
                    meta["parse_ok"] = True
                except Exception as e:
                    meta["parse_ok"] = False
                    meta["parse_err"] = str(e)
            else:
                meta["wire_format"] = "protobuf"
                try:
                    pb = parse_proto3_stat_request(body)
                    meta.update(pb)
                    meta["parse_ok"] = True
                except Exception as e:
                    meta["parse_ok"] = False
                    meta["parse_err"] = str(e)

            with lock:
                with open(jsonl_path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(meta) + "\n")
                    f.flush()

            self.send_response(resp_status)
            self.send_header("Content-Type", resp_ctype)
            self.send_header("Content-Length", str(len(resp_body)))
            self.end_headers()
            self.wfile.write(resp_body)

    srv = ThreadingServer(("127.0.0.1", listen_port), TapHandler)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


def read_proc_status(pid):
    res = {}
    with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
        for line in f:
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            k = k.strip()
            v = v.strip()
            if k in ("VmRSS", "VmHWM", "VmSize", "RssAnon", "RssFile", "RssShmem"):
                m = re.match(r"^(\d+)\s+kB", v)
                if m:
                    res[k] = int(m.group(1))
            elif k == "Threads":
                res[k] = int(v)
    return res


def cmd_sample_memory(args):
    pid = int(args[0])
    http_port = int(args[1])
    host = args[2]
    num_samples = int(args[3])
    interval_s = float(args[4])
    label = args[5]
    exec_mode = args[6]
    includes_qemu = args[7].lower() == "true"
    binary_path = args[8]
    out_json = args[9]

    url = f"http://127.0.0.1:{http_port}/json/stats.json"
    deadline = time.monotonic() + 30.0
    seen_ts = set()

    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            sys.stderr.write(f"ERROR: process {pid} ({label}) exited before reaching steady state\n")
            sys.exit(1)
        try:
            st, body = http_get_bytes(url, timeout=2.0)
            if st == 200:
                data = json.loads(body.decode("utf-8"))
                rec = find_host(data.get("servers", []), host)
                if rec and rec.get("online4") and int(rec.get("latest_ts", 0)) > 0:
                    seen_ts.add(int(rec["latest_ts"]))
                    if len(seen_ts) >= 3:
                        break
        except Exception:
            pass
        time.sleep(0.25)

    if len(seen_ts) < 3:
        sys.stderr.write(f"ERROR: host {host} ({label}) did not reach 3 distinct reports within 30s (got {len(seen_ts)})\n")
        sys.exit(1)

    with open(f"/proc/{pid}/comm", "r", encoding="utf-8") as f:
        comm = f.read().strip()

    samples = []
    for i in range(num_samples):
        if i > 0:
            time.sleep(interval_s)
        os.kill(pid, 0)
        s = read_proc_status(pid)
        s["ts"] = round(time.time(), 3)
        samples.append(s)

    # Confirm still advancing
    st_end, body_end = http_get_bytes(url, timeout=2.0)
    end_ts = 0
    if st_end == 200:
        rec = find_host(json.loads(body_end.decode("utf-8")).get("servers", []), host)
        if rec:
            end_ts = int(rec.get("latest_ts", 0))

    rss_vals = [x.get("VmRSS", 0) for x in samples]
    hwm_vals = [x.get("VmHWM", 0) for x in samples]
    final = samples[-1]

    result = {
        "label": label,
        "host": host,
        "binary": binary_path,
        "binary_bytes": os.path.getsize(binary_path),
        "execution_mode": exec_mode,
        "includes_qemu_overhead": includes_qemu,
        "pid": pid,
        "comm": comm,
        "steady_state_ticks_before_sample": len(seen_ts),
        "final_latest_ts": end_ts,
        "samples": samples,
        "vm_rss_kib_median": int(statistics.median(rss_vals)),
        "vm_rss_mib_median": round(statistics.median(rss_vals) / 1024.0, 2),
        "vm_rss_kib_final": final.get("VmRSS", 0),
        "vm_rss_mib_final": round(final.get("VmRSS", 0) / 1024.0, 2),
        "vm_hwm_kib_max": max(hwm_vals),
        "vm_hwm_mib_max": round(max(hwm_vals) / 1024.0, 2),
        "rss_anon_kib_final": final.get("RssAnon", 0),
        "rss_anon_mib_final": round(final.get("RssAnon", 0) / 1024.0, 2),
        "rss_file_kib_final": final.get("RssFile", 0),
        "rss_file_mib_final": round(final.get("RssFile", 0) / 1024.0, 2),
        "vm_size_kib_final": final.get("VmSize", 0),
        "threads_final": final.get("Threads", 0),
    }
    if includes_qemu:
        result["caveat"] = (
            "Measured on host qemu-mipsel (-cpu 24KEc) user-mode emulator PID; "
            "includes QEMU TCG JIT code cache and translation overhead and MUST NOT "
            "be interpreted as bare-metal MT7620 RAM."
        )

    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)


def cmd_scenario1_report(args):
    dist_dir = args[0]
    upstream_dir = args[1]
    go_gen_amd64_upx = args[2]
    go_rtr_amd64_upx = args[3]
    amd64_upx_source = args[4]
    out_json = args[5]

    dist_files = sorted(glob.glob(os.path.join(dist_dir, "stat_client-*")))
    dist_entries = []
    by_name = {}
    for p in dist_files:
        name = os.path.basename(p)
        sz = os.path.getsize(p)
        entry = {
            "name": name,
            "path": p,
            "bytes": sz,
            "mib": round(sz / 1048576.0, 2),
            "sha256": sha256_file(p),
            "is_upx": name.endswith("-upx"),
            "source": "dist",
        }
        dist_entries.append(entry)
        by_name[name] = entry

    def ensure_entry(name, path, src):
        if name in by_name:
            return by_name[name]
        sz = os.path.getsize(path)
        return {
            "name": name,
            "path": path,
            "bytes": sz,
            "mib": round(sz / 1048576.0, 2),
            "sha256": sha256_file(path),
            "is_upx": True,
            "source": src,
        }

    go_gen_amd64_upx_ent = ensure_entry(
        "stat_client-general-linux-amd64-upx", go_gen_amd64_upx, amd64_upx_source
    )
    go_rtr_amd64_upx_ent = ensure_entry(
        "stat_client-router-linux-amd64-upx", go_rtr_amd64_upx, amd64_upx_source
    )

    rust_raw_p = os.path.join(upstream_dir, "stat_client_rust_x86_64")
    rust_upx_p = os.path.join(upstream_dir, "stat_client_rust_x86_64_upx")
    stat_srv_p = os.path.join(upstream_dir, "stat_server")

    upstream_entries = {}
    for key, p in [
        ("rust_x86_64_raw", rust_raw_p),
        ("rust_x86_64_upx", rust_upx_p),
        ("stat_server_v181", stat_srv_p),
    ]:
        sz = os.path.getsize(p)
        upstream_entries[key] = {
            "name": os.path.basename(p),
            "path": p,
            "bytes": sz,
            "mib": round(sz / 1048576.0, 2),
            "sha256": sha256_file(p),
        }

    def ratio_pct(num, den):
        return round((num * 100.0) / den, 2) if den else 0.0

    r_raw = upstream_entries["rust_x86_64_raw"]["bytes"]
    r_upx = upstream_entries["rust_x86_64_upx"]["bytes"]
    g_gen_amd_raw = by_name["stat_client-general-linux-amd64"]["bytes"]
    g_gen_amd_upx = go_gen_amd64_upx_ent["bytes"]
    g_rtr_amd_raw = by_name["stat_client-router-linux-amd64"]["bytes"]
    g_rtr_amd_upx = go_rtr_amd64_upx_ent["bytes"]
    g_gen_mips_raw = by_name["stat_client-general-linux-mipsle-softfloat"]["bytes"]
    g_gen_mips_upx = by_name["stat_client-general-linux-mipsle-softfloat-upx"]["bytes"]
    g_rtr_mips_raw = by_name["stat_client-router-linux-mipsle-softfloat"]["bytes"]
    g_rtr_mips_upx = by_name["stat_client-router-linux-mipsle-softfloat-upx"]["bytes"]

    comparisons = {
        "rust_x86_64_upx_vs_raw_pct": ratio_pct(r_upx, r_raw),
        "go_general_amd64_upx_vs_raw_pct": ratio_pct(g_gen_amd_upx, g_gen_amd_raw),
        "go_router_amd64_upx_vs_raw_pct": ratio_pct(g_rtr_amd_upx, g_rtr_amd_raw),
        "go_general_mipsle_upx_vs_raw_pct": ratio_pct(g_gen_mips_upx, g_gen_mips_raw),
        "go_router_mipsle_upx_vs_raw_pct": ratio_pct(g_rtr_mips_upx, g_rtr_mips_raw),
        "go_general_amd64_raw_vs_rust_raw_pct": ratio_pct(g_gen_amd_raw, r_raw),
        "go_router_amd64_raw_vs_rust_raw_pct": ratio_pct(g_rtr_amd_raw, r_raw),
        "go_general_amd64_upx_vs_rust_upx_pct": ratio_pct(g_gen_amd_upx, r_upx),
        "go_router_amd64_upx_vs_rust_upx_pct": ratio_pct(g_rtr_amd_upx, r_upx),
        "mt7620_router_upx_under_4mib": g_rtr_mips_upx < 4 * 1024 * 1024,
        "mt7620_router_raw_under_12mib": g_rtr_mips_raw < 12 * 1024 * 1024,
        "mt7620_router_upx_lt_raw": g_rtr_mips_upx < g_rtr_mips_raw,
        "mt7620_general_upx_lt_raw": g_gen_mips_upx < g_gen_mips_raw,
    }

    report = {
        "passed": all([
            len(dist_entries) >= 20,
            comparisons["mt7620_router_upx_under_4mib"],
            comparisons["mt7620_router_raw_under_12mib"],
            comparisons["mt7620_router_upx_lt_raw"],
            comparisons["mt7620_general_upx_lt_raw"],
        ]),
        "dist_binary_count": len(dist_entries),
        "dist_binaries": dist_entries,
        "amd64_upx_controls": {
            "source": amd64_upx_source,
            "general": go_gen_amd64_upx_ent,
            "router": go_rtr_amd64_upx_ent,
        },
        "upstream_binaries": upstream_entries,
        "m4_stripped_rust_control_reference": {
            "source": "/home/antigravity/upstream_ref/UPSTREAM_RUST_MT7620_EXPERIMENT.md",
            "rust_x86_64_stripped_raw_bytes": 7662776,
            "rust_x86_64_stripped_raw_mib": 7.31,
            "rust_x86_64_stripped_upx_bytes": 2105344,
            "rust_x86_64_stripped_upx_mib": 2.01,
            "note": "Ephemeral strip control from M4 for fair comparison against Go -ldflags='-s -w' alongside unmodified upstream Rust release artifacts.",
        },
        "comparisons": comparisons,
    }
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    if not report["passed"]:
        sys.exit(1)


def parse_detail_html_disks(detail_html_text):
    """Parse stat_server GET /detail prettytable into {host_name: {'alias': ..., 'disks': [...]}}."""
    text = html.unescape(detail_html_text)
    m = re.search(r"<pre[^>]*>(.*?)</pre>", text, flags=re.S | re.I)
    table_text = m.group(1) if m else text
    lines = [ln.rstrip("\r\n") for ln in table_text.splitlines() if ln.strip()]

    # Find outer header separator line like +===+===+...+===+
    sep_idx = None
    col_bounds = None
    for idx, ln in enumerate(lines):
        if re.match(r"^\+[=+]+\+$", ln.strip()):
            sep_idx = idx
            plus_positions = [i for i, ch in enumerate(ln) if ch == "+"]
            if len(plus_positions) >= 10:
                col_bounds = [
                    (plus_positions[c] + 1, plus_positions[c + 1])
                    for c in range(len(plus_positions) - 1)
                ]
            break

    if sep_idx is None or not col_bounds:
        raise ValueError("Could not locate prettytable header border in /detail HTML")

    outer_border_re = re.compile(r"^\+[-+]+\+$")
    expected_len = len(lines[sep_idx])

    blocks = []
    cur = []
    for ln in lines[sep_idx + 1:]:
        if outer_border_re.match(ln.strip()) and len(ln) == expected_len:
            if cur:
                blocks.append(cur)
                cur = []
        else:
            cur.append(ln)
    if cur:
        blocks.append(cur)

    parsed = {}
    for blk in blocks:
        # Column 1 is Id (host.name), Column 2 is alias, Column 8 is disks inner table
        id_parts = [ln[col_bounds[1][0]:col_bounds[1][1]].strip() for ln in blk if len(ln) >= col_bounds[1][1]]
        alias_parts = [ln[col_bounds[2][0]:col_bounds[2][1]].strip() for ln in blk if len(ln) >= col_bounds[2][1]]
        host_id = "".join(p for p in id_parts if p)
        host_alias = "".join(p for p in alias_parts if p)
        if not host_id:
            continue

        disk_lines = [
            ln[col_bounds[8][0]:col_bounds[8][1]].strip()
            for ln in blk
            if len(ln) >= col_bounds[8][1]
        ]
        disks = []
        for dl in disk_lines:
            if not dl.startswith("|"):
                continue
            cells = [c.strip() for c in dl.strip("|").split("|")]
            if len(cells) >= 6:
                if cells[0] == "name" and cells[1] == "mp" and cells[2] == "fs":
                    continue
                disks.append({
                    "name": cells[0],
                    "mp": cells[1],
                    "fs": cells[2],
                    "total": cells[3],
                    "used": cells[4],
                    "free": cells[5],
                })
        parsed[host_id] = {"alias": host_alias, "disks": disks}
    return parsed


def cmd_scenario3_parity(args):
    tap_jsonl = args[0]
    srvA_stats_p = args[1]
    srvA_admin_p = args[2]
    srvA_detail_p = args[3]
    srvB_stats_p = args[4]
    srvB_admin_p = args[5]
    srvB_detail_p = args[6]
    out_json = args[7]

    tap_rows = []
    with open(tap_jsonl, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                tap_rows.append(json.loads(line))

    errors = []

    # Analyze wire-tap rows
    phase_3a_summary = {}
    phase_3b_summary = {}
    for row in tap_rows:
        if not row.get("parse_ok"):
            errors.append(f"wire-tap parse failure: {row}")
            continue
        if row.get("content_encoding", "") != "":
            errors.append(f"unexpected Content-Encoding: {row}")
        if row.get("forbidden_tag5_count", 0) != 0:
            errors.append(f"forbidden Protobuf tag 5 emitted: {row}")
        key = row.get("host_name") or row.get("alias") or "unknown"
        bucket = phase_3a_summary if row.get("phase") == "3a_no_extra" else phase_3b_summary
        bucket.setdefault(key, []).append(row)

    def summarize_tap(bucket):
        out = {}
        for k in sorted(bucket.keys()):
            rows = bucket[k]
            sizes = [r["body_bytes"] for r in rows]
            last = rows[-1]
            out[k] = {
                "samples": len(rows),
                "wire_format": last["wire_format"],
                "content_type": last["content_type"],
                "content_encoding": last["content_encoding"],
                "ssr_auth": last["ssr_auth"],
                "body_bytes_min": min(sizes),
                "body_bytes_max": max(sizes),
                "body_bytes_median": int(statistics.median(sizes)),
                "has_sys_info": last["has_sys_info"],
                "has_ip_info": last["has_ip_info"],
                "disk_count": last["disk_count"],
                "forbidden_tag5_count": sum(r.get("forbidden_tag5_count", 0) for r in rows),
            }
        return out

    tap_3a = summarize_tap(phase_3a_summary)
    tap_3b = summarize_tap(phase_3b_summary)

    # Check expected 3A hosts (8 hosts: 4 clients x 2 wire formats)
    expected_3a_pairs = [
        ("rust_x86_64", "s3a_rust_pb", "s3a_rust_json"),
        ("go_general_amd64", "s3a_go_gen_pb", "s3a_go_gen_json"),
        ("go_router_amd64", "s3a_go_rtr_pb", "s3a_go_rtr_json"),
        ("go_router_mipsle_qemu", "s3a_go_mips_pb", "s3a_go_mips_json"),
    ]
    wire_ratio_table = {}
    for client_label, pb_host, js_host in expected_3a_pairs:
        if pb_host not in tap_3a or js_host not in tap_3a:
            errors.append(f"3A wire-tap missing {pb_host} or {js_host}")
            continue
        pb_b = tap_3a[pb_host]["body_bytes_median"]
        js_b = tap_3a[js_host]["body_bytes_median"]
        wire_ratio_table[client_label] = {
            "proto_bytes_median": pb_b,
            "json_bytes_median": js_b,
            "proto_vs_json_pct": round((pb_b * 100.0) / js_b, 2) if js_b else 0.0,
            "proto_disk_count": tap_3a[pb_host]["disk_count"],
            "json_disk_count": tap_3a[js_host]["disk_count"],
        }

    # Verify Server A and Server B views
    with open(srvA_stats_p, "r", encoding="utf-8") as f:
        srvA_stats = json.load(f)
    with open(srvA_admin_p, "r", encoding="utf-8") as f:
        srvA_admin = json.load(f)
    with open(srvA_detail_p, "r", encoding="utf-8") as f:
        srvA_detail = parse_detail_html_disks(f.read())

    with open(srvB_stats_p, "r", encoding="utf-8") as f:
        srvB_stats = json.load(f)
    with open(srvB_admin_p, "r", encoding="utf-8") as f:
        srvB_admin = json.load(f)
    with open(srvB_detail_p, "r", encoding="utf-8") as f:
        srvB_detail = parse_detail_html_disks(f.read())

    expected_sysinfo_keys = {
        "name",
        "version",
        "os_name",
        "os_arch",
        "os_family",
        "os_release",
        "kernel_version",
        "cpu_num",
        "cpu_brand",
        "cpu_vender_id",
        "host_name",
    }

    expected_srvA_hosts = [
        ("s3b_rust_pb", "x86_64", "rust", "http_pb"),
        ("s3b_rust_json", "x86_64", "rust", "http_json"),
        ("s3b_rust_grpc", "x86_64", "rust", "grpc_h2c"),
        ("s3b_go_gen_pb", "x86_64", "go_general", "http_pb"),
        ("s3b_go_gen_json", "x86_64", "go_general", "http_json"),
        ("s3b_go_gen_grpc", "x86_64", "go_general", "grpc_h2c"),
        ("s3b_go_rtr_pb", "x86_64", "go_router", "http_pb"),
        ("s3b_go_rtr_json", "x86_64", "go_router", "http_json"),
        ("s3b_go_rtr_grpc", "x86_64", "go_router", "grpc_h2c"),
        ("s3b_go_mips_pb", "mips", "go_router_mips", "http_pb"),
        ("s3b_go_mips_json", "mips", "go_router_mips", "http_json"),
        ("s3b_go_mips_grpc", "mips", "go_router_mips", "grpc_h2c"),
        ("alias:s3b_grp_rust", "x86_64", "rust", "group_http_pb"),
        ("alias:s3b_grp_go_gen", "x86_64", "go_general", "group_http_pb"),
        ("alias:s3b_grp_go_rtr", "x86_64", "go_router", "group_http_pb"),
    ]
    expected_srvB_hosts = [
        ("s3b_rust_mtls", "x86_64", "rust", "grpcs_mtls"),
        ("s3b_go_gen_mtls", "x86_64", "go_general", "grpcs_mtls"),
        ("s3b_go_rtr_mtls", "x86_64", "go_router", "grpcs_mtls"),
        ("s3b_go_mips_mtls", "mips", "go_router_mips", "grpcs_mtls"),
    ]

    host_snapshots = []
    public_key_sets = {}
    admin_key_sets = {}

    def verify_server_set(tag, stats_doc, admin_doc, detail_map, expected_list):
        pub_servers = stats_doc.get("servers", [])
        adm_servers = admin_doc.get("servers", [])
        for spec, want_arch, client_kind, transport in expected_list:
            pub = find_host(pub_servers, spec)
            adm = find_host(adm_servers, spec)
            if not pub:
                errors.append(f"{tag}: missing host {spec} in /json/stats.json")
                continue
            if not adm:
                errors.append(f"{tag}: missing host {spec} in /api/admin/stats.json")
                continue
            host_id = pub["name"]
            if not pub.get("online4"):
                errors.append(f"{tag}: {spec} online4 != true")
            if pub.get("si") is not False:
                errors.append(f"{tag}: {spec} si != false ({pub.get('si')})")
            if int(pub.get("latest_ts", 0)) <= 0:
                errors.append(f"{tag}: {spec} latest_ts <= 0")

            # Check non-underflow T/U/P/D
            for f_tupd in ("tcp_count", "udp_count", "process_count", "thread_count"):
                v = int(pub.get(f_tupd, 0))
                if v < 0 or v >= 1_000_000:
                    errors.append(f"{tag}: {spec} abnormal {f_tupd}={v}")

            public_key_sets[f"{tag}:{spec}"] = sorted(pub.keys())
            admin_key_sets[f"{tag}:{spec}"] = sorted(adm.keys())

            si = adm.get("sys_info")
            if not isinstance(si, dict):
                errors.append(f"{tag}: {spec} sys_info is null/missing in /api/admin/stats.json")
            else:
                got_keys = set(si.keys())
                if got_keys != expected_sysinfo_keys:
                    errors.append(f"{tag}: {spec} sys_info keys mismatch: got={sorted(got_keys)}")
                if "cpu_vendor_id" in si:
                    errors.append(f"{tag}: {spec} invalid typo key cpu_vendor_id present")
                if si.get("os_arch") != want_arch:
                    errors.append(f"{tag}: {spec} os_arch={si.get('os_arch')!r}, want {want_arch!r}")

            ip_info = adm.get("ip_info")
            if ip_info is not None and not isinstance(ip_info, dict):
                errors.append(f"{tag}: {spec} invalid ip_info type")
            elif isinstance(ip_info, dict) and len(ip_info.keys()) != 13:
                errors.append(f"{tag}: {spec} ip_info key count={len(ip_info.keys())}, want 13")

            det = detail_map.get(host_id)
            if not det:
                errors.append(f"{tag}: {spec} (id={host_id}) missing from /detail HTML")
                disk_cnt = 0
                mps = []
            else:
                disk_cnt = len(det["disks"])
                mps = [d["mp"] for d in det["disks"]]
                if disk_cnt == 0:
                    errors.append(f"{tag}: {spec} (id={host_id}) has 0 disks in /detail HTML")

            host_snapshots.append({
                "server": tag,
                "spec": spec,
                "id": host_id,
                "alias": pub.get("alias", ""),
                "client": client_kind,
                "transport": transport,
                "online4": pub.get("online4"),
                "si": pub.get("si"),
                "memory_total": pub.get("memory_total"),
                "memory_used": pub.get("memory_used"),
                "swap_total": pub.get("swap_total"),
                "hdd_total": pub.get("hdd_total"),
                "hdd_used": pub.get("hdd_used"),
                "tcp_count": pub.get("tcp_count"),
                "udp_count": pub.get("udp_count"),
                "process_count": pub.get("process_count"),
                "thread_count": pub.get("thread_count"),
                "uptime": pub.get("uptime"),
                "sys_info_os_arch": si.get("os_arch") if isinstance(si, dict) else None,
                "sys_info_cpu_num": si.get("cpu_num") if isinstance(si, dict) else None,
                "sys_info_cpu_vender_id": si.get("cpu_vender_id") if isinstance(si, dict) else None,
                "sys_info_version": si.get("version") if isinstance(si, dict) else None,
                "ip_info_present": ip_info is not None,
                "detail_disk_count": disk_cnt,
                "detail_mount_points": mps,
            })

    verify_server_set("serverA", srvA_stats, srvA_admin, srvA_detail, expected_srvA_hosts)
    verify_server_set("serverB_mtls", srvB_stats, srvB_admin, srvB_detail, expected_srvB_hosts)

    # Assert identical JSON key sets across all verified hosts
    uniq_pub_keys = {tuple(v) for v in public_key_sets.values()}
    uniq_adm_keys = {tuple(v) for v in admin_key_sets.values()}
    if len(uniq_pub_keys) != 1:
        errors.append(f"public /json/stats.json key sets diverged across hosts: {len(uniq_pub_keys)} distinct sets")
    if len(uniq_adm_keys) != 1:
        errors.append(f"admin /api/admin/stats.json key sets diverged across hosts: {len(uniq_adm_keys)} distinct sets")

    # Cross-client hardware metric parity (memory_total, swap_total, hdd_total)
    mem_totals = {h["memory_total"] for h in host_snapshots}
    swap_totals = {h["swap_total"] for h in host_snapshots}
    hdd_totals = [h["hdd_total"] for h in host_snapshots]
    if len(mem_totals) != 1:
        errors.append(f"memory_total diverged across clients: {mem_totals}")
    if len(swap_totals) != 1:
        errors.append(f"swap_total diverged across clients: {swap_totals}")
    if hdd_totals and (max(hdd_totals) - min(hdd_totals)) > 2:
        errors.append(f"hdd_total diverged by >2 MiB across clients: {min(hdd_totals)}..{max(hdd_totals)}")

    report = {
        "passed": len(errors) == 0,
        "errors": errors,
        "hosts_verified": len(host_snapshots),
        "public_json_keys_identical": len(uniq_pub_keys) == 1,
        "public_json_key_count": len(next(iter(uniq_pub_keys))) if uniq_pub_keys else 0,
        "admin_json_keys_identical": len(uniq_adm_keys) == 1,
        "admin_json_key_count": len(next(iter(uniq_adm_keys))) if uniq_adm_keys else 0,
        "metric_parity": {
            "memory_total_kib": sorted(mem_totals),
            "swap_total_kib": sorted(swap_totals),
            "hdd_total_mib_min": min(hdd_totals) if hdd_totals else 0,
            "hdd_total_mib_max": max(hdd_totals) if hdd_totals else 0,
        },
        "phase_3a_wire_bytes_no_extra": tap_3a,
        "phase_3a_proto_vs_json": wire_ratio_table,
        "phase_3b_wire_bytes_with_extra": tap_3b,
        "hosts": host_snapshots,
    }
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    if errors:
        sys.stderr.write("ERROR: Scenario 3 parity failed:\n" + "\n".join(errors) + "\n")
        sys.exit(1)


def cmd_scenario4_verify(args):
    stats_p, log_rust, log_gen, log_rtr, log_mips, out_json = args

    with open(stats_p, "r", encoding="utf-8") as f:
        servers = json.load(f).get("servers", [])

    def read_lines(p):
        if not os.path.exists(p):
            return []
        with open(p, "r", encoding="utf-8") as f:
            return [ln.rstrip("\n") for ln in f if ln.strip()]

    entries = {}
    errors = []
    mapping = [
        ("s4_rust_busybox", "rust_x86_64", log_rust, True),
        ("s4_go_general_busybox", "go_general_amd64", log_gen, False),
        ("s4_go_router_busybox", "go_router_amd64", log_rtr, False),
        ("s4_go_router_mips_busybox", "go_router_mipsle_qemu", log_mips, False),
    ]
    for host, label, log_p, expect_underflow in mapping:
        rec = find_host(servers, host)
        lines = read_lines(log_p)
        if not rec:
            errors.append(f"missing host {host} in scenario4 stats")
            continue
        tcp = int(rec.get("tcp_count", 0))
        udp = int(rec.get("udp_count", 0))
        proc = int(rec.get("process_count", 0))
        thr = int(rec.get("thread_count", 0))
        entries[label] = {
            "host": host,
            "online4": rec.get("online4"),
            "tcp_count": tcp,
            "udp_count": udp,
            "process_count": proc,
            "thread_count": thr,
            "shim_call_count": len(lines),
            "shim_sample_calls": lines[:8],
            "underflow_detected": any(v >= 4294967000 for v in (tcp, udp, proc, thr)),
        }
        if expect_underflow:
            if (tcp, udp, proc, thr) != (4294967295, 4294967295, 4294967294, 4294967294):
                errors.append(
                    f"Rust BusyBox expected Issue #361 underflow (4294967295,4294967295,4294967294,4294967294), got {(tcp, udp, proc, thr)}"
                )
            if len(lines) < 4:
                errors.append(f"Rust BusyBox expected >=4 shim ps calls, got {len(lines)}")
        else:
            if not (0 <= tcp < 1_000_000 and 0 <= udp < 1_000_000 and 1 <= proc <= thr < 1_000_000):
                errors.append(f"{label} abnormal T/U/P/D: {(tcp, udp, proc, thr)}")
            if len(lines) != 0:
                errors.append(f"{label} unexpectedly called shell shim {len(lines)} times: {lines[:5]}")

    report = {
        "passed": len(errors) == 0,
        "errors": errors,
        "clients": entries,
    }
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    if errors:
        sys.stderr.write("ERROR: Scenario 4 verification failed:\n" + "\n".join(errors) + "\n")
        sys.exit(1)


def cmd_scenario5_verify(args):
    stats_p, detail_p, mounts_p, out_json = args

    with open(stats_p, "r", encoding="utf-8") as f:
        servers = json.load(f).get("servers", [])
    with open(detail_p, "r", encoding="utf-8") as f:
        detail_map = parse_detail_html_disks(f.read())

    hosts_order = [
        ("s5_rust_default", "rust_x86_64_default"),
        ("s5_go_general_default", "go_general_amd64_default"),
        ("s5_go_router_default", "go_router_amd64_default"),
        ("s5_go_router_mips_default", "go_router_mipsle_default"),
        ("s5_go_general_plus_overlay", "go_general_amd64_plus_overlay"),
        ("s5_go_general_only_overlay", "go_general_amd64_only_overlay"),
    ]

    errors = []
    results = {}
    for host, label in hosts_order:
        rec = find_host(servers, host)
        det = detail_map.get(host)
        if not rec or not det:
            errors.append(f"missing {host} in stats or /detail")
            continue
        disks = det["disks"]
        mps = [d["mp"] for d in disks]
        has_root_overlay = any(d["mp"] == "/" and d["fs"] in ("overlay", "overlayfs") for d in disks)
        results[label] = {
            "host": host,
            "hdd_total_mib": int(rec.get("hdd_total", 0)),
            "hdd_used_mib": int(rec.get("hdd_used", 0)),
            "disk_count": len(disks),
            "mount_points": mps,
            "disks": disks,
            "has_root_overlay": has_root_overlay,
        }

    # Check live host overlay invariants
    if not errors:
        base_hdd = results["rust_x86_64_default"]["hdd_total_mib"]
        for k in results:
            results[k]["ratio_vs_baseline"] = round(results[k]["hdd_total_mib"] / base_hdd, 3) if base_hdd else 0.0

        # Rust and Go General default omit root overlay
        if results["rust_x86_64_default"]["has_root_overlay"]:
            errors.append("rust_x86_64_default unexpectedly included / overlay")
        if results["go_general_amd64_default"]["has_root_overlay"]:
            errors.append("go_general_amd64_default unexpectedly included / overlay")
        # Go Router (amd64 & mipsle) include root overlay AND keep 1x hdd_total (OpenWrt dedup!)
        for rtr_k in ("go_router_amd64_default", "go_router_mipsle_default"):
            if not results[rtr_k]["has_root_overlay"]:
                errors.append(f"{rtr_k} missing / overlay in /detail")
            if abs(results[rtr_k]["hdd_total_mib"] - base_hdd) > 2:
                errors.append(f"{rtr_k} hdd_total={results[rtr_k]['hdd_total_mib']} diverged from 1x baseline {base_hdd}")
        # Go General +overlay includes root overlay AND double-counts (2x) without OpenWrt dedup!
        if not results["go_general_amd64_plus_overlay"]["has_root_overlay"]:
            errors.append("go_general_amd64_plus_overlay missing / overlay")
        if abs(results["go_general_amd64_plus_overlay"]["hdd_total_mib"] - (2 * base_hdd)) > 4:
            errors.append(
                f"go_general_amd64_plus_overlay expected ~2x ({2*base_hdd} MiB), got {results['go_general_amd64_plus_overlay']['hdd_total_mib']} MiB"
            )
        # Go General --include-fs overlay shows ONLY root / overlay (1 mount, 1x hdd_total)
        if results["go_general_amd64_only_overlay"]["mount_points"] != ["/"]:
            errors.append(f"go_general_amd64_only_overlay expected mount_points=['/'], got {results['go_general_amd64_only_overlay']['mount_points']}")
        if abs(results["go_general_amd64_only_overlay"]["hdd_total_mib"] - base_hdd) > 2:
            errors.append(f"go_general_amd64_only_overlay hdd_total diverged from 1x baseline {base_hdd}")

    report = {
        "passed": len(errors) == 0,
        "errors": errors,
        "host_proc_mounts_snapshot": mounts_p,
        "clients": results,
        "m2_openwrt_padavan_unit_citations": {
            "source": "/home/antigravity/stat_client_go/internal/collector/collector_test.go:451-704",
            "test_name": "TestDiskOpenWrtAndPadavanDeduplication",
            "cases": [
                "openwrt_nor_jffs2_dedup (4/1 MiB, 3 disks: / overlay + /overlay jffs2 + /rom squashfs)",
                "openwrt_nand_ubifs_plus_usb (1088/268 MiB, 4 disks incl. USB /mnt/usb ext4 on /dev/sda1)",
                "openwrt_extroot_and_backing_device_bind_mount (150/25 MiB, zero extroot double-count)",
                "padavan_squashfs_root_not_over_deduped (514/113 MiB, 3 disks)",
                "openwrt_shadowed_non_overlay_root_and_bind_mount_no_double_count (10/3 MiB, 2 visible disks; shadowed /dev/root squashfs excluded)",
            ],
        },
    }
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    if errors:
        sys.stderr.write("ERROR: Scenario 5 verification failed:\n" + "\n".join(errors) + "\n")
        sys.exit(1)


def cmd_scenario6_verify(args):
    recovery_stats_p, meta_p, out_json = args
    with open(recovery_stats_p, "r", encoding="utf-8") as f:
        servers = json.load(f).get("servers", [])
    with open(meta_p, "r", encoding="utf-8") as f:
        meta = json.load(f)

    errors = []
    rust_http_log = open(meta["rust_http_log"], "r", encoding="utf-8", errors="replace").read()
    rust_grpc_log = open(meta["rust_grpc_log"], "r", encoding="utf-8", errors="replace").read()

    if meta["rust_http_rc"] != 134:
        errors.append(f"Rust HTTP boot without DNS expected rc=134 (SIGABRT), got {meta['rust_http_rc']}")
    if "panicked" not in rust_http_log:
        errors.append("Rust HTTP panic log missing 'panicked'")
    if meta["rust_grpc_rc"] != 0:
        errors.append(f"Rust gRPC boot without server expected immediate exit rc=0, got {meta['rust_grpc_rc']}")
    if "ConnectionRefused" not in rust_grpc_log and "connection refused" not in rust_grpc_log.lower():
        errors.append("Rust gRPC log missing ConnectionRefused")

    for k, alive in meta["go_survived_offline_window"].items():
        if not alive:
            errors.append(f"Go client {k} did not survive offline boot window")

    server_states = {}
    for h in ("s6_rust_http", "s6_rust_grpc"):
        rec = find_host(servers, h)
        online = bool(rec and (rec.get("online4") or rec.get("online6") or int(rec.get("latest_ts", 0)) > 0))
        server_states[h] = {"online": online, "latest_ts": int(rec.get("latest_ts", 0)) if rec else 0}
        if online:
            errors.append(f"Dead Rust host {h} unexpectedly appeared online")

    for h in ("s6_go_general_http", "s6_go_router_http", "s6_go_router_mips_http", "s6_go_router_grpc"):
        rec = find_host(servers, h)
        online = bool(rec and rec.get("online4") and int(rec.get("latest_ts", 0)) > 0)
        server_states[h] = {
            "online": online,
            "latest_ts": int(rec.get("latest_ts", 0)) if rec else 0,
            "recovery_sec": meta.get("recovery_sec_map", {}).get(h),
        }
        if not online:
            errors.append(f"Go client {h} failed to recover after delayed stat_server start")

    report = {
        "passed": len(errors) == 0,
        "errors": errors,
        "offline_window_sec": meta["offline_window_sec"],
        "rust_http_boot": {
            "exit_code": meta["rust_http_rc"],
            "elapsed_ms": meta["rust_http_elapsed_ms"],
            "log_file": meta["rust_http_log"],
            "stderr_excerpt": rust_http_log.strip().splitlines()[-4:],
        },
        "rust_grpc_boot": {
            "exit_code": meta["rust_grpc_rc"],
            "elapsed_ms": meta["rust_grpc_elapsed_ms"],
            "log_file": meta["rust_grpc_log"],
            "stderr_excerpt": rust_grpc_log.strip().splitlines()[-6:],
        },
        "go_survived_offline_window": meta["go_survived_offline_window"],
        "server_recovery_states": server_states,
    }
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    if errors:
        sys.stderr.write("ERROR: Scenario 6 verification failed:\n" + "\n".join(errors) + "\n")
        sys.exit(1)


def cmd_build_summary(args):
    out_dir = args[0]
    meta_json_p = args[1]
    with open(meta_json_p, "r", encoding="utf-8") as f:
        env_meta = json.load(f)

    def load(name):
        with open(os.path.join(out_dir, name), "r", encoding="utf-8") as f:
            return json.load(f)

    s1 = load("scenario1_sizes.json")
    s2 = load("scenario2_memory.json")
    s3 = load("scenario3_parity.json")
    s4 = load("scenario4_summary.json")
    s5 = load("scenario5_summary.json")
    s6 = load("scenario6_summary.json")
    de = load("dual_edition_checks.json")

    scenarios_passed = {
        "scenario1_sizes": bool(s1.get("passed")),
        "scenario2_memory": bool(s2.get("passed")),
        "scenario3_parity": bool(s3.get("passed")),
        "scenario4_busybox_issue361": bool(s4.get("passed")),
        "scenario5_router_disks": bool(s5.get("passed")),
        "scenario6_offline_boot": bool(s6.get("passed")),
        "dual_edition_checks": bool(de.get("passed")),
    }
    all_passed = all(scenarios_passed.values())

    summary = {
        "all_passed": all_passed,
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "environment": env_meta,
        "scenarios_passed": scenarios_passed,
        "highlights": {
            "dist_binary_count": s1["dist_binary_count"],
            "rust_x86_64_raw_bytes": s1["upstream_binaries"]["rust_x86_64_raw"]["bytes"],
            "rust_x86_64_upx_bytes": s1["upstream_binaries"]["rust_x86_64_upx"]["bytes"],
            "go_general_amd64_raw_bytes": next(b["bytes"] for b in s1["dist_binaries"] if b["name"] == "stat_client-general-linux-amd64"),
            "go_router_amd64_raw_bytes": next(b["bytes"] for b in s1["dist_binaries"] if b["name"] == "stat_client-router-linux-amd64"),
            "go_router_mipsle_raw_bytes": next(b["bytes"] for b in s1["dist_binaries"] if b["name"] == "stat_client-router-linux-mipsle-softfloat"),
            "go_router_mipsle_upx_bytes": next(b["bytes"] for b in s1["dist_binaries"] if b["name"] == "stat_client-router-linux-mipsle-softfloat-upx"),
            "scenario2_targets_measured": len(s2.get("targets", [])),
            "scenario3_hosts_verified": s3["hosts_verified"],
            "scenario4_rust_underflow": s4["clients"]["rust_x86_64"]["underflow_detected"],
            "scenario4_rust_shim_calls": s4["clients"]["rust_x86_64"]["shim_call_count"],
            "scenario5_router_has_root_overlay": s5["clients"]["go_router_amd64_default"]["has_root_overlay"],
            "scenario5_general_plus_overlay_ratio": s5["clients"]["go_general_amd64_plus_overlay"]["ratio_vs_baseline"],
            "scenario6_rust_http_rc": s6["rust_http_boot"]["exit_code"],
            "scenario6_go_all_recovered": all(
                s6["server_recovery_states"][h]["online"]
                for h in ("s6_go_general_http", "s6_go_router_http", "s6_go_router_mips_http", "s6_go_router_grpc")
            ),
        },
        "artifacts": sorted(os.listdir(out_dir)),
    }
    out_path = os.path.join(out_dir, "summary.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print("\n=== Benchmark Comparison Summary ===")
    for k, v in scenarios_passed.items():
        print(f"  [{'PASS' if v else 'FAIL'}] {k}")
    print(f"Output directory: {out_dir}")
    if not all_passed:
        sys.exit(1)


def main():
    if len(sys.argv) < 2:
        sys.exit(2)
    cmd = sys.argv[1]
    rest = sys.argv[2:]
    dispatch = {
        "alloc-ports": cmd_alloc_ports,
        "wait-server": cmd_wait_server,
        "wait-hosts": cmd_wait_hosts,
        "wait-admin-sysinfo": cmd_wait_admin_sysinfo,
        "fetch-server-views": cmd_fetch_server_views,
        "wire-tap": cmd_wire_tap,
        "sample-memory": cmd_sample_memory,
        "scenario1-report": cmd_scenario1_report,
        "scenario3-parity": cmd_scenario3_parity,
        "scenario4-verify": cmd_scenario4_verify,
        "scenario5-verify": cmd_scenario5_verify,
        "scenario6-verify": cmd_scenario6_verify,
        "build-summary": cmd_build_summary,
    }
    if cmd not in dispatch:
        sys.stderr.write(f"Unknown command: {cmd}\n")
        sys.exit(2)
    dispatch[cmd](rest)


if __name__ == "__main__":
    main()
PYEOF
chmod 0755 "$HELPER"

printf '=== stat_client_go vs Upstream Rust Side-by-Side Comparison Harness ===\n'
printf 'OUT_DIR=%s\nDIST_DIR=%s\nUPSTREAM_BIN_DIR=%s\nQEMU_BIN=%s\n' \
	"$OUT_DIR" "$DIST_DIR" "$UPSTREAM_BIN_DIR" "$QEMU_BIN"

# Clean stale benchmark outputs so artifact index reflects this exact run
rm -f "$OUT_DIR"/scenario*.json "$OUT_DIR"/scenario*.jsonl "$OUT_DIR"/scenario*.html \
	"$OUT_DIR"/scenario*.log "$OUT_DIR"/scenario*.txt \
	"$OUT_DIR"/dual_edition_checks.json "$OUT_DIR"/summary.json

# =============================================================================
# SCENARIO 1: Binary Sizes & UPX Compression Ratios
# =============================================================================
printf '\n[Scenario 1/6] Measuring binary sizes, SHA-256 digests & UPX ratios...\n'
python3 "$HELPER" scenario1-report \
	"$DIST_DIR" "$UPSTREAM_BIN_DIR" \
	"$GO_GEN_AMD64_UPX" "$GO_RTR_AMD64_UPX" "$AMD64_UPX_SOURCE" \
	"$OUT_DIR/scenario1_sizes.json"
printf '  [PASS] Scenario 1 saved to %s/scenario1_sizes.json\n' "$OUT_DIR"

# =============================================================================
# SCENARIO 2: Steady-State Runtime Memory (VmRSS / VmHWM / RssAnon / RssFile)
# =============================================================================
printf '\n[Scenario 2/6] Measuring steady-state VmRSS/VmHWM across 10 targets sequentially...\n'
_s2_ports=$(python3 "$HELPER" alloc-ports 2)
set -- $_s2_ports
S2_HTTP_PORT="$1"
S2_GRPC_PORT="$2"

S2_SRV_DIR="$WORKDIR/srv_s2"
mkdir -p "$S2_SRV_DIR"
cat <<EOF > "$S2_SRV_DIR/config.toml"
http_addr = "127.0.0.1:$S2_HTTP_PORT"
grpc_addr = "127.0.0.1:$S2_GRPC_PORT"
grpc_tls = 0
admin_user = "admin"
admin_pass = "benchpass"
jwt_secret = "bench_jwt_secret_s2"
offline_threshold = 30
notify_interval = 30
group_gc = 30

[[hosts]]
name = "s2_rust_raw"
password = "p1"
alias = "s2_rust_raw"
location = "local"
type = "bench"

[[hosts]]
name = "s2_rust_upx"
password = "p1"
alias = "s2_rust_upx"
location = "local"
type = "bench"

[[hosts]]
name = "s2_go_gen_amd64_raw"
password = "p1"
alias = "s2_go_gen_amd64_raw"
location = "local"
type = "bench"

[[hosts]]
name = "s2_go_gen_amd64_upx"
password = "p1"
alias = "s2_go_gen_amd64_upx"
location = "local"
type = "bench"

[[hosts]]
name = "s2_go_rtr_amd64_raw"
password = "p1"
alias = "s2_go_rtr_amd64_raw"
location = "local"
type = "bench"

[[hosts]]
name = "s2_go_rtr_amd64_upx"
password = "p1"
alias = "s2_go_rtr_amd64_upx"
location = "local"
type = "bench"

[[hosts]]
name = "s2_go_gen_mips_raw"
password = "p1"
alias = "s2_go_gen_mips_raw"
location = "local"
type = "bench"

[[hosts]]
name = "s2_go_gen_mips_upx"
password = "p1"
alias = "s2_go_gen_mips_upx"
location = "local"
type = "bench"

[[hosts]]
name = "s2_go_rtr_mips_raw"
password = "p1"
alias = "s2_go_rtr_mips_raw"
location = "local"
type = "bench"

[[hosts]]
name = "s2_go_rtr_mips_upx"
password = "p1"
alias = "s2_go_rtr_mips_upx"
location = "local"
type = "bench"
EOF

start_bg_in_dir "$S2_SRV_DIR" "$S2_SRV_DIR/server.out" "$S2_SRV_DIR/server.err" \
	"$STAT_SERVER_BIN" -c "$S2_SRV_DIR/config.toml"
S2_SRV_PID="$LAST_BG_PID"
python3 "$HELPER" wait-server "$S2_HTTP_PORT" 15

S2_SAMPLES_DIR="$WORKDIR/s2_samples"
mkdir -p "$S2_SAMPLES_DIR"
S2_IDX=0

measure_mem_target() {
	_t_label="$1"
	_t_host="$2"
	_t_kind="$3"      # rust | go_native | go_qemu
	_t_bin="$4"
	S2_IDX=$((S2_IDX + 1))
	_cdir="$WORKDIR/s2_cli_${S2_IDX}"
	mkdir -p "$_cdir"
	_out_file="$S2_SAMPLES_DIR/$(printf '%02d' "$S2_IDX")_${_t_label}.json"

	if [ "$_t_kind" = "rust" ]; then
		start_bg_in_dir "$_cdir" "$_cdir/out.log" "$_cdir/err.log" \
			"$_t_bin" -a "http://127.0.0.1:$S2_HTTP_PORT/report" -u "$_t_host" -p p1 \
			--disable-ping --disable-extra -o 1 --interval 1
		_exec_mode="native-x86_64"
		_is_qemu="false"
	elif [ "$_t_kind" = "go_native" ]; then
		start_bg_in_dir "$_cdir" "$_cdir/out.log" "$_cdir/err.log" \
			env -u GOMEMLIMIT -u GOGC "SSR_SYS_ID_FILE=$_cdir/sys_id" \
			"$_t_bin" -a "http://127.0.0.1:$S2_HTTP_PORT/report" -u "$_t_host" -p p1 \
			--disable-ping --disable-extra -o 1 --interval 1
		_exec_mode="native-x86_64"
		_is_qemu="false"
	else
		start_bg_in_dir "$_cdir" "$_cdir/out.log" "$_cdir/err.log" \
			env -u GOMEMLIMIT -u GOGC "SSR_SYS_ID_FILE=$_cdir/sys_id" \
			"$QEMU_BIN" -cpu 24KEc "$_t_bin" -a "http://127.0.0.1:$S2_HTTP_PORT/report" -u "$_t_host" -p p1 \
			--disable-ping --disable-extra -o 1 --interval 1
		_exec_mode="qemu-mipsel -cpu 24KEc"
		_is_qemu="true"
	fi
	_cpid="$LAST_BG_PID"

	python3 "$HELPER" sample-memory "$_cpid" "$S2_HTTP_PORT" "$_t_host" 3 1.0 \
		"$_t_label" "$_exec_mode" "$_is_qemu" "$_t_bin" "$_out_file"
	stop_pids "$_cpid"
	printf '  Measured %s\n' "$_t_label"
}

measure_mem_target "rust_x86_64_raw"         "s2_rust_raw"         "rust"      "$RUST_RAW_BIN"
measure_mem_target "rust_x86_64_upx"         "s2_rust_upx"         "rust"      "$RUST_UPX_BIN"
measure_mem_target "go_general_amd64_raw"    "s2_go_gen_amd64_raw" "go_native" "$GO_GEN_AMD64_RAW"
measure_mem_target "go_general_amd64_upx"    "s2_go_gen_amd64_upx" "go_native" "$GO_GEN_AMD64_UPX"
measure_mem_target "go_router_amd64_raw"     "s2_go_rtr_amd64_raw" "go_native" "$GO_RTR_AMD64_RAW"
measure_mem_target "go_router_amd64_upx"     "s2_go_rtr_amd64_upx" "go_native" "$GO_RTR_AMD64_UPX"
measure_mem_target "go_general_mipsle_raw"   "s2_go_gen_mips_raw"  "go_qemu"   "$GO_GEN_MIPS_RAW"
measure_mem_target "go_general_mipsle_upx"   "s2_go_gen_mips_upx"  "go_qemu"   "$GO_GEN_MIPS_UPX"
measure_mem_target "go_router_mipsle_raw"    "s2_go_rtr_mips_raw"  "go_qemu"   "$GO_RTR_MIPS_RAW"
measure_mem_target "go_router_mipsle_upx"    "s2_go_rtr_mips_upx"  "go_qemu"   "$GO_RTR_MIPS_UPX"

stop_phase_pids

python3 - "$S2_SAMPLES_DIR" "$OUT_DIR/scenario2_memory.json" <<'PYEOF'
import glob, json, os, sys
sdir, out_p = sys.argv[1], sys.argv[2]
targets = []
for p in sorted(glob.glob(os.path.join(sdir, "*.json"))):
    with open(p, "r", encoding="utf-8") as f:
        targets.append(json.load(f))
ok = len(targets) == 10 and all(t["vm_rss_kib_median"] > 0 and t["vm_hwm_kib_max"] >= t["vm_rss_kib_final"] for t in targets)
doc = {
    "passed": ok,
    "flags": "-a http://127.0.0.1:<port>/report -u <host> -p p1 --disable-ping --disable-extra -o 1 --interval 1",
    "router_defaults_note": "Go Router targets executed with GOMEMLIMIT and GOGC unset so built-in defaults (GOMEMLIMIT=8MiB, GOGC=50) apply.",
    "targets": targets,
}
with open(out_p, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2)
if not ok:
    sys.exit(1)
PYEOF
printf '  [PASS] Scenario 2 saved to %s/scenario2_memory.json\n' "$OUT_DIR"

# =============================================================================
# SCENARIO 3: Wire Payload Sizes & Full 4-Transport Server Field Parity
# =============================================================================
printf '\n[Scenario 3/6] Running wire-tap byte capture (3A) & 4-transport parity (3B)...\n'
_s3_ports=$(python3 "$HELPER" alloc-ports 5)
set -- $_s3_ports
S3A_HTTP_PORT="$1"
S3A_GRPC_PORT="$2"
S3A_TAP_PORT="$3"
S3B_HTTP_PORT="$4"
S3B_GRPC_PORT="$5"

TAP_JSONL="$OUT_DIR/scenario3_wire_tap.jsonl"
: > "$TAP_JSONL"

# ---- Phase 3A: Deterministic wire bytes (--disable-extra --disable-ping -o 1) ----
S3A_SRV_DIR="$WORKDIR/srv_s3a_3a"
mkdir -p "$S3A_SRV_DIR"
cat <<EOF > "$S3A_SRV_DIR/config.toml"
http_addr = "127.0.0.1:$S3A_HTTP_PORT"
grpc_addr = "127.0.0.1:$S3A_GRPC_PORT"
grpc_tls = 0
admin_user = "admin"
admin_pass = "benchpass"
jwt_secret = "bench_jwt_secret_s3a"
offline_threshold = 30
notify_interval = 30
group_gc = 30

[[hosts]]
name = "s3a_rust_pb"
password = "p1"
alias = "s3a_rust_pb"
location = "local"
type = "bench"

[[hosts]]
name = "s3a_rust_json"
password = "p1"
alias = "s3a_rust_json"
location = "local"
type = "bench"

[[hosts]]
name = "s3a_go_gen_pb"
password = "p1"
alias = "s3a_go_gen_pb"
location = "local"
type = "bench"

[[hosts]]
name = "s3a_go_gen_json"
password = "p1"
alias = "s3a_go_gen_json"
location = "local"
type = "bench"

[[hosts]]
name = "s3a_go_rtr_pb"
password = "p1"
alias = "s3a_go_rtr_pb"
location = "local"
type = "bench"

[[hosts]]
name = "s3a_go_rtr_json"
password = "p1"
alias = "s3a_go_rtr_json"
location = "local"
type = "bench"

[[hosts]]
name = "s3a_go_mips_pb"
password = "p1"
alias = "s3a_go_mips_pb"
location = "local"
type = "bench"

[[hosts]]
name = "s3a_go_mips_json"
password = "p1"
alias = "s3a_go_mips_json"
location = "local"
type = "bench"
EOF

start_bg_in_dir "$S3A_SRV_DIR" "$S3A_SRV_DIR/server.out" "$S3A_SRV_DIR/server.err" \
	"$STAT_SERVER_BIN" -c "$S3A_SRV_DIR/config.toml"
python3 "$HELPER" wait-server "$S3A_HTTP_PORT" 15

start_bg_in_dir "$WORKDIR/tap_3a" "$WORKDIR/tap_3a/out.log" "$WORKDIR/tap_3a/err.log" \
	python3 "$HELPER" wire-tap "$S3A_TAP_PORT" "$S3A_HTTP_PORT" "3a_no_extra" "$TAP_JSONL"
sleep 0.4

TAP_URL="http://127.0.0.1:$S3A_TAP_PORT/report"
start_bg_in_dir "$WORKDIR/s3a_c1" "$WORKDIR/s3a_c1/o" "$WORKDIR/s3a_c1/e" \
	"$RUST_RAW_BIN" -a "$TAP_URL" -u s3a_rust_pb -p p1 --disable-ping --disable-extra -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s3a_c2" "$WORKDIR/s3a_c2/o" "$WORKDIR/s3a_c2/e" \
	"$RUST_RAW_BIN" -a "$TAP_URL" --json -u s3a_rust_json -p p1 --disable-ping --disable-extra -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s3a_c3" "$WORKDIR/s3a_c3/o" "$WORKDIR/s3a_c3/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s3a_c3/sys_id" "$GO_GEN_AMD64_RAW" -a "$TAP_URL" -u s3a_go_gen_pb -p p1 --disable-ping --disable-extra -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s3a_c4" "$WORKDIR/s3a_c4/o" "$WORKDIR/s3a_c4/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s3a_c4/sys_id" "$GO_GEN_AMD64_RAW" -a "$TAP_URL" --json -u s3a_go_gen_json -p p1 --disable-ping --disable-extra -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s3a_c5" "$WORKDIR/s3a_c5/o" "$WORKDIR/s3a_c5/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s3a_c5/sys_id" "$GO_RTR_AMD64_RAW" -a "$TAP_URL" -u s3a_go_rtr_pb -p p1 --disable-ping --disable-extra -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s3a_c6" "$WORKDIR/s3a_c6/o" "$WORKDIR/s3a_c6/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s3a_c6/sys_id" "$GO_RTR_AMD64_RAW" -a "$TAP_URL" --json -u s3a_go_rtr_json -p p1 --disable-ping --disable-extra -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s3a_c7" "$WORKDIR/s3a_c7/o" "$WORKDIR/s3a_c7/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s3a_c7/sys_id" "$QEMU_BIN" -cpu 24KEc "$GO_RTR_MIPS_RAW" -a "$TAP_URL" -u s3a_go_mips_pb -p p1 --disable-ping --disable-extra -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s3a_c8" "$WORKDIR/s3a_c8/o" "$WORKDIR/s3a_c8/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s3a_c8/sys_id" "$QEMU_BIN" -cpu 24KEc "$GO_RTR_MIPS_RAW" -a "$TAP_URL" --json -u s3a_go_mips_json -p p1 --disable-ping --disable-extra -o 1 --interval 1

python3 "$HELPER" wait-hosts "$S3A_HTTP_PORT" 30 2 \
	s3a_rust_pb s3a_rust_json s3a_go_gen_pb s3a_go_gen_json \
	s3a_go_rtr_pb s3a_go_rtr_json s3a_go_mips_pb s3a_go_mips_json >/dev/null
stop_phase_pids

# ---- Phase 3B: Full 4-transport parity with 11-field sys_info ----
# Generate ephemeral RSA-2048 CA + server + client mTLS PKI inside $WORKDIR/tls_s3b
TLS_S3B="$WORKDIR/tls_s3b"
mkdir -p "$TLS_S3B"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
	-keyout "$TLS_S3B/ca.key" -out "$TLS_S3B/ca.pem" \
	-subj "/CN=BenchTestCA" >/dev/null 2>&1
cat <<'EOF' > "$TLS_S3B/server_ext.cnf"
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF
openssl req -newkey rsa:2048 -nodes \
	-keyout "$TLS_S3B/server.key" -out "$TLS_S3B/server.csr" \
	-subj "/CN=localhost" >/dev/null 2>&1
openssl x509 -req -in "$TLS_S3B/server.csr" -CA "$TLS_S3B/ca.pem" -CAkey "$TLS_S3B/ca.key" \
	-CAcreateserial -out "$TLS_S3B/server.pem" -days 2 -extfile "$TLS_S3B/server_ext.cnf" >/dev/null 2>&1
cat <<'EOF' > "$TLS_S3B/client_ext.cnf"
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
EOF
openssl req -newkey rsa:2048 -nodes \
	-keyout "$TLS_S3B/client.key" -out "$TLS_S3B/client.csr" \
	-subj "/CN=BenchClient" >/dev/null 2>&1
openssl x509 -req -in "$TLS_S3B/client.csr" -CA "$TLS_S3B/ca.pem" -CAkey "$TLS_S3B/ca.key" \
	-CAcreateserial -out "$TLS_S3B/client.pem" -days 2 -extfile "$TLS_S3B/client_ext.cnf" >/dev/null 2>&1

S3B_SRVA_DIR="$WORKDIR/srv_s3b_A"
mkdir -p "$S3B_SRVA_DIR"
cat <<EOF > "$S3B_SRVA_DIR/config.toml"
http_addr = "127.0.0.1:$S3A_HTTP_PORT"
grpc_addr = "127.0.0.1:$S3A_GRPC_PORT"
grpc_tls = 0
admin_user = "admin"
admin_pass = "benchpass"
jwt_secret = "bench_jwt_secret_s3b_A"
offline_threshold = 30
notify_interval = 30
group_gc = 30

[[hosts]]
name = "s3b_rust_pb"
password = "p1"
alias = "s3b_rust_pb"
location = "local"
type = "bench"

[[hosts]]
name = "s3b_rust_json"
password = "p1"
alias = "s3b_rust_json"
location = "local"
type = "bench"

[[hosts]]
name = "s3b_rust_grpc"
password = "p1"
alias = "s3b_rust_grpc"
location = "local"
type = "bench"

[[hosts]]
name = "s3b_go_gen_pb"
password = "p1"
alias = "s3b_go_gen_pb"
location = "local"
type = "bench"

[[hosts]]
name = "s3b_go_gen_json"
password = "p1"
alias = "s3b_go_gen_json"
location = "local"
type = "bench"

[[hosts]]
name = "s3b_go_gen_grpc"
password = "p1"
alias = "s3b_go_gen_grpc"
location = "local"
type = "bench"

[[hosts]]
name = "s3b_go_rtr_pb"
password = "p1"
alias = "s3b_go_rtr_pb"
location = "local"
type = "bench"

[[hosts]]
name = "s3b_go_rtr_json"
password = "p1"
alias = "s3b_go_rtr_json"
location = "local"
type = "bench"

[[hosts]]
name = "s3b_go_rtr_grpc"
password = "p1"
alias = "s3b_go_rtr_grpc"
location = "local"
type = "bench"

[[hosts]]
name = "s3b_go_mips_pb"
password = "p1"
alias = "s3b_go_mips_pb"
location = "local"
type = "bench"

[[hosts]]
name = "s3b_go_mips_json"
password = "p1"
alias = "s3b_go_mips_json"
location = "local"
type = "bench"

[[hosts]]
name = "s3b_go_mips_grpc"
password = "p1"
alias = "s3b_go_mips_grpc"
location = "local"
type = "bench"

[[hosts_group]]
gid = "bench_grp"
password = "gp1"
location = "local"
type = "group"
notify = false
EOF

S3B_SRVB_DIR="$WORKDIR/srv_s3b_B"
mkdir -p "$S3B_SRVB_DIR"
cat <<EOF > "$S3B_SRVB_DIR/config.toml"
http_addr = "127.0.0.1:$S3B_HTTP_PORT"
grpc_addr = "127.0.0.1:$S3B_GRPC_PORT"
grpc_tls = 2
tls_dir = "$TLS_S3B"
admin_user = "admin"
admin_pass = "benchpass"
jwt_secret = "bench_jwt_secret_s3b_B"
offline_threshold = 30
notify_interval = 30
group_gc = 30

[[hosts]]
name = "s3b_rust_mtls"
password = "p1"
alias = "s3b_rust_mtls"
location = "local"
type = "bench"

[[hosts]]
name = "s3b_go_gen_mtls"
password = "p1"
alias = "s3b_go_gen_mtls"
location = "local"
type = "bench"

[[hosts]]
name = "s3b_go_rtr_mtls"
password = "p1"
alias = "s3b_go_rtr_mtls"
location = "local"
type = "bench"

[[hosts]]
name = "s3b_go_mips_mtls"
password = "p1"
alias = "s3b_go_mips_mtls"
location = "local"
type = "bench"
EOF

start_bg_in_dir "$S3B_SRVA_DIR" "$S3B_SRVA_DIR/server.out" "$S3B_SRVA_DIR/server.err" \
	"$STAT_SERVER_BIN" -c "$S3B_SRVA_DIR/config.toml"
start_bg_in_dir "$S3B_SRVB_DIR" "$S3B_SRVB_DIR/server.out" "$S3B_SRVB_DIR/server.err" \
	"$STAT_SERVER_BIN" -c "$S3B_SRVB_DIR/config.toml"
python3 "$HELPER" wait-server "$S3A_HTTP_PORT" 15
python3 "$HELPER" wait-server "$S3B_HTTP_PORT" 15

start_bg_in_dir "$WORKDIR/tap_3b" "$WORKDIR/tap_3b/out.log" "$WORKDIR/tap_3b/err.log" \
	python3 "$HELPER" wire-tap "$S3A_TAP_PORT" "$S3A_HTTP_PORT" "3b_with_extra" "$TAP_JSONL"
sleep 0.4

GRPC_A_URL="grpc://127.0.0.1:$S3A_GRPC_PORT"
MTLS_B_URL="grpcs://localhost:$S3B_GRPC_PORT"

# Server A single hosts (HTTP PB, HTTP JSON, gRPC h2c)
start_bg_in_dir "$WORKDIR/s3b_c01" "$WORKDIR/s3b_c01/o" "$WORKDIR/s3b_c01/e" \
	"$RUST_RAW_BIN" -a "$TAP_URL" -u s3b_rust_pb -p p1 --disable-ping -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s3b_c02" "$WORKDIR/s3b_c02/o" "$WORKDIR/s3b_c02/e" \
	"$RUST_RAW_BIN" -a "$TAP_URL" --json -u s3b_rust_json -p p1 --disable-ping -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s3b_c03" "$WORKDIR/s3b_c03/o" "$WORKDIR/s3b_c03/e" \
	"$RUST_RAW_BIN" -a "$GRPC_A_URL" -u s3b_rust_grpc -p p1 --disable-ping -o 1 --interval 1

start_bg_in_dir "$WORKDIR/s3b_c04" "$WORKDIR/s3b_c04/o" "$WORKDIR/s3b_c04/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s3b_c04/sys_id" "$GO_GEN_AMD64_RAW" -a "$TAP_URL" -u s3b_go_gen_pb -p p1 --disable-ping -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s3b_c05" "$WORKDIR/s3b_c05/o" "$WORKDIR/s3b_c05/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s3b_c05/sys_id" "$GO_GEN_AMD64_RAW" -a "$TAP_URL" --json -u s3b_go_gen_json -p p1 --disable-ping -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s3b_c06" "$WORKDIR/s3b_c06/o" "$WORKDIR/s3b_c06/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s3b_c06/sys_id" "$GO_GEN_AMD64_RAW" -a "$GRPC_A_URL" -u s3b_go_gen_grpc -p p1 --disable-ping -o 1 --interval 1

start_bg_in_dir "$WORKDIR/s3b_c07" "$WORKDIR/s3b_c07/o" "$WORKDIR/s3b_c07/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s3b_c07/sys_id" "$GO_RTR_AMD64_RAW" -a "$TAP_URL" -u s3b_go_rtr_pb -p p1 --disable-ping -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s3b_c08" "$WORKDIR/s3b_c08/o" "$WORKDIR/s3b_c08/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s3b_c08/sys_id" "$GO_RTR_AMD64_RAW" -a "$TAP_URL" --json -u s3b_go_rtr_json -p p1 --disable-ping -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s3b_c09" "$WORKDIR/s3b_c09/o" "$WORKDIR/s3b_c09/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s3b_c09/sys_id" "$GO_RTR_AMD64_RAW" -a "$GRPC_A_URL" -u s3b_go_rtr_grpc -p p1 --disable-ping -o 1 --interval 1

start_bg_in_dir "$WORKDIR/s3b_c10" "$WORKDIR/s3b_c10/o" "$WORKDIR/s3b_c10/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s3b_c10/sys_id" "$QEMU_BIN" -cpu 24KEc "$GO_RTR_MIPS_RAW" -a "$TAP_URL" -u s3b_go_mips_pb -p p1 --disable-ping -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s3b_c11" "$WORKDIR/s3b_c11/o" "$WORKDIR/s3b_c11/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s3b_c11/sys_id" "$QEMU_BIN" -cpu 24KEc "$GO_RTR_MIPS_RAW" -a "$TAP_URL" --json -u s3b_go_mips_json -p p1 --disable-ping -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s3b_c12" "$WORKDIR/s3b_c12/o" "$WORKDIR/s3b_c12/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s3b_c12/sys_id" "$QEMU_BIN" -cpu 24KEc "$GO_RTR_MIPS_RAW" -a "$GRPC_A_URL" -u s3b_go_mips_grpc -p p1 --disable-ping -o 1 --interval 1

# Server A dynamic Group mode (unique pre-seeded sys_id files so all 3 group members have distinct IDs)
mkdir -p "$WORKDIR/s3b_g1" "$WORKDIR/s3b_g2" "$WORKDIR/s3b_g3"
printf '11111111111111111111111111111111\n' > "$WORKDIR/s3b_g1/.server_status_sys_id"
printf '22222222222222222222222222222222\n' > "$WORKDIR/s3b_g2/sys_id"
printf '33333333333333333333333333333333\n' > "$WORKDIR/s3b_g3/sys_id"

start_bg_in_dir "$WORKDIR/s3b_g1" "$WORKDIR/s3b_g1/o" "$WORKDIR/s3b_g1/e" \
	"$RUST_RAW_BIN" -a "$TAP_URL" -g bench_grp -p gp1 --alias s3b_grp_rust --disable-ping -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s3b_g2" "$WORKDIR/s3b_g2/o" "$WORKDIR/s3b_g2/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s3b_g2/sys_id" "$GO_GEN_AMD64_RAW" -a "$TAP_URL" -g bench_grp -p gp1 --alias s3b_grp_go_gen --disable-ping -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s3b_g3" "$WORKDIR/s3b_g3/o" "$WORKDIR/s3b_g3/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s3b_g3/sys_id" "$GO_RTR_AMD64_RAW" -a "$TAP_URL" -g bench_grp -p gp1 --alias s3b_grp_go_rtr --disable-ping -o 1 --interval 1

# Server B grpcs:// --mtls
start_bg_in_dir "$WORKDIR/s3b_m1" "$WORKDIR/s3b_m1/o" "$WORKDIR/s3b_m1/e" \
	"$RUST_RAW_BIN" -a "$MTLS_B_URL" --mtls --tls-dir "$TLS_S3B" -u s3b_rust_mtls -p p1 --disable-ping -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s3b_m2" "$WORKDIR/s3b_m2/o" "$WORKDIR/s3b_m2/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s3b_m2/sys_id" "$GO_GEN_AMD64_RAW" -a "$MTLS_B_URL" --mtls --tls-dir "$TLS_S3B" -u s3b_go_gen_mtls -p p1 --disable-ping -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s3b_m3" "$WORKDIR/s3b_m3/o" "$WORKDIR/s3b_m3/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s3b_m3/sys_id" "$GO_RTR_AMD64_RAW" -a "$MTLS_B_URL" --mtls --tls-dir "$TLS_S3B" -u s3b_go_rtr_mtls -p p1 --disable-ping -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s3b_m4" "$WORKDIR/s3b_m4/o" "$WORKDIR/s3b_m4/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s3b_m4/sys_id" "$QEMU_BIN" -cpu 24KEc "$GO_RTR_MIPS_RAW" -a "$MTLS_B_URL" --mtls --tls-dir "$TLS_S3B" -u s3b_go_mips_mtls -p p1 --disable-ping -o 1 --interval 1

python3 "$HELPER" wait-admin-sysinfo "$S3A_HTTP_PORT" admin benchpass 35 \
	s3b_rust_pb s3b_rust_json s3b_rust_grpc \
	s3b_go_gen_pb s3b_go_gen_json s3b_go_gen_grpc \
	s3b_go_rtr_pb s3b_go_rtr_json s3b_go_rtr_grpc \
	s3b_go_mips_pb s3b_go_mips_json s3b_go_mips_grpc \
	alias:s3b_grp_rust alias:s3b_grp_go_gen alias:s3b_grp_go_rtr

python3 "$HELPER" wait-admin-sysinfo "$S3B_HTTP_PORT" admin benchpass 35 \
	s3b_rust_mtls s3b_go_gen_mtls s3b_go_rtr_mtls s3b_go_mips_mtls

python3 "$HELPER" fetch-server-views "$S3A_HTTP_PORT" admin benchpass \
	"$OUT_DIR/scenario3_serverA_stats.json" \
	"$OUT_DIR/scenario3_serverA_admin_stats.json" \
	"$OUT_DIR/scenario3_serverA_detail.html"

python3 "$HELPER" fetch-server-views "$S3B_HTTP_PORT" admin benchpass \
	"$OUT_DIR/scenario3_serverB_mtls_stats.json" \
	"$OUT_DIR/scenario3_serverB_mtls_admin_stats.json" \
	"$OUT_DIR/scenario3_serverB_mtls_detail.html"

stop_phase_pids

python3 "$HELPER" scenario3-parity \
	"$TAP_JSONL" \
	"$OUT_DIR/scenario3_serverA_stats.json" \
	"$OUT_DIR/scenario3_serverA_admin_stats.json" \
	"$OUT_DIR/scenario3_serverA_detail.html" \
	"$OUT_DIR/scenario3_serverB_mtls_stats.json" \
	"$OUT_DIR/scenario3_serverB_mtls_admin_stats.json" \
	"$OUT_DIR/scenario3_serverB_mtls_detail.html" \
	"$OUT_DIR/scenario3_parity.json"
printf '  [PASS] Scenario 3 saved to %s/scenario3_parity.json\n' "$OUT_DIR"

# =============================================================================
# SCENARIO 4: Simulated BusyBox / OpenWrt Stripped PATH (Issue #361)
# =============================================================================
printf '\n[Scenario 4/6] Testing simulated BusyBox stripped PATH (Issue #361)...\n'
_s4_ports=$(python3 "$HELPER" alloc-ports 2)
set -- $_s4_ports
S4_HTTP_PORT="$1"
S4_GRPC_PORT="$2"

BUSYBOX_BIN="$WORKDIR/busybox_bin"
mkdir -p "$BUSYBOX_BIN"
ln -s "$(command -v wc)" "$BUSYBOX_BIN/wc"
cat <<'EOF' > "$BUSYBOX_BIN/ps"
#!/bin/sh
printf 'ps %s\n' "$*" >> "${SHIM_CALL_LOG:-/dev/null}"
printf 'ps: unrecognized option (simulated BusyBox)\n' >&2
exit 1
EOF
cat <<'EOF' > "$BUSYBOX_BIN/df"
#!/bin/sh
printf 'df %s\n' "$*" >> "${SHIM_CALL_LOG:-/dev/null}"
printf 'df: unrecognized option (simulated BusyBox)\n' >&2
exit 1
EOF
chmod 0755 "$BUSYBOX_BIN/ps" "$BUSYBOX_BIN/df"

S4_SRV_DIR="$WORKDIR/srv_s4"
mkdir -p "$S4_SRV_DIR"
cat <<EOF > "$S4_SRV_DIR/config.toml"
http_addr = "127.0.0.1:$S4_HTTP_PORT"
grpc_addr = "127.0.0.1:$S4_GRPC_PORT"
grpc_tls = 0
admin_user = "admin"
admin_pass = "benchpass"
jwt_secret = "bench_jwt_secret_s4"
offline_threshold = 30
notify_interval = 30
group_gc = 30

[[hosts]]
name = "s4_rust_busybox"
password = "p1"
alias = "s4_rust_busybox"
location = "local"
type = "bench"

[[hosts]]
name = "s4_go_general_busybox"
password = "p1"
alias = "s4_go_general_busybox"
location = "local"
type = "bench"

[[hosts]]
name = "s4_go_router_busybox"
password = "p1"
alias = "s4_go_router_busybox"
location = "local"
type = "bench"

[[hosts]]
name = "s4_go_router_mips_busybox"
password = "p1"
alias = "s4_go_router_mips_busybox"
location = "local"
type = "bench"
EOF

start_bg_in_dir "$S4_SRV_DIR" "$S4_SRV_DIR/server.out" "$S4_SRV_DIR/server.err" \
	"$STAT_SERVER_BIN" -c "$S4_SRV_DIR/config.toml"
python3 "$HELPER" wait-server "$S4_HTTP_PORT" 15

SHIM_RUST="$OUT_DIR/scenario4_shim_rust.log"
SHIM_GEN="$OUT_DIR/scenario4_shim_go_general.log"
SHIM_RTR="$OUT_DIR/scenario4_shim_go_router.log"
SHIM_MIPS="$OUT_DIR/scenario4_shim_go_router_mips.log"
: > "$SHIM_RUST"
: > "$SHIM_GEN"
: > "$SHIM_RTR"
: > "$SHIM_MIPS"

S4_URL="http://127.0.0.1:$S4_HTTP_PORT/report"
start_bg_in_dir "$WORKDIR/s4_c1" "$WORKDIR/s4_c1/o" "$WORKDIR/s4_c1/e" \
	env "PATH=$BUSYBOX_BIN" "SHIM_CALL_LOG=$SHIM_RUST" \
	"$RUST_RAW_BIN" -a "$S4_URL" -u s4_rust_busybox -p p1 --disable-ping --disable-extra -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s4_c2" "$WORKDIR/s4_c2/o" "$WORKDIR/s4_c2/e" \
	env "PATH=$BUSYBOX_BIN" "SHIM_CALL_LOG=$SHIM_GEN" "SSR_SYS_ID_FILE=$WORKDIR/s4_c2/sys_id" \
	"$GO_GEN_AMD64_RAW" -a "$S4_URL" -u s4_go_general_busybox -p p1 --disable-ping --disable-extra -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s4_c3" "$WORKDIR/s4_c3/o" "$WORKDIR/s4_c3/e" \
	env "PATH=$BUSYBOX_BIN" "SHIM_CALL_LOG=$SHIM_RTR" "SSR_SYS_ID_FILE=$WORKDIR/s4_c3/sys_id" \
	"$GO_RTR_AMD64_RAW" -a "$S4_URL" -u s4_go_router_busybox -p p1 --disable-ping --disable-extra -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s4_c4" "$WORKDIR/s4_c4/o" "$WORKDIR/s4_c4/e" \
	env "PATH=$BUSYBOX_BIN" "SHIM_CALL_LOG=$SHIM_MIPS" "SSR_SYS_ID_FILE=$WORKDIR/s4_c4/sys_id" \
	"$QEMU_BIN" -cpu 24KEc "$GO_RTR_MIPS_RAW" -a "$S4_URL" -u s4_go_router_mips_busybox -p p1 --disable-ping --disable-extra -o 1 --interval 1

python3 "$HELPER" wait-hosts "$S4_HTTP_PORT" 30 3 \
	s4_rust_busybox s4_go_general_busybox s4_go_router_busybox s4_go_router_mips_busybox >/dev/null

curl -fsS --noproxy '*' "http://127.0.0.1:$S4_HTTP_PORT/json/stats.json" > "$OUT_DIR/scenario4_busybox_stats.json"
stop_phase_pids

python3 "$HELPER" scenario4-verify \
	"$OUT_DIR/scenario4_busybox_stats.json" \
	"$SHIM_RUST" "$SHIM_GEN" "$SHIM_RTR" "$SHIM_MIPS" \
	"$OUT_DIR/scenario4_summary.json"
printf '  [PASS] Scenario 4 saved to %s/scenario4_summary.json\n' "$OUT_DIR"

# =============================================================================
# SCENARIO 5: Router Flash Disk Stats & OpenWrt /overlay + / Deduplication
# =============================================================================
printf '\n[Scenario 5/6] Testing overlay disk visibility & OpenWrt deduplication...\n'
_s5_ports=$(python3 "$HELPER" alloc-ports 2)
set -- $_s5_ports
S5_HTTP_PORT="$1"
S5_GRPC_PORT="$2"

cp /proc/mounts "$OUT_DIR/scenario5_proc_mounts.txt"

S5_SRV_DIR="$WORKDIR/srv_s5"
mkdir -p "$S5_SRV_DIR"
cat <<EOF > "$S5_SRV_DIR/config.toml"
http_addr = "127.0.0.1:$S5_HTTP_PORT"
grpc_addr = "127.0.0.1:$S5_GRPC_PORT"
grpc_tls = 0
admin_user = "admin"
admin_pass = "benchpass"
jwt_secret = "bench_jwt_secret_s5"
offline_threshold = 30
notify_interval = 30
group_gc = 30

[[hosts]]
name = "s5_rust_default"
password = "p1"
alias = "s5_rust_default"
location = "local"
type = "bench"

[[hosts]]
name = "s5_go_general_default"
password = "p1"
alias = "s5_go_general_default"
location = "local"
type = "bench"

[[hosts]]
name = "s5_go_router_default"
password = "p1"
alias = "s5_go_router_default"
location = "local"
type = "bench"

[[hosts]]
name = "s5_go_router_mips_default"
password = "p1"
alias = "s5_go_router_mips_default"
location = "local"
type = "bench"

[[hosts]]
name = "s5_go_general_plus_overlay"
password = "p1"
alias = "s5_go_general_plus_overlay"
location = "local"
type = "bench"

[[hosts]]
name = "s5_go_general_only_overlay"
password = "p1"
alias = "s5_go_general_only_overlay"
location = "local"
type = "bench"
EOF

start_bg_in_dir "$S5_SRV_DIR" "$S5_SRV_DIR/server.out" "$S5_SRV_DIR/server.err" \
	"$STAT_SERVER_BIN" -c "$S5_SRV_DIR/config.toml"
python3 "$HELPER" wait-server "$S5_HTTP_PORT" 15

S5_URL="http://127.0.0.1:$S5_HTTP_PORT/report"
start_bg_in_dir "$WORKDIR/s5_c1" "$WORKDIR/s5_c1/o" "$WORKDIR/s5_c1/e" \
	"$RUST_RAW_BIN" -a "$S5_URL" -u s5_rust_default -p p1 --disable-ping --disable-extra -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s5_c2" "$WORKDIR/s5_c2/o" "$WORKDIR/s5_c2/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s5_c2/sys_id" "$GO_GEN_AMD64_RAW" -a "$S5_URL" -u s5_go_general_default -p p1 --disable-ping --disable-extra -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s5_c3" "$WORKDIR/s5_c3/o" "$WORKDIR/s5_c3/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s5_c3/sys_id" "$GO_RTR_AMD64_RAW" -a "$S5_URL" -u s5_go_router_default -p p1 --disable-ping --disable-extra -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s5_c4" "$WORKDIR/s5_c4/o" "$WORKDIR/s5_c4/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s5_c4/sys_id" "$QEMU_BIN" -cpu 24KEc "$GO_RTR_MIPS_RAW" -a "$S5_URL" -u s5_go_router_mips_default -p p1 --disable-ping --disable-extra -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s5_c5" "$WORKDIR/s5_c5/o" "$WORKDIR/s5_c5/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s5_c5/sys_id" "$GO_GEN_AMD64_RAW" -a "$S5_URL" --include-fs +overlay -u s5_go_general_plus_overlay -p p1 --disable-ping --disable-extra -o 1 --interval 1
start_bg_in_dir "$WORKDIR/s5_c6" "$WORKDIR/s5_c6/o" "$WORKDIR/s5_c6/e" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s5_c6/sys_id" "$GO_GEN_AMD64_RAW" -a "$S5_URL" --include-fs overlay -u s5_go_general_only_overlay -p p1 --disable-ping --disable-extra -o 1 --interval 1

python3 "$HELPER" wait-hosts "$S5_HTTP_PORT" 30 2 \
	s5_rust_default s5_go_general_default s5_go_router_default \
	s5_go_router_mips_default s5_go_general_plus_overlay s5_go_general_only_overlay >/dev/null

python3 "$HELPER" fetch-server-views "$S5_HTTP_PORT" admin benchpass \
	"$OUT_DIR/scenario5_disk_stats.json" \
	"$WORKDIR/s5_admin_tmp.json" \
	"$OUT_DIR/scenario5_disk_detail.html"
stop_phase_pids

python3 "$HELPER" scenario5-verify \
	"$OUT_DIR/scenario5_disk_stats.json" \
	"$OUT_DIR/scenario5_disk_detail.html" \
	"$OUT_DIR/scenario5_proc_mounts.txt" \
	"$OUT_DIR/scenario5_summary.json"
printf '  [PASS] Scenario 5 saved to %s/scenario5_summary.json\n' "$OUT_DIR"

# =============================================================================
# SCENARIO 6: Offline-Boot / Boot-Without-DNS & Delayed-Server Resilience
# =============================================================================
printf '\n[Scenario 6/6] Testing offline-boot DNS/server resilience & delayed recovery...\n'
_s6_ports=$(python3 "$HELPER" alloc-ports 2)
set -- $_s6_ports
S6_HTTP_PORT="$1"
S6_GRPC_PORT="$2"

S6_HTTP_URL="http://127.0.0.1:$S6_HTTP_PORT/report"
S6_GRPC_URL="grpc://127.0.0.1:$S6_GRPC_PORT"

# Phase 6A-1: Rust HTTP with unresolvable ping target before server starts
mkdir -p "$WORKDIR/s6_r1" "$WORKDIR/s6_r2"
S6_RUST_HTTP_LOG="$OUT_DIR/scenario6_rust_http_panic.log"
S6_RUST_GRPC_LOG="$OUT_DIR/scenario6_rust_grpc_exit.log"

_t0=$(python3 -c 'import time; print(int(time.monotonic()*1000))')
S6_RUST_HTTP_RC=0
(cd "$WORKDIR/s6_r1" && timeout 5 "$RUST_RAW_BIN" -a "$S6_HTTP_URL" -u s6_rust_http -p p1 \
	--cu nonexistent.invalid:80 --ct nonexistent.invalid:80 --cm nonexistent.invalid:80 \
	--disable-extra -o 1 --interval 1) > "$S6_RUST_HTTP_LOG" 2>&1 || S6_RUST_HTTP_RC=$?
_t1=$(python3 -c 'import time; print(int(time.monotonic()*1000))')
S6_RUST_HTTP_MS=$((_t1 - _t0))

# Phase 6A-2: Rust gRPC even WITH --disable-ping against closed server port
_t0=$(python3 -c 'import time; print(int(time.monotonic()*1000))')
S6_RUST_GRPC_RC=0
(cd "$WORKDIR/s6_r2" && timeout 5 "$RUST_RAW_BIN" -a "$S6_GRPC_URL" -u s6_rust_grpc -p p1 \
	--disable-ping --disable-extra -o 1 --interval 1) > "$S6_RUST_GRPC_LOG" 2>&1 || S6_RUST_GRPC_RC=$?
_t1=$(python3 -c 'import time; print(int(time.monotonic()*1000))')
S6_RUST_GRPC_MS=$((_t1 - _t0))

# Phase 6A-3: Launch 4 Go clients into the exact same hostile offline environment
start_bg_in_dir "$WORKDIR/s6_g1" "$WORKDIR/s6_g1/out" "$OUT_DIR/scenario6_go_general_http.log" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s6_g1/sys_id" "$GO_GEN_AMD64_RAW" -a "$S6_HTTP_URL" -u s6_go_general_http -p p1 \
	--cu nonexistent.invalid:80 --ct nonexistent.invalid:80 --cm nonexistent.invalid:80 \
	--disable-extra -o 1 --interval 1
S6_PID_G1="$LAST_BG_PID"

start_bg_in_dir "$WORKDIR/s6_g2" "$WORKDIR/s6_g2/out" "$OUT_DIR/scenario6_go_router_http.log" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s6_g2/sys_id" "$GO_RTR_AMD64_RAW" -a "$S6_HTTP_URL" -u s6_go_router_http -p p1 \
	--cu nonexistent.invalid:80 --ct nonexistent.invalid:80 --cm nonexistent.invalid:80 \
	--disable-extra -o 1 --interval 1
S6_PID_G2="$LAST_BG_PID"

start_bg_in_dir "$WORKDIR/s6_g3" "$WORKDIR/s6_g3/out" "$OUT_DIR/scenario6_go_router_mips_http.log" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s6_g3/sys_id" "$QEMU_BIN" -cpu 24KEc "$GO_RTR_MIPS_RAW" -a "$S6_HTTP_URL" -u s6_go_router_mips_http -p p1 \
	--cu nonexistent.invalid:80 --ct nonexistent.invalid:80 --cm nonexistent.invalid:80 \
	--disable-extra -o 1 --interval 1
S6_PID_G3="$LAST_BG_PID"

start_bg_in_dir "$WORKDIR/s6_g4" "$WORKDIR/s6_g4/out" "$OUT_DIR/scenario6_go_router_grpc.log" \
	env "SSR_SYS_ID_FILE=$WORKDIR/s6_g4/sys_id" "$GO_RTR_AMD64_RAW" -a "$S6_GRPC_URL" -u s6_go_router_grpc -p p1 \
	--cu nonexistent.invalid:80 --ct nonexistent.invalid:80 --cm nonexistent.invalid:80 \
	--disable-extra -o 1 --interval 1
S6_PID_G4="$LAST_BG_PID"

# Survival window while stat_server is still DOWN
sleep 3.5
S6_ALIVE_G1=false; kill -0 "$S6_PID_G1" 2>/dev/null && S6_ALIVE_G1=true
S6_ALIVE_G2=false; kill -0 "$S6_PID_G2" 2>/dev/null && S6_ALIVE_G2=true
S6_ALIVE_G3=false; kill -0 "$S6_PID_G3" 2>/dev/null && S6_ALIVE_G3=true
S6_ALIVE_G4=false; kill -0 "$S6_PID_G4" 2>/dev/null && S6_ALIVE_G4=true

# Phase 6B: Start delayed stat_server and measure automatic Go recovery
S6_SRV_DIR="$WORKDIR/srv_s6"
mkdir -p "$S6_SRV_DIR"
cat <<EOF > "$S6_SRV_DIR/config.toml"
http_addr = "127.0.0.1:$S6_HTTP_PORT"
grpc_addr = "127.0.0.1:$S6_GRPC_PORT"
grpc_tls = 0
admin_user = "admin"
admin_pass = "benchpass"
jwt_secret = "bench_jwt_secret_s6"
offline_threshold = 30
notify_interval = 30
group_gc = 30

[[hosts]]
name = "s6_rust_http"
password = "p1"
alias = "s6_rust_http"
location = "local"
type = "bench"

[[hosts]]
name = "s6_rust_grpc"
password = "p1"
alias = "s6_rust_grpc"
location = "local"
type = "bench"

[[hosts]]
name = "s6_go_general_http"
password = "p1"
alias = "s6_go_general_http"
location = "local"
type = "bench"

[[hosts]]
name = "s6_go_router_http"
password = "p1"
alias = "s6_go_router_http"
location = "local"
type = "bench"

[[hosts]]
name = "s6_go_router_mips_http"
password = "p1"
alias = "s6_go_router_mips_http"
location = "local"
type = "bench"

[[hosts]]
name = "s6_go_router_grpc"
password = "p1"
alias = "s6_go_router_grpc"
location = "local"
type = "bench"
EOF

start_bg_in_dir "$S6_SRV_DIR" "$S6_SRV_DIR/server.out" "$S6_SRV_DIR/server.err" \
	"$STAT_SERVER_BIN" -c "$S6_SRV_DIR/config.toml"
python3 "$HELPER" wait-server "$S6_HTTP_PORT" 15

S6_WAIT_JSON=$(python3 "$HELPER" wait-hosts "$S6_HTTP_PORT" 25 1 \
	s6_go_general_http s6_go_router_http s6_go_router_mips_http s6_go_router_grpc)

curl -fsS --noproxy '*' "http://127.0.0.1:$S6_HTTP_PORT/json/stats.json" > "$OUT_DIR/scenario6_recovery_stats.json"
stop_phase_pids

python3 - "$WORKDIR/s6_meta.json" "$S6_WAIT_JSON" \
	"$S6_RUST_HTTP_RC" "$S6_RUST_HTTP_MS" "$S6_RUST_HTTP_LOG" \
	"$S6_RUST_GRPC_RC" "$S6_RUST_GRPC_MS" "$S6_RUST_GRPC_LOG" \
	"$S6_ALIVE_G1" "$S6_ALIVE_G2" "$S6_ALIVE_G3" "$S6_ALIVE_G4" <<'PYEOF'
import json, sys
out_p = sys.argv[1]
wait_doc = json.loads(sys.argv[2])
doc = {
    "offline_window_sec": 3.5,
    "rust_http_rc": int(sys.argv[3]),
    "rust_http_elapsed_ms": int(sys.argv[4]),
    "rust_http_log": sys.argv[5],
    "rust_grpc_rc": int(sys.argv[6]),
    "rust_grpc_elapsed_ms": int(sys.argv[7]),
    "rust_grpc_log": sys.argv[8],
    "go_survived_offline_window": {
        "s6_go_general_http": sys.argv[9] == "true",
        "s6_go_router_http": sys.argv[10] == "true",
        "s6_go_router_mips_http": sys.argv[11] == "true",
        "s6_go_router_grpc": sys.argv[12] == "true",
    },
    "recovery_sec_map": wait_doc.get("first_online_sec", {}),
}
with open(out_p, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2)
PYEOF

python3 "$HELPER" scenario6-verify \
	"$OUT_DIR/scenario6_recovery_stats.json" \
	"$WORKDIR/s6_meta.json" \
	"$OUT_DIR/scenario6_summary.json"
printf '  [PASS] Scenario 6 saved to %s/scenario6_summary.json\n' "$OUT_DIR"

# =============================================================================
# BONUS DUAL-EDITION VERIFICATION (for Acceptance Report §5)
# =============================================================================
printf '\n[Dual-Edition] Capturing --version diff, go version -m deps & read-only CWD sys_id checks...\n'
DE_DIR="$WORKDIR/de"
mkdir -p "$DE_DIR/ro_cwd" "$DE_DIR/persist"
chmod 0555 "$DE_DIR/ro_cwd"

"$GO_GEN_AMD64_RAW" --version > "$DE_DIR/ver_gen_amd64.txt"
"$GO_RTR_AMD64_RAW" --version > "$DE_DIR/ver_rtr_amd64.txt"
"$QEMU_BIN" -cpu 24KEc "$GO_GEN_MIPS_RAW" --version > "$DE_DIR/ver_gen_mips.txt"
"$QEMU_BIN" -cpu 24KEc "$GO_RTR_MIPS_RAW" --version > "$DE_DIR/ver_rtr_mips.txt"

if command -v go >/dev/null 2>&1; then
	GOTOOLCHAIN=local go version -m "$GO_GEN_AMD64_RAW" > "$DE_DIR/mod_gen.txt" 2>&1 || true
	GOTOOLCHAIN=local go version -m "$GO_RTR_AMD64_RAW" > "$DE_DIR/mod_rtr.txt" 2>&1 || true
else
	: > "$DE_DIR/mod_gen.txt"
	: > "$DE_DIR/mod_rtr.txt"
fi

# Test 1: Explicit nested --sys-id-file persistence across 2 runs
_sid_file="$DE_DIR/persist/nested/stat_client_sys_id"
"$GO_RTR_AMD64_RAW" --sys-info --sys-id-file "$_sid_file" > "$DE_DIR/sysid_run1.txt" 2>&1
_sid1=$(tr -d '\r\n' < "$_sid_file")
"$GO_RTR_AMD64_RAW" --sys-info --sys-id-file "$_sid_file" > "$DE_DIR/sysid_run2.txt" 2>&1
_sid2=$(tr -d '\r\n' < "$_sid_file")

# Test 2: Read-only CWD (0555) for General Edition (warns, never crashes, still emits 32-hex sys_id)
_ro_gen_rc=0
(cd "$DE_DIR/ro_cwd" && "$GO_GEN_AMD64_RAW" --sys-info) > "$DE_DIR/ro_gen.out" 2> "$DE_DIR/ro_gen.err" || _ro_gen_rc=$?

# Test 3: Unwritable explicit --sys-id-file for Router Edition (warns, never crashes, emits 32-hex sys_id)
_ro_rtr_rc=0
(cd "$DE_DIR/ro_cwd" && "$GO_RTR_AMD64_RAW" --sys-info --sys-id-file "$DE_DIR/ro_cwd/unwritable_sys_id") > "$DE_DIR/ro_rtr.out" 2> "$DE_DIR/ro_rtr.err" || _ro_rtr_rc=$?

chmod 0755 "$DE_DIR/ro_cwd"

python3 - "$DE_DIR" "$_sid1" "$_sid2" "$_ro_gen_rc" "$_ro_rtr_rc" "$OUT_DIR/dual_edition_checks.json" <<'PYEOF'
import json, os, re, sys
de_dir, sid1, sid2, ro_gen_rc, ro_rtr_rc, out_p = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5]), sys.argv[6]
def rd(name):
    return open(os.path.join(de_dir, name), "r", encoding="utf-8", errors="replace").read()

vg = rd("ver_gen_amd64.txt")
vr = rd("ver_rtr_amd64.txt")
vgm = rd("ver_gen_mips.txt")
vrm = rd("ver_rtr_mips.txt")
mg = rd("mod_gen.txt")
mr = rd("mod_rtr.txt")
rog_out = rd("ro_gen.out")
rog_err = rd("ro_gen.err")
ror_out = rd("ro_rtr.out")
ror_err = rd("ro_rtr.err")

gen_deps = [ln.strip() for ln in mg.splitlines() if ln.strip().startswith("dep\t")]
rtr_deps = [ln.strip() for ln in mr.splitlines() if ln.strip().startswith("dep\t")]

hex32 = re.compile(r"\b[0-9a-f]{32}\b")
errors = []
if (
    "edition=general" not in vg
    or "router" in vg.lower()
    or not re.search(r"default_gomemlimit:\s+default", vg)
    or not re.search(r"default_gogc:\s+default", vg)
    or not re.search(r"fallback_ca:\s+false", vg)
    or not re.search(r"openwrt_dedup:\s+false", vg)
    or not re.search(r"persistent_sys_id:\s+false", vg)
):
    errors.append("general --version identity mismatch")
if (
    "edition=router" not in vr
    or not re.search(r"default_gomemlimit:\s+8MiB", vr)
    or not re.search(r"default_gogc:\s+50", vr)
    or not re.search(r"fallback_ca:\s+true", vr)
    or not re.search(r"openwrt_dedup:\s+true", vr)
    or not re.search(r"persistent_sys_id:\s+true", vr)
):
    errors.append("router --version identity mismatch")
if len(gen_deps) != 0:
    errors.append(f"general binary has unexpected third-party deps: {gen_deps}")
if not any("golang.org/x/crypto" in d for d in rtr_deps):
    errors.append(f"router binary missing golang.org/x/crypto fallback CA dep: {rtr_deps}")
if not (hex32.fullmatch(sid1) and sid1 == sid2):
    errors.append(f"persistent sys_id mismatch: {sid1!r} vs {sid2!r}")
if ro_gen_rc != 0 or not hex32.search(rog_out):
    errors.append(f"general read-only CWD failed: rc={ro_gen_rc}")
if ro_rtr_rc != 0 or not hex32.search(ror_out):
    errors.append(f"router unwritable sys-id-file failed: rc={ro_rtr_rc}")

doc = {
    "passed": len(errors) == 0,
    "errors": errors,
    "version_outputs": {
        "general_amd64": vg.strip().splitlines(),
        "router_amd64": vr.strip().splitlines(),
        "general_mipsle_qemu": vgm.strip().splitlines(),
        "router_mipsle_qemu": vrm.strip().splitlines(),
    },
    "compiled_binary_deps": {
        "general_amd64_deps": gen_deps,
        "router_amd64_deps": rtr_deps,
    },
    "sys_id_persistence": {
        "explicit_nested_file_run1": sid1,
        "explicit_nested_file_run2": sid2,
        "identical_across_restarts": sid1 == sid2,
        "general_readonly_cwd_rc": ro_gen_rc,
        "general_readonly_cwd_stderr": rog_err.strip(),
        "router_unwritable_explicit_rc": ro_rtr_rc,
        "router_unwritable_explicit_stderr": ror_err.strip(),
    },
}
with open(out_p, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2)
if errors:
    sys.stderr.write("ERROR: Dual-edition checks failed:\n" + "\n".join(errors) + "\n")
    sys.exit(1)
PYEOF
printf '  [PASS] Dual-edition checks saved to %s/dual_edition_checks.json\n' "$OUT_DIR"

# =============================================================================
# MASTER SUMMARY
# =============================================================================
_uname=$(uname -a)
_go_ver=$(go version 2>/dev/null || echo "unknown")
_qemu_ver=$("$QEMU_BIN" --version 2>/dev/null | head -n 1 || echo "unknown")
_upx_ver=$(upx --version 2>/dev/null | head -n 1 || echo "unknown")
_rust_ver=$("$RUST_RAW_BIN" --version 2>/dev/null | head -n 1 || echo "unknown")
_srv_ver=$("$STAT_SERVER_BIN" --version 2>/dev/null | head -n 1 || echo "unknown")

python3 - "$WORKDIR/env_meta.json" "$_uname" "$_go_ver" "$_qemu_ver" "$_upx_ver" "$_rust_ver" "$_srv_ver" <<'PYEOF'
import json, sys
doc = {
    "uname": sys.argv[2],
    "go_version": sys.argv[3],
    "qemu_version": sys.argv[4],
    "upx_version": sys.argv[5],
    "upstream_rust_client_version": sys.argv[6],
    "upstream_stat_server_version": sys.argv[7],
}
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2)
PYEOF

python3 "$HELPER" build-summary "$OUT_DIR" "$WORKDIR/env_meta.json"
exit 0
