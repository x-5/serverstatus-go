#!/usr/bin/env python3
"""Comprehensive zero-external-binary self-test suite for /home/antigravity/e2e_tests/.

Validates every library module, codec, strict schema validator, OpenSSL PKI generator,
mock HTTP/HTTPS/Proxy/SOCKS5/HTTP2-gRPC fixture, BusyBox shim, ReadOnlyDir, ELF/COP1
auditor, stat_server TOML config generator, QEMU CPU probe parser, CLI runner, and
strict fail-on-missing-binary contract using ONLY Python 3.12 stdlib + /usr/bin/openssl.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import http.client
import json
import math
import os
import py_compile
import shutil
import socket
import ssl
import struct
import sys
import tempfile
import threading
import tomllib
import unittest
import urllib.error
import urllib.request

_E2E_DIR = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_E2E_DIR)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from e2e_tests.lib.busybox_shim import BusyBoxShim, ReadOnlyDir, TemporarySysIdGuard
from e2e_tests.lib.config import (
    DEFAULT_PATHS,
    E2EConfig,
    MissingToolError,
    detect_ipv6_loopback,
)
from e2e_tests.lib.elf_audit import (
    EF_MIPS_ABI_O32,
    EF_MIPS_ARCH_32,
    EF_MIPS_ARCH_32R6,
    EF_MIPS_FP64,
    EF_MIPS_NAN2008,
    ELFCLASS32,
    ELFCLASS64,
    ELFDATA2LSB,
    ELFDATA2MSB,
    EM_386,
    EM_AARCH64,
    EM_ARM,
    EM_MIPS,
    EM_RISCV,
    EM_X86_64,
    ET_EXEC,
    PT_DYNAMIC,
    PT_INTERP,
    PT_LOAD,
    ArchSpec,
    ElfAuditError,
    assert_elf_matches_arch,
    audit_shell_script,
    parse_elf_bytes,
    scan_objdump_cop1,
    verify_sha256sums,
)
from e2e_tests.lib.json_schema import (
    DISK_INFO_SPEC,
    IP_INFO_SPEC,
    JSONSchemaError,
    SYS_INFO_SPEC,
    validate_host_stat_json,
    validate_http_json_request,
)
from e2e_tests.lib.mock_h2_grpc import (
    FLAG_ACK,
    FLAG_END_HEADERS,
    FLAG_END_STREAM,
    FLAG_PADDED,
    FLAG_PRIORITY,
    FT_CONTINUATION,
    FT_DATA,
    FT_HEADERS,
    FT_PING,
    FT_SETTINGS,
    FT_WINDOW_UPDATE,
    H2_CLIENT_PREFACE,
    HpackDecoder,
    HpackError,
    MockH2GRPCServer,
    _pack_h2_frame,
    _read_h2_frame,
    encode_hpack_headers,
    huffman_decode,
    huffman_encode,
    send_grpc_unary_request,
)
from e2e_tests.lib.mock_servers import (
    MockHTTPForwardProxy,
    MockHTTPReportServer,
    MockHTTPSReverseProxy,
    MockSOCKS5Proxy,
    MockTCPTarget,
    PortReservation,
    alloc_closed_port,
    require_valid_json,
    require_valid_proto,
)
from e2e_tests.lib.process import parse_qemu_cpu_help, probe_qemu_config, run_cli
from e2e_tests.lib.proto_wire import (
    ProtoDecodeError,
    WT_LEN,
    WT_VARINT,
    decode_grpc_frame,
    decode_response,
    decode_stat_request,
    encode_grpc_frame,
    encode_response,
    encode_stat_request,
    encode_varint,
    validate_http_protobuf_request,
    validate_stat_request_wire,
)
from e2e_tests.lib.registry import _REGISTRY, _SEEN_IDS, register_test
from e2e_tests.lib.stat_server import generate_config_toml
from e2e_tests.lib.tls_certs import generate_cert_bundle

RUN_E2E_PATH = os.path.join(_E2E_DIR, "run_e2e.py")


def _all_e2e_py_files() -> list[str]:
    files: list[str] = []
    for root, _dirs, names in os.walk(_E2E_DIR):
        for name in sorted(names):
            if name.endswith(".py"):
                files.append(os.path.join(root, name))
    return sorted(files)


def _sample_full_stat_dict() -> dict:
    return {
        "name": "node-test-01",
        "version": "1.8.2-go-router",
        "latest_ts": 1764700000,
        "frame": "data",
        "vnstat": False,
        "online4": True,
        "online6": False,
        "uptime": 86401,
        "load_1": 0.42,
        "load_5": 0.35,
        "load_15": 0.28,
        "ping_10010": 0.0,
        "ping_189": 1.5,
        "ping_10086": 2.0,
        "time_10010": 12.3,
        "time_189": 23.4,
        "time_10086": 34.5,
        "tcp": 42,
        "udp": 12,
        "process": 115,
        "thread": 240,
        "network_rx": 102400,
        "network_tx": 51200,
        "network_in": (1 << 34) + 12345,  # > 2^32 uint64 test
        "network_out": (1 << 33) + 67890,
        "last_network_in": 10000,
        "last_network_out": 20000,
        "cpu": 18.0,
        "memory_total": 8149968,
        "memory_used": 2048000,
        "swap_total": 8388604,
        "swap_used": 1024,
        "hdd_total": 100220,
        "hdd_used": 25000,
        "custom": "extra",
        "sys_info": {
            "name": "node-test-01",
            "version": "1.8.2-go-router",
            "os_name": "Linux",
            "os_arch": "mipsle",
            "os_family": "unix",
            "os_release": "OpenWrt 23.05.5",
            "kernel_version": "5.15.167",
            "cpu_num": 1,
            "cpu_brand": "MediaTek MT7620A",
            "cpu_vender_id": "MIPS 24KEc",
            "host_name": "openwrt-mt7620",
        },
        "ip_info": {
            "query": "203.0.113.10",
            "source": "ip-api.com",
            "continent": "Asia",
            "country": "China",
            "region_name": "Shanghai",
            "city": "Shanghai",
            "isp": "Test ISP",
            "org": "Test Org",
            "as": "AS4134",
            "asname": "CHINANET",
            "lat": 31.2304,
            "lon": 121.4737,
            "timezone": "Asia/Shanghai",
        },
        "gid": "g1",
        "alias": "MT7620-Router",
        "weight": 42,
        "type": "openwrt",
        "location": "CN",
        "notify": True,
        "si": False,
        "disks": [
            {
                "name": "/dev/mtdblock6",
                "mount_point": "/overlay",
                "file_system": "jffs2",
                "total": 8388608,
                "used": 2097152,
                "free": 6291456,
            },
            {
                "name": "/dev/sda1",
                "mount_point": "/mnt/usb",
                "file_system": "ext4",
                "total": 16000000000,
                "used": 4000000000,
                "free": 12000000000,
            },
        ],
    }


def _build_synthetic_elf(
    *,
    ei_class: int,
    ei_data: int,
    e_machine: int,
    e_flags: int = 0,
    ph_types: tuple[int, ...] = (PT_LOAD,),
    extra_tail: bytes = b"",
) -> bytes:
    """Build a minimal valid ELF32 or ELF64 binary with specified endianness, machine, flags, and Phdrs."""
    end = "<" if ei_data == ELFDATA2LSB else ">"
    e_ident = b"\x7fELF" + bytes([ei_class, ei_data, 1, 0]) + b"\x00" * 8
    if ei_class == ELFCLASS32:
        ehsize = 52
        phentsize = 32
        phoff = ehsize
        hdr = struct.pack(
            f"{end}HHIIIIIHHHHHH",
            ET_EXEC, e_machine, 1, 0x400000,
            phoff, 0, e_flags, ehsize,
            phentsize, len(ph_types), 40, 0, 0,
        )
        phdrs = b"".join(struct.pack(f"{end}IIIIIIII", pt, 0, 0, 0, 0, 0, 0, 0) for pt in ph_types)
    else:
        ehsize = 64
        phentsize = 56
        phoff = ehsize
        hdr = struct.pack(
            f"{end}HHIQQQIHHHHHH",
            ET_EXEC, e_machine, 1, 0x400000,
            phoff, 0, e_flags, ehsize,
            phentsize, len(ph_types), 64, 0, 0,
        )
        phdrs = b"".join(struct.pack(f"{end}IIQQQQQQ", pt, 0, 0, 0, 0, 0, 0, 0) for pt in ph_types)
    return e_ident + hdr + phdrs + extra_tail


# ===========================================================================
# 1. Compilation, Pure-Stdlib Imports & Opaque-Box Boundary Audit
# ===========================================================================


class TestAllModulesCompile(unittest.TestCase):
    def test_py_compile_all_files(self) -> None:
        py_files = _all_e2e_py_files()
        self.assertGreaterEqual(len(py_files), 15)
        with tempfile.TemporaryDirectory(prefix="ssr_pyc_") as td:
            for i, path in enumerate(py_files):
                py_compile.compile(str(path), cfile=os.path.join(td, f"m{i}.pyc"), doraise=True)

    def test_pure_stdlib_imports_only(self) -> None:
        allowed_roots = set(sys.stdlib_module_names) | {"e2e_tests", "__future__"}
        for path in _all_e2e_py_files():
            with open(path, "r", encoding="utf-8") as fh:
                tree = ast.parse(fh.read(), filename=path)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertIn(top, allowed_roots, f"Non-stdlib import {top!r} in {path}")
                elif isinstance(node, ast.ImportFrom):
                    if node.level == 0 and node.module:
                        top = node.module.split(".")[0]
                        self.assertIn(top, allowed_roots, f"Non-stdlib from-import {top!r} in {path}")

    def test_opaque_box_no_internal_go_references(self) -> None:
        forbidden = (
            "stat_client_go/" + "internal",
            "stat_client_go/" + "cmd",
        )
        for path in _all_e2e_py_files():
            with open(path, "r", encoding="utf-8") as fh:
                content = fh.read()
            for pat in forbidden:
                self.assertNotIn(pat, content, f"Opaque-box violation: {pat!r} referenced in {path}")


# ===========================================================================
# 2. Runner CLI, Discovery & Config Precedence
# ===========================================================================


class TestRunnerCLIAndDiscovery(unittest.TestCase):
    def test_list_all_tiers_exact_counts(self) -> None:
        res = run_cli([sys.executable, RUN_E2E_PATH, "--tier", "all", "--list"], timeout=10.0)
        self.assertEqual(res.returncode, 0, res.combined)
        self.assertIn("Total listed: 134", res.stdout)
        self.assertIn("Tier 1: 56", res.stdout)
        self.assertIn("Tier 2: 54", res.stdout)
        self.assertIn("Tier 3: 16", res.stdout)
        self.assertIn("Tier 4: 8", res.stdout)

    def test_list_individual_tiers_and_filter(self) -> None:
        for tier, expected in (("1", 56), ("2", 54), ("3", 16), ("4", 8)):
            res = run_cli([sys.executable, RUN_E2E_PATH, "--tier", tier, "--list"], timeout=10.0)
            self.assertEqual(res.returncode, 0, res.combined)
            self.assertIn(f"Total listed: {expected}", res.stdout)

        rf = run_cli([sys.executable, RUN_E2E_PATH, "--tier", "all", "--filter", "T4-08", "--list"], timeout=10.0)
        self.assertEqual(rf.returncode, 0, rf.combined)
        self.assertIn("Total listed: 1", rf.stdout)
        self.assertIn("T4-08", rf.stdout)

    def test_config_cli_overrides_env_overrides_default(self) -> None:
        class DummyArgs:
            general_bin = "/cli/general"
            router_bin = None
            verbose = True

        env = {
            "GENERAL_BIN": "/env/general",
            "ROUTER_BIN": "/env/router",
            "QEMU_BIN": "/env/qemu",
        }
        cfg = E2EConfig.from_env_and_args(args=DummyArgs(), env=env)
        self.assertEqual(cfg.general_bin, "/cli/general")
        self.assertEqual(cfg.router_bin, "/env/router")
        self.assertEqual(cfg.qemu_bin, "/env/qemu")
        self.assertEqual(cfg.stat_server_bin, DEFAULT_PATHS["STAT_SERVER_BIN"])

    def test_register_test_handles_whitespace_only_docstring(self) -> None:
        tid = "SELF-WS-DOC-TEST"
        try:
            @register_test(tid, tier=1, feature="FA1", name="whitespace doc test")
            def _dummy(_cfg: E2EConfig) -> None:
                """   \n\t   """

            tc = next(t for t in _REGISTRY if t.test_id == tid)
            self.assertEqual(tc.description, "")
        finally:
            _REGISTRY[:] = [t for t in _REGISTRY if t.test_id != tid]
            _SEEN_IDS.discard(tid)


# ===========================================================================
# 3. Zero Silent Skips / Fail-On-Missing-Binary Guarantee
# ===========================================================================


class TestFailOnMissingBinaryGuarantee(unittest.TestCase):
    def test_missing_binaries_and_tools_explicitly_fail_never_skip(self) -> None:
        cases = [
            ("T1-FA1-01", "1", ["--general-bin", "/nonexistent/general_bin"]),
            ("T1-FA1-02", "1", ["--router-bin", "/nonexistent/router_bin"]),
            ("T1-FA3-04", "1", ["--stat-server-bin", "/nonexistent/stat_server", "--general-bin", "/bin/sh"]),
            ("T1-FA9-04", "1", ["--objdump-bin", "/nonexistent/objdump", "--router-mipsle-bin", "/bin/sh", "--general-mipsle-bin", "/bin/sh"]),
            ("T2-FA9-03", "2", ["--qemu-bin", "/nonexistent/qemu", "--router-mipsle-bin", "/bin/sh", "--general-mipsle-bin", "/bin/sh"]),
        ]
        with tempfile.TemporaryDirectory(prefix="ssr_self_fail_") as tmp:
            for tid, tier, flags in cases:
                report_path = os.path.join(tmp, f"{tid}.json")
                cmd = [
                    sys.executable, RUN_E2E_PATH,
                    "--tier", tier, "--filter", tid,
                    "--json-report", report_path,
                    *flags,
                ]
                res = run_cli(cmd, timeout=15.0)
                self.assertNotEqual(res.returncode, 0, f"{tid} unexpectedly succeeded:\n{res.combined}")
                self.assertIn("FAIL", res.stdout)
                with open(report_path, "r", encoding="utf-8") as fh:
                    rep = json.load(fh)
                self.assertEqual(rep["summary"]["failed"], 1)
                self.assertEqual(rep["summary"]["passed"], 0)
                self.assertEqual(rep["summary"]["skipped"], 0)
                self.assertIn("/nonexistent/", rep["tests"][0]["error"])


# ===========================================================================
# 4. Protobuf Wire Codec & Validator
# ===========================================================================


class TestProtobufWireCodecAndValidator(unittest.TestCase):
    def test_full_stat_request_roundtrip_all_tags_skipping_5(self) -> None:
        sample = _sample_full_stat_dict()
        raw = encode_stat_request(sample)
        decoded, tags = validate_stat_request_wire(raw)
        self.assertNotIn(5, tags)
        self.assertEqual(decoded["name"], sample["name"])
        self.assertEqual(decoded["network_in"], sample["network_in"])
        self.assertEqual(decoded["network_out"], sample["network_out"])
        self.assertAlmostEqual(decoded["load_1"], sample["load_1"])
        self.assertAlmostEqual(decoded["cpu"], sample["cpu"])
        self.assertEqual(decoded["sys_info"]["cpu_vender_id"], "MIPS 24KEc")
        self.assertEqual(decoded["ip_info"]["timezone"], "Asia/Shanghai")
        self.assertEqual(len(decoded["disks"]), 2)
        self.assertEqual(decoded["disks"][1]["mount_point"], "/mnt/usb")

        # HTTP wrapper validation
        d2, _ = validate_http_protobuf_request({"Content-Type": "application/octet-stream"}, raw)
        self.assertEqual(d2["alias"], "MT7620-Router")

    def test_response_and_grpc_lpm_frame_roundtrip_and_errors(self) -> None:
        resp_raw = encode_response(0, "ok")
        resp_dec, _ = decode_response(resp_raw)
        self.assertEqual(resp_dec, {"code": 0, "message": "ok"})

        neg_raw = encode_response(-5, "err")
        neg_dec, _ = decode_response(neg_raw)
        self.assertEqual(neg_dec, {"code": -5, "message": "err"})

        framed = encode_grpc_frame(resp_raw, compressed=0)
        self.assertEqual(decode_grpc_frame(framed), resp_raw)
        with self.assertRaises(ProtoDecodeError):
            decode_grpc_frame(encode_grpc_frame(resp_raw, compressed=1))
        with self.assertRaises(ProtoDecodeError):
            decode_grpc_frame(framed[:-1])
        with self.assertRaises(ProtoDecodeError):
            decode_grpc_frame(b"\x00\x00")

    def test_proto_negative_rejections(self) -> None:
        # Forbidden tag 5
        bad_tag5 = encode_varint((5 << 3) | WT_VARINT) + encode_varint(1)
        with self.assertRaises(ProtoDecodeError):
            decode_stat_request(bad_tag5)

        # Tag 0 illegal
        with self.assertRaises(ProtoDecodeError):
            decode_stat_request(b"\x00\x01")

        # Unknown tag 99
        bad_tag99 = encode_varint((99 << 3) | WT_VARINT) + encode_varint(1)
        with self.assertRaises(ProtoDecodeError):
            decode_stat_request(bad_tag99)

        # Wire type mismatch (tag 1 is LEN, send VARINT)
        bad_wt = encode_varint((1 << 3) | WT_VARINT) + encode_varint(1)
        with self.assertRaises(ProtoDecodeError):
            decode_stat_request(bad_wt)

        # Truncated varint
        with self.assertRaises(ProtoDecodeError):
            decode_stat_request(b"\x08\x80")

        # >10 byte varint
        bad_v = encode_varint((3 << 3) | WT_VARINT) + (b"\x81" * 10 + b"\x01")
        with self.assertRaises(ProtoDecodeError):
            decode_stat_request(bad_v)

        # Bad UTF-8 string
        bad_utf8 = encode_varint((1 << 3) | WT_LEN) + encode_varint(2) + b"\xff\xfe"
        with self.assertRaises(ProtoDecodeError):
            decode_stat_request(bad_utf8)

        # Invalid bool varint (2)
        bad_bool = encode_varint((7 << 3) | WT_VARINT) + encode_varint(2)
        with self.assertRaises(ProtoDecodeError):
            decode_stat_request(bad_bool)

        # uint32 overflow on tcp (tag 19)
        bad_u32 = encode_varint((19 << 3) | WT_VARINT) + encode_varint(1 << 33)
        with self.assertRaises(ProtoDecodeError):
            decode_stat_request(bad_u32)

        # NaN double on cpu (tag 29)
        bad_nan = encode_varint((29 << 3) | 1) + struct.pack("<d", math.nan)
        with self.assertRaises(ProtoDecodeError):
            decode_stat_request(bad_nan)

        # Gzip magic rejected
        with self.assertRaises(ProtoDecodeError):
            validate_stat_request_wire(b"\x1f\x8b\x08\x00\x00\x00")

        # si=True rejected
        si_true = _sample_full_stat_dict()
        si_true["si"] = True
        with self.assertRaises(ProtoDecodeError):
            validate_stat_request_wire(encode_stat_request(si_true))

        # Empty name rejected
        no_name = _sample_full_stat_dict()
        no_name["name"] = ""
        with self.assertRaises(ProtoDecodeError):
            validate_stat_request_wire(encode_stat_request(no_name))

        # Underflow sentinel rejected
        uf = _sample_full_stat_dict()
        uf["tcp"] = 4294967295
        with self.assertRaises(ProtoDecodeError):
            validate_stat_request_wire(encode_stat_request(uf))

        # Content-Encoding gzip rejected
        valid_raw = encode_stat_request(_sample_full_stat_dict())
        with self.assertRaises(ProtoDecodeError):
            validate_http_protobuf_request(
                {"Content-Type": "application/octet-stream", "Content-Encoding": "gzip"},
                valid_raw,
            )


# ===========================================================================
# 5. Strict JSON Schema Validator
# ===========================================================================


class TestStrictJSONValidator(unittest.TestCase):
    def test_valid_full_and_minimal_optional_payloads(self) -> None:
        full = _sample_full_stat_dict()
        validate_host_stat_json(full)
        validate_http_json_request(
            {"Content-Type": "application/json; charset=utf-8"},
            json.dumps(full).encode("utf-8"),
        )

        minimal = copy.deepcopy(full)
        minimal["sys_info"] = None
        minimal["ip_info"] = None
        minimal["disks"] = []
        validate_host_stat_json(minimal)

    def test_rejects_cpu_vendor_id_typo_and_missing_nested_fields(self) -> None:
        # (a) cpu_vendor_id typo
        bad_typo = _sample_full_stat_dict()
        bad_typo["sys_info"]["cpu_vendor_id"] = bad_typo["sys_info"].pop("cpu_vender_id")
        with self.assertRaises(JSONSchemaError) as ctx:
            validate_host_stat_json(bad_typo)
        self.assertIn("cpu_vender_id", str(ctx.exception))

        # (b) Every single missing field in SysInfo (11)
        for key in SYS_INFO_SPEC:
            obj = _sample_full_stat_dict()
            del obj["sys_info"][key]
            with self.assertRaises(JSONSchemaError, msg=f"Failed to reject missing sys_info.{key}"):
                validate_host_stat_json(obj)

        # (c) Every single missing field in IpInfo (13)
        for key in IP_INFO_SPEC:
            obj = _sample_full_stat_dict()
            del obj["ip_info"][key]
            with self.assertRaises(JSONSchemaError, msg=f"Failed to reject missing ip_info.{key}"):
                validate_host_stat_json(obj)

        # (d) Every single missing field in DiskInfo (6)
        for key in DISK_INFO_SPEC:
            obj = _sample_full_stat_dict()
            del obj["disks"][0][key]
            with self.assertRaises(JSONSchemaError, msg=f"Failed to reject missing disks[0].{key}"):
                validate_host_stat_json(obj)

    def test_rejects_null_disks_si_true_bool_as_int_underflow_and_missing_top_fields(self) -> None:
        # disks: null
        d_null = _sample_full_stat_dict()
        d_null["disks"] = None
        with self.assertRaises(JSONSchemaError):
            validate_host_stat_json(d_null)

        # si: true
        si_t = _sample_full_stat_dict()
        si_t["si"] = True
        with self.assertRaises(JSONSchemaError):
            validate_host_stat_json(si_t)

        # Python bool != int guard
        bool_int = _sample_full_stat_dict()
        bool_int["tcp"] = True
        with self.assertRaises(JSONSchemaError):
            validate_host_stat_json(bool_int)

        # Underflow sentinels
        for sent in (4294967294, 4294967295):
            uf = _sample_full_stat_dict()
            uf["process"] = sent
            with self.assertRaises(JSONSchemaError):
                validate_host_stat_json(uf)

        # Missing required top-level fields
        for k in ("name", "uptime", "thread", "hdd_total", "online4"):
            m = _sample_full_stat_dict()
            del m[k]
            with self.assertRaises(JSONSchemaError):
                validate_host_stat_json(m)

        # Content-Encoding gzip rejected
        with self.assertRaises(JSONSchemaError):
            validate_http_json_request(
                {"Content-Type": "application/json", "Content-Encoding": "gzip"},
                json.dumps(_sample_full_stat_dict()).encode("utf-8"),
            )


# ===========================================================================
# 6. Ephemeral OpenSSL PKI & Real TLS/mTLS Handshakes
# ===========================================================================


class TestEphemeralOpenSSLCertsAndTLS(unittest.TestCase):
    def test_mtls_accepts_trusted_and_rejects_missing_or_untrusted_certs(self) -> None:
        with generate_cert_bundle() as certs:
            srv_ctx = certs.make_server_ssl_context(mtls=True)
            srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv_sock.bind(("127.0.0.1", 0))
            port = srv_sock.getsockname()[1]
            srv_sock.listen(8)
            stop_ev = threading.Event()

            def _accept_loop() -> None:
                srv_sock.settimeout(0.2)
                while not stop_ev.is_set():
                    try:
                        conn, _ = srv_sock.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    try:
                        with srv_ctx.wrap_socket(conn, server_side=True) as tls_c:
                            data = tls_c.recv(1024)
                            if data:
                                tls_c.sendall(b"ECHO:" + data)
                    except (ssl.SSLError, OSError):
                        pass
                    finally:
                        try:
                            conn.close()
                        except OSError:
                            pass

            t = threading.Thread(target=_accept_loop, daemon=True)
            t.start()
            try:
                # (a) Valid mTLS succeeds
                c_ok = certs.make_client_ssl_context(mtls=True, verify=True)
                with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
                    with c_ok.wrap_socket(s, server_hostname="localhost") as ts:
                        ts.sendall(b"hello-mtls")
                        self.assertEqual(ts.recv(64), b"ECHO:hello-mtls")

                # (b) Missing client cert rejected by server
                c_nocert = certs.make_client_ssl_context(mtls=False, verify=True)
                with self.assertRaises((ssl.SSLError, OSError)):
                    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
                        with c_nocert.wrap_socket(s, server_hostname="localhost") as ts:
                            ts.sendall(b"should-fail")
                            resp = ts.recv(64)
                            if not resp:
                                raise ssl.SSLError("EOF after missing client cert")

                # (c) Client with wrong/untrusted CA rejects server cert
                c_badca = certs.make_client_ssl_context(mtls=True, verify=True, untrusted_ca=True)
                with self.assertRaises(ssl.SSLError):
                    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
                        with c_badca.wrap_socket(s, server_hostname="localhost"):
                            pass
            finally:
                stop_ev.set()
                srv_sock.close()
                t.join(timeout=3.0)


# ===========================================================================
# 7. Mock HTTP, HTTPS Reverse Proxy, HTTP Forward/CONNECT Proxy, SOCKS5 & TCP
# ===========================================================================


class TestMockHTTPAndProxyFixtures(unittest.TestCase):
    def test_mock_http_report_ipv4_ipv6_auth_and_status_sequence(self) -> None:
        sample = _sample_full_stat_dict()
        body_js = json.dumps(sample).encode("utf-8")
        body_pb = encode_stat_request(sample)

        with MockHTTPReportServer(
            status_sequence=[500, 200],
            expected_single_auth={"h1": "p1"},
        ) as srv:
            # Unauthorized -> 401
            conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
            conn.request("POST", "/report", body=body_js, headers={"Content-Type": "application/json"})
            self.assertEqual(conn.getresponse().status, 401)
            conn.close()

            # Valid Basic Auth -> first status 500, then 200
            hdrs = {
                "Authorization": "Basic aDE6cDE=",  # h1:p1
                "ssr-auth": "single",
                "Content-Type": "application/octet-stream",
            }
            for exp_status in (500, 200):
                conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
                conn.request("POST", "/report", body=body_pb, headers=hdrs)
                self.assertEqual(conn.getresponse().status, exp_status)
                conn.close()

            reqs = srv.wait_for_requests(min_count=3, timeout=5.0)
            self.assertIsNone(reqs[2].validation_error)
            self.assertEqual(reqs[2].decoded_proto["name"], sample["name"])

        if detect_ipv6_loopback():
            with MockHTTPReportServer(host="::1") as srv6:
                conn = http.client.HTTPConnection("::1", srv6.port, timeout=5)
                conn.request("POST", "/report", body=body_js, headers={"Content-Type": "application/json"})
                self.assertEqual(conn.getresponse().status, 200)
                conn.close()
                self.assertEqual(len(srv6.wait_for_requests(min_count=1)), 1)

    def test_https_reverse_proxy_and_http_forward_connect_proxy(self) -> None:
        body = json.dumps(_sample_full_stat_dict()).encode("utf-8")
        with (
            generate_cert_bundle() as certs,
            MockHTTPReportServer() as upstream,
            MockHTTPSReverseProxy("127.0.0.1", upstream.port, certs.make_server_ssl_context()) as rev,
            MockHTTPForwardProxy() as px,
        ):
            # Untrusted fails without CA
            with self.assertRaises(urllib.error.URLError):
                urllib.request.urlopen(rev.report_url, data=body, timeout=5)

            # Trusted CA succeeds through HTTPS reverse proxy
            opener_ca = urllib.request.build_opener(
                urllib.request.ProxyHandler({}),
                urllib.request.HTTPSHandler(context=certs.make_client_ssl_context(verify=True)),
            )
            req = urllib.request.Request(
                rev.report_url,
                data=body,
                headers={"Content-Type": "application/json", "ssr-auth": "single"},
            )
            with opener_ca.open(req, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
            self.assertEqual(rev.forwarded_count, 1)

            # Plain HTTP forward proxy
            opener_px = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": px.proxy_url, "https": px.proxy_url}),
                urllib.request.HTTPSHandler(context=certs.make_client_ssl_context(verify=True)),
            )
            req_http = urllib.request.Request(
                upstream.report_url,
                data=body,
                headers={"Content-Type": "application/json"},
            )
            with opener_px.open(req_http, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
            self.assertEqual(px.forward_count, 1)

            # HTTPS CONNECT tunnel through HTTP forward proxy
            req_https = urllib.request.Request(
                rev.report_url,
                data=body,
                headers={"Content-Type": "application/json"},
            )
            with opener_px.open(req_https, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
            self.assertEqual(px.connect_count, 1)

    def test_socks5_proxy_no_auth_and_userpass_and_tcp_targets(self) -> None:
        with MockHTTPReportServer() as srv, MockSOCKS5Proxy() as s5_open, MockSOCKS5Proxy(username="u1", password="s1") as s5_auth:
            # No-auth SOCKS5 CONNECT to MockHTTPReportServer
            with socket.create_connection(("127.0.0.1", s5_open.port), timeout=5) as s:
                s.sendall(b"\x05\x01\x00")
                self.assertEqual(s.recv(2), b"\x05\x00")
                s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", srv.port))
                rep = s.recv(10)
                self.assertEqual(rep[:2], b"\x05\x00")
                s.sendall(b"GET /report HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n")
                self.assertIn(b"200 OK", s.recv(256))
            self.assertEqual(s5_open.connect_count, 1)

            # User/pass SOCKS5 CONNECT (DOMAIN atyp=3)
            with socket.create_connection(("127.0.0.1", s5_auth.port), timeout=5) as s:
                s.sendall(b"\x05\x01\x02")
                self.assertEqual(s.recv(2), b"\x05\x02")
                s.sendall(b"\x01\x02u1\x02s1")
                self.assertEqual(s.recv(2), b"\x01\x00")
                host_b = b"localhost"
                s.sendall(b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + struct.pack("!H", srv.port))
                self.assertEqual(s.recv(10)[:2], b"\x05\x00")
                s.sendall(b"GET /report HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n")
                self.assertIn(b"200 OK", s.recv(256))
            self.assertEqual(s5_auth.connect_count, 1)

        # MockTCPTarget, alloc_closed_port, and PortReservation
        with MockTCPTarget() as tgt:
            with socket.create_connection(("127.0.0.1", tgt.port), timeout=5):
                pass
            # Allow accept thread brief moment
            for _ in range(20):
                if tgt.connect_count >= 1:
                    break
                threading.Event().wait(0.05)
            self.assertGreaterEqual(tgt.connect_count, 1)

        closed_p = alloc_closed_port("127.0.0.1")
        with self.assertRaises(ConnectionRefusedError):
            socket.create_connection(("127.0.0.1", closed_p), timeout=2)

        with PortReservation("127.0.0.1") as res:
            with self.assertRaises(ConnectionRefusedError):
                socket.create_connection(("127.0.0.1", res.port), timeout=2)
            reserved_port = res.port
            res.release()
            with MockHTTPReportServer(host="127.0.0.1", port=reserved_port) as rebound:
                self.assertEqual(rebound.port, reserved_port)

    def test_port_reservation_blocks_reuseaddr_steal_and_allows_rebind_after_release(self) -> None:
        with PortReservation("127.0.0.1") as res:
            port = res.port
            # Plain socket cannot steal reserved port
            s_plain = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                with self.assertRaises(OSError):
                    s_plain.bind(("127.0.0.1", port))
            finally:
                s_plain.close()

            # Socket with SO_REUSEADDR=1 MUST ALSO fail to bind while PortReservation holds the port
            s_reuse = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s_reuse.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                with self.assertRaises(OSError):
                    s_reuse.bind(("127.0.0.1", port))
            finally:
                s_reuse.close()

            res.release()

            # Immediately after release(), SO_REUSEADDR=1 socket can bind and listen cleanly
            s_after = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s_after.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s_after.bind(("127.0.0.1", port))
                s_after.listen(1)
            finally:
                s_after.close()

    def test_mock_http_rejects_empty_body_and_unsupported_content_type(self) -> None:
        sample = _sample_full_stat_dict()
        valid_js = json.dumps(sample).encode("utf-8")
        valid_pb = encode_stat_request(sample)

        with MockHTTPReportServer(auto_validate=True) as srv:
            # (1) Empty POST with application/json -> validation_error populated
            conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
            conn.request("POST", "/report", body=b"", headers={"Content-Type": "application/json"})
            conn.getresponse().read()
            conn.close()
            r_empty_js = srv.wait_for_requests(min_count=1, timeout=5.0)[-1]
            self.assertIsNotNone(r_empty_js.validation_error)
            self.assertIn("empty", r_empty_js.validation_error.lower())
            with self.assertRaises(AssertionError):
                require_valid_json(r_empty_js)

            # (2) Empty POST with application/octet-stream -> validation_error populated
            srv.clear_requests()
            conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
            conn.request("POST", "/report", body=b"", headers={"Content-Type": "application/octet-stream"})
            conn.getresponse().read()
            conn.close()
            r_empty_pb = srv.wait_for_requests(min_count=1, timeout=5.0)[-1]
            self.assertIsNotNone(r_empty_pb.validation_error)
            with self.assertRaises(AssertionError):
                require_valid_proto(r_empty_pb)

            # (3) POST with Content-Type: text/plain -> validation_error populated
            srv.clear_requests()
            conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
            conn.request("POST", "/report", body=b"NOT_JSON_OR_PROTO", headers={"Content-Type": "text/plain"})
            conn.getresponse().read()
            conn.close()
            r_txt = srv.wait_for_requests(min_count=1, timeout=5.0)[-1]
            self.assertIsNotNone(r_txt.validation_error)
            self.assertIn("Unsupported Content-Type", r_txt.validation_error)
            with self.assertRaises(AssertionError):
                require_valid_json(r_txt)

            # (4) POST with missing Content-Type -> validation_error populated
            srv.clear_requests()
            conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
            conn.request("POST", "/report", body=valid_js, headers={})
            conn.getresponse().read()
            conn.close()
            r_noct = srv.wait_for_requests(min_count=1, timeout=5.0)[-1]
            self.assertIsNotNone(r_noct.validation_error)
            self.assertIn("Unsupported Content-Type", r_noct.validation_error)

            # (5) GET /report smoke probe preserves validation_error=None
            srv.clear_requests()
            conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
            conn.request("GET", "/report")
            conn.getresponse().read()
            conn.close()
            r_get = srv.wait_for_requests(min_count=1, timeout=5.0)[-1]
            self.assertIsNone(r_get.validation_error)

            # (6) require_valid_json / require_valid_proto accept matching & reject mismatched encoding
            srv.clear_requests()
            conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
            conn.request("POST", "/report", body=valid_pb, headers={"Content-Type": "application/octet-stream"})
            conn.getresponse().read()
            conn.close()
            r_pb = srv.wait_for_requests(min_count=1, timeout=5.0)[-1]
            self.assertEqual(require_valid_proto(r_pb)["name"], sample["name"])
            with self.assertRaises(AssertionError):
                require_valid_json(r_pb)

    def test_proxy_counters_race_free_on_upstream_wakeup(self) -> None:
        """25-iteration deterministic race regression for MockHTTPSReverseProxy & MockHTTPForwardProxy."""
        body = json.dumps(_sample_full_stat_dict()).encode("utf-8")
        iterations = 25

        with (
            generate_cert_bundle() as certs,
            MockHTTPReportServer() as upstream,
            MockHTTPSReverseProxy("127.0.0.1", upstream.port, certs.make_server_ssl_context()) as rev,
            MockHTTPForwardProxy() as px,
        ):
            cli_ctx = certs.make_client_ssl_context(verify=True)

            # 25 iterations through MockHTTPSReverseProxy
            for i in range(iterations):
                upstream.clear_requests()
                errs: list[BaseException] = []
                statuses: list[int] = []

                def _send_rev() -> None:
                    try:
                        conn = http.client.HTTPSConnection("127.0.0.1", rev.port, context=cli_ctx, timeout=5)
                        try:
                            conn.request("POST", "/report", body=body, headers={"Content-Type": "application/json"})
                            resp = conn.getresponse()
                            resp.read()
                            statuses.append(resp.status)
                        finally:
                            conn.close()
                    except BaseException as exc:
                        errs.append(exc)

                t = threading.Thread(target=_send_rev, daemon=True)
                t.start()
                upstream.wait_for_requests(min_count=1, timeout=5.0)
                # Counter MUST ALREADY reflect the request the instant upstream wakes wait_for_requests!
                self.assertGreaterEqual(
                    rev.forwarded_count,
                    i + 1,
                    f"MockHTTPSReverseProxy counter raced on iteration {i + 1}: {rev.forwarded_count}",
                )
                t.join(timeout=5.0)
                self.assertFalse(errs, f"Reverse proxy sender error: {errs}")
                self.assertEqual(statuses, [200])

            # 25 iterations through MockHTTPForwardProxy
            for i in range(iterations):
                upstream.clear_requests()
                errs = []
                statuses = []

                def _send_px() -> None:
                    try:
                        conn = http.client.HTTPConnection("127.0.0.1", px.port, timeout=5)
                        try:
                            conn.request(
                                "POST",
                                upstream.report_url,
                                body=body,
                                headers={"Content-Type": "application/json"},
                            )
                            resp = conn.getresponse()
                            resp.read()
                            statuses.append(resp.status)
                        finally:
                            conn.close()
                    except BaseException as exc:
                        errs.append(exc)

                t = threading.Thread(target=_send_px, daemon=True)
                t.start()
                upstream.wait_for_requests(min_count=1, timeout=5.0)
                # Counter MUST ALREADY reflect the request the instant upstream wakes wait_for_requests!
                self.assertGreaterEqual(
                    px.forward_count,
                    i + 1,
                    f"MockHTTPForwardProxy forward_count raced on iteration {i + 1}: {px.forward_count}",
                )
                self.assertGreaterEqual(px.total_requests, i + 1)
                t.join(timeout=5.0)
                self.assertFalse(errs, f"Forward proxy sender error: {errs}")
                self.assertEqual(statuses, [200])

    def test_proxies_return_502_and_record_status_on_upstream_failure(self) -> None:
        """Both proxies must return HTTP 502 (incl. HEAD), record 502 (never 0), recover on 200, and validate CONNECT."""
        body = json.dumps(_sample_full_stat_dict()).encode("utf-8")

        def _start_accept_and_drop_listener(
            bind_port: int,
            max_accepts: int,
        ) -> tuple[int, socket.socket, threading.Thread, threading.Event]:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", bind_port))
            srv.listen(8)
            srv.settimeout(0.2)
            actual_port = srv.getsockname()[1]
            stop_ev = threading.Event()

            def _loop() -> None:
                accepted = 0
                while not stop_ev.is_set() and accepted < max_accepts:
                    try:
                        conn, _ = srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    accepted += 1
                    try:
                        conn.settimeout(0.5)
                        try:
                            conn.recv(4096)
                        except OSError:
                            pass
                    finally:
                        try:
                            conn.close()
                        except OSError:
                            pass

            thread = threading.Thread(target=_loop, daemon=True)
            thread.start()
            return actual_port, srv, thread, stop_ev

        def _start_head_cl42_listener(
            max_accepts: int,
        ) -> tuple[int, socket.socket, threading.Thread, threading.Event]:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0))
            srv.listen(8)
            srv.settimeout(0.2)
            actual_port = srv.getsockname()[1]
            stop_ev = threading.Event()

            def _loop() -> None:
                accepted = 0
                while not stop_ev.is_set() and accepted < max_accepts:
                    try:
                        conn, _ = srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    accepted += 1
                    try:
                        conn.settimeout(1.0)
                        try:
                            conn.recv(4096)
                        except OSError:
                            pass
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\n"
                            b"Content-Type: text/plain\r\n"
                            b"Content-Length: 42\r\n"
                            b"Connection: close\r\n\r\n"
                        )
                    except OSError:
                        pass
                    finally:
                        try:
                            conn.close()
                        except OSError:
                            pass

            thread = threading.Thread(target=_loop, daemon=True)
            thread.start()
            return actual_port, srv, thread, stop_ev

        def _req_rev(port: int, cli_ctx: ssl.SSLContext, method: str = "POST") -> tuple[int, bytes, str | None]:
            conn = http.client.HTTPSConnection("127.0.0.1", port, context=cli_ctx, timeout=5)
            try:
                req_body = body if method == "POST" else None
                hdrs = {"Content-Type": "application/json"} if method == "POST" else {}
                conn.request(method, "/report", body=req_body, headers=hdrs)
                resp = conn.getresponse()
                data = resp.read()
                return resp.status, data, resp.getheader("Content-Length")
            finally:
                conn.close()

        def _req_px(px_port: int, target_port: int, method: str = "POST") -> tuple[int, bytes, str | None]:
            conn = http.client.HTTPConnection("127.0.0.1", px_port, timeout=5)
            try:
                req_body = body if method == "POST" else None
                hdrs = {"Content-Type": "application/json"} if method == "POST" else {}
                conn.request(method, f"http://127.0.0.1:{target_port}/report", body=req_body, headers=hdrs)
                resp = conn.getresponse()
                data = resp.read()
                return resp.status, data, resp.getheader("Content-Length")
            finally:
                conn.close()

        def _raw_connect(px_port: int, authority: str) -> str:
            with socket.create_connection(("127.0.0.1", px_port), timeout=5.0) as s:
                s.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode("ascii"))
                resp = s.recv(4096)
            return resp.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")

        with generate_cert_bundle() as certs, MockHTTPForwardProxy() as px:
            cli_ctx = certs.make_client_ssl_context(verify=True)

            # (a) Guaranteed-closed upstream port via alloc_closed_port -> POST & HEAD both return 502 & record 502
            closed_port = alloc_closed_port("127.0.0.1")
            with MockHTTPSReverseProxy("127.0.0.1", closed_port, certs.make_server_ssl_context()) as rev_closed:
                st_post, _, _ = _req_rev(rev_closed.port, cli_ctx, "POST")
                st_head, head_body, _ = _req_rev(rev_closed.port, cli_ctx, "HEAD")
                self.assertEqual(st_post, 502)
                self.assertEqual(st_head, 502)
                self.assertEqual(head_body, b"")
                self.assertEqual(rev_closed.forwarded_count, 2)
                self.assertEqual(
                    rev_closed.forwarded_requests,
                    [("POST", "/report", 502, len(body)), ("HEAD", "/report", 502, 0)],
                )

            st_post, _, _ = _req_px(px.port, closed_port, "POST")
            st_head, head_body, _ = _req_px(px.port, closed_port, "HEAD")
            self.assertEqual(st_post, 502)
            self.assertEqual(st_head, 502)
            self.assertEqual(head_body, b"")
            self.assertEqual(px.forward_count, 2)
            self.assertEqual(
                px.http_requests[:2],
                [
                    ("POST", f"http://127.0.0.1:{closed_port}/report", 502),
                    ("HEAD", f"http://127.0.0.1:{closed_port}/report", 502),
                ],
            )

            # CONNECT error handling: malformed authorities -> 400 Bad Request; closed upstream -> 502 Bad Gateway
            self.assertIn("400 Bad Request", _raw_connect(px.port, "[::1"))
            self.assertIn("400 Bad Request", _raw_connect(px.port, "127.0.0.1:notaport"))
            self.assertIn("502 Bad Gateway", _raw_connect(px.port, f"127.0.0.1:{closed_port}"))
            self.assertEqual(px.connect_count, 0)

            # (b) Closed reserved port + accept-then-close upstream (RemoteDisconnected) + subsequent live 200 (POST & HEAD)
            with PortReservation("127.0.0.1") as res:
                target_port = res.port
                with MockHTTPSReverseProxy("127.0.0.1", target_port, certs.make_server_ssl_context()) as rev:
                    self.assertEqual(_req_rev(rev.port, cli_ctx, "POST")[0], 502)
                    self.assertEqual(rev.forwarded_requests[-1][2], 502)
                    res.release()

                    drop_port, drop_sock, drop_thread, drop_stop = _start_accept_and_drop_listener(
                        target_port,
                        max_accepts=2,
                    )
                    try:
                        self.assertEqual(drop_port, target_port)
                        self.assertEqual(_req_rev(rev.port, cli_ctx, "POST")[0], 502)
                        self.assertEqual(_req_px(px.port, drop_port, "POST")[0], 502)
                    finally:
                        drop_stop.set()
                        drop_sock.close()
                        drop_thread.join(timeout=3.0)

                    with MockHTTPReportServer(host="127.0.0.1", port=target_port) as live_up:
                        self.assertEqual(_req_rev(rev.port, cli_ctx, "POST")[0], 200)
                        st_rh, body_rh, _ = _req_rev(rev.port, cli_ctx, "HEAD")
                        self.assertEqual(st_rh, 200)
                        self.assertEqual(body_rh, b"")

                        self.assertEqual(_req_px(px.port, live_up.port, "POST")[0], 200)
                        st_ph, body_ph, _ = _req_px(px.port, live_up.port, "HEAD")
                        self.assertEqual(st_ph, 200)
                        self.assertEqual(body_ph, b"")

                        live_reqs = live_up.wait_for_requests(min_count=4, timeout=5.0)
                        self.assertEqual(len(live_reqs), 4)

                    self.assertEqual(rev.forwarded_count, 4)
                    self.assertEqual([entry[2] for entry in rev.forwarded_requests], [502, 502, 200, 200])
                    self.assertNotIn(0, [entry[2] for entry in rev.forwarded_requests])

            self.assertEqual(px.forward_count, 5)
            self.assertEqual([entry[2] for entry in px.http_requests], [502, 502, 502, 200, 200])
            self.assertNotIn(0, [entry[2] for entry in px.http_requests])

            # (c) RFC 9110 HEAD Content-Length preservation with empty body on BOTH proxies
            cl_port, cl_sock, cl_thread, cl_stop = _start_head_cl42_listener(max_accepts=2)
            try:
                with MockHTTPSReverseProxy("127.0.0.1", cl_port, certs.make_server_ssl_context()) as rev_cl:
                    st_r, body_r, cl_r = _req_rev(rev_cl.port, cli_ctx, "HEAD")
                    self.assertEqual(st_r, 200)
                    self.assertEqual(body_r, b"")
                    self.assertEqual(cl_r, "42")
                    self.assertEqual(rev_cl.forwarded_requests, [("HEAD", "/report", 200, 0)])

                st_p, body_p, cl_p = _req_px(px.port, cl_port, "HEAD")
                self.assertEqual(st_p, 200)
                self.assertEqual(body_p, b"")
                self.assertEqual(cl_p, "42")
            finally:
                cl_stop.set()
                cl_sock.close()
                cl_thread.join(timeout=3.0)

    def test_mock_servers_20_thread_barrier_mixed_200_502_concurrency(self) -> None:
        """20-thread simultaneous barrier mixed 200+502 burst proves request_queue_size=128 eliminates listen drops."""
        body = json.dumps(_sample_full_stat_dict()).encode("utf-8")

        with (
            MockHTTPReportServer() as live_up,
            MockHTTPForwardProxy() as px,
            MockSOCKS5Proxy() as s5,
            MockH2GRPCServer() as h2,
            PortReservation("127.0.0.1") as closed_res,
        ):
            # Confirm all 3 dual-stack mock server classes configure listen backlog >= 128
            self.assertIsNotNone(live_up._server)
            self.assertIsNotNone(px._server)
            self.assertIsNotNone(s5._server)
            self.assertIsNotNone(h2._server)
            assert live_up._server is not None and px._server is not None
            assert s5._server is not None and h2._server is not None
            self.assertGreaterEqual(live_up._server.request_queue_size, 128)
            self.assertGreaterEqual(px._server.request_queue_size, 128)
            self.assertGreaterEqual(s5._server.request_queue_size, 128)
            self.assertGreaterEqual(h2._server.request_queue_size, 128)

            # (a) 20-thread simultaneous barrier burst on MockHTTPForwardProxy: 10 live (200) + 10 closed (502)
            barrier = threading.Barrier(20, timeout=10.0)
            results: list[tuple[int, bool, int]] = []
            errors: list[tuple[int, str, str]] = []
            res_lock = threading.Lock()
            methods = ("POST", "GET", "HEAD")

            def _worker(idx: int) -> None:
                is_live = idx < 10
                method = methods[idx % len(methods)]
                target_port = live_up.port if is_live else closed_res.port
                url = f"http://127.0.0.1:{target_port}/report?i={idx}"
                try:
                    barrier.wait()
                    conn = http.client.HTTPConnection("127.0.0.1", px.port, timeout=10)
                    try:
                        req_body = body if method == "POST" else None
                        hdrs = {"Content-Type": "application/json"} if method == "POST" else {}
                        conn.request(method, url, body=req_body, headers=hdrs)
                        resp = conn.getresponse()
                        resp.read()
                        with res_lock:
                            results.append((idx, is_live, resp.status))
                    finally:
                        conn.close()
                except BaseException as exc:
                    with res_lock:
                        errors.append((idx, type(exc).__name__, str(exc)))

            threads = [threading.Thread(target=_worker, args=(i,), daemon=True) for i in range(20)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=15.0)
                self.assertFalse(t.is_alive(), "Concurrent proxy worker thread timed out")

            self.assertEqual(errors, [], f"Connection drops/errors in 20-thread mixed burst: {errors}")
            self.assertEqual(len(results), 20)
            self.assertEqual(sum(1 for _, is_live, st in results if is_live and st == 200), 10)
            self.assertEqual(sum(1 for _, is_live, st in results if not is_live and st == 502), 10)

            self.assertEqual(px.forward_count, 20)
            recorded_statuses = [entry[2] for entry in px.http_requests]
            self.assertEqual(recorded_statuses.count(200), 10)
            self.assertEqual(recorded_statuses.count(502), 10)
            self.assertEqual(recorded_statuses.count(0), 0)
            self.assertEqual(len(live_up.get_requests()), 10)

            # (b) 20-thread simultaneous direct burst on MockHTTPReportServer
            live_up.clear_requests()
            barrier2 = threading.Barrier(20, timeout=10.0)
            direct_statuses: list[int] = []
            direct_errors: list[tuple[int, str, str]] = []

            def _direct_worker(idx: int) -> None:
                try:
                    barrier2.wait()
                    conn = http.client.HTTPConnection("127.0.0.1", live_up.port, timeout=10)
                    try:
                        conn.request("POST", f"/report?d={idx}", body=body, headers={"Content-Type": "application/json"})
                        resp = conn.getresponse()
                        resp.read()
                        with res_lock:
                            direct_statuses.append(resp.status)
                    finally:
                        conn.close()
                except BaseException as exc:
                    with res_lock:
                        direct_errors.append((idx, type(exc).__name__, str(exc)))

            threads2 = [threading.Thread(target=_direct_worker, args=(i,), daemon=True) for i in range(20)]
            for t in threads2:
                t.start()
            for t in threads2:
                t.join(timeout=15.0)
                self.assertFalse(t.is_alive(), "Concurrent direct worker thread timed out")

            self.assertEqual(direct_errors, [], f"Direct MockHTTPReportServer burst errors: {direct_errors}")
            self.assertEqual(direct_statuses, [200] * 20)
            self.assertEqual(len(live_up.get_requests()), 20)


# ===========================================================================
# 8. HTTP/2 gRPC Mock Server & Complete RFC 7541 HPACK Decoder
# ===========================================================================


class TestMockH2GRPCAndHPACK(unittest.TestCase):
    def test_rfc7541_huffman_and_appendix_c_vectors(self) -> None:
        # Round-trip all 256 possible byte values through Huffman table
        all_bytes = bytes(range(256))
        self.assertEqual(huffman_decode(huffman_encode(all_bytes)), all_bytes)

        # Reject invalid non-1 padding and >7 bit overlong padding
        with self.assertRaises(HpackError):
            huffman_decode(b"\xff")  # 8 ones padding (>7 bits)
        with self.assertRaises(HpackError):
            huffman_decode(b"\x00\x00")  # '0'(00000) '0'(00000) '0'(00000) + trailing '0' bit

        # RFC 7541 Appendix C.4.1 / C.4.2 / C.4.3 (Huffman + dynamic table)
        dec = HpackDecoder()
        c41 = bytes.fromhex("828684418cf1e3c2e5f23a6ba0ab90f4ff")
        self.assertEqual(
            dec.decode(c41),
            [
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com"),
            ],
        )
        c42 = bytes.fromhex("828684be5886a8eb10649cbf")
        self.assertEqual(
            dec.decode(c42),
            [
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com"),
                ("cache-control", "no-cache"),
            ],
        )
        c43 = bytes.fromhex("828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf")
        self.assertEqual(
            dec.decode(c43),
            [
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/index.html"),
                (":authority", "www.example.com"),
                ("custom-key", "custom-value"),
            ],
        )

    def test_h2c_and_tls_alpn_mtls_grpc_unary_rpc(self) -> None:
        payload = encode_stat_request(_sample_full_stat_dict())

        # Plaintext h2c OK + UNAUTHENTICATED (grpc-status: 16)
        with MockH2GRPCServer(expected_single_auth={"h1": "p1"}) as h2:
            hdrs_ok, resp_ok = send_grpc_unary_request(
                "127.0.0.1", h2.port, payload, authorization="h1@_@p1", ssr_auth="single"
            )
            self.assertEqual(hdrs_ok.get("grpc-status"), "0")
            self.assertEqual(resp_ok, {"code": 0, "message": "ok"})

            hdrs_bad, resp_bad = send_grpc_unary_request(
                "127.0.0.1", h2.port, payload, authorization="h1@_@wrong", ssr_auth="single"
            )
            self.assertEqual(hdrs_bad.get("grpc-status"), "16")
            self.assertIsNone(resp_bad)

            reqs = h2.wait_for_requests(min_count=2, timeout=5.0)
            self.assertIsNone(reqs[0].validation_error)
            self.assertEqual(reqs[0].decoded_proto["name"], "node-test-01")

        # TLS ALPN h2 + mTLS unary RPC
        with generate_cert_bundle() as certs:
            srv_ctx = certs.make_server_ssl_context(mtls=True, alpn_protocols=["h2"])
            cli_ctx = certs.make_client_ssl_context(mtls=True, verify=True, alpn_protocols=["h2"])
            with MockH2GRPCServer(ssl_context=srv_ctx) as h2s:
                hdrs_tls, resp_tls = send_grpc_unary_request(
                    "127.0.0.1",
                    h2s.port,
                    payload,
                    authorization="g1@_@pp",
                    ssr_auth="group",
                    ssl_context=cli_ctx,
                    server_hostname="localhost",
                )
                self.assertEqual(hdrs_tls.get("grpc-status"), "0")
                self.assertEqual(resp_tls, {"code": 0, "message": "ok"})

    def test_h2_continuation_end_stream_and_malformed_padded_resilience(self) -> None:
        payload = encode_stat_request(_sample_full_stat_dict())

        with MockH2GRPCServer() as h2:
            # (a) HEADERS(FLAG_END_STREAM) + CONTINUATION(FLAG_END_HEADERS) captures full headers
            hblock_a = encode_hpack_headers(
                [
                    (":method", "POST"),
                    (":scheme", "http"),
                    (":path", "/server_status.ServerStatus/Report"),
                    (":authority", f"127.0.0.1:{h2.port}"),
                    ("content-type", "application/grpc"),
                    ("te", "trailers"),
                    ("authorization", "h1@_@p1"),
                    ("ssr-auth", "single"),
                ]
            )
            mid_a = len(hblock_a) // 2
            with socket.create_connection(("127.0.0.1", h2.port), timeout=5.0) as s:
                s.settimeout(5.0)
                s.sendall(H2_CLIENT_PREFACE)
                s.sendall(_pack_h2_frame(FT_SETTINGS, 0, 0, b""))
                s.sendall(_pack_h2_frame(FT_HEADERS, FLAG_END_STREAM, 1, hblock_a[:mid_a]))
                s.sendall(_pack_h2_frame(FT_CONTINUATION, FLAG_END_HEADERS, 1, hblock_a[mid_a:]))
                req_a = h2.wait_for_requests(min_count=1, timeout=5.0)[0]
                self.assertEqual(req_a.path, "/server_status.ServerStatus/Report")
                self.assertEqual(req_a.authorization, "h1@_@p1")
                self.assertEqual(req_a.ssr_auth, "single")
                self.assertEqual(req_a.headers.get(":method"), "POST")
                self.assertEqual(req_a.headers.get("te"), "trailers")

            # (b) HEADERS(0) + CONTINUATION(FLAG_END_HEADERS) + DATA(FLAG_END_STREAM) + RFC 7540 §6.9 check
            h2.clear_requests()
            hblock_b = encode_hpack_headers(
                [
                    (":method", "POST"),
                    (":scheme", "http"),
                    (":path", "/server_status.ServerStatus/Report"),
                    (":authority", f"127.0.0.1:{h2.port}"),
                    ("content-type", "application/grpc"),
                    ("te", "trailers"),
                    ("authorization", "g1@_@pp"),
                    ("ssr-auth", "group"),
                ]
            )
            mid_b = len(hblock_b) // 2
            with socket.create_connection(("127.0.0.1", h2.port), timeout=5.0) as s:
                s.settimeout(5.0)
                s.sendall(H2_CLIENT_PREFACE)
                s.sendall(_pack_h2_frame(FT_SETTINGS, 0, 0, b""))
                s.sendall(_pack_h2_frame(FT_HEADERS, 0, 3, hblock_b[:mid_b]))
                s.sendall(_pack_h2_frame(FT_CONTINUATION, FLAG_END_HEADERS, 3, hblock_b[mid_b:]))
                s.sendall(_pack_h2_frame(FT_DATA, FLAG_END_STREAM, 3, encode_grpc_frame(payload)))

                dec = HpackDecoder()
                resp_hdrs: dict[str, str] = {}
                stream3_window_updates = 0
                while True:
                    ft, flags, sid, pl = _read_h2_frame(s)
                    if ft == FT_SETTINGS and not (flags & FLAG_ACK):
                        s.sendall(_pack_h2_frame(FT_SETTINGS, FLAG_ACK, 0, b""))
                    elif ft == FT_PING and not (flags & FLAG_ACK):
                        s.sendall(_pack_h2_frame(FT_PING, FLAG_ACK, 0, pl[:8]))
                    elif ft == FT_WINDOW_UPDATE and sid == 3:
                        stream3_window_updates += 1
                    elif sid == 3 and ft == FT_HEADERS:
                        for k, v in dec.decode(pl):
                            resp_hdrs[k.lower()] = v
                        if flags & FLAG_END_STREAM:
                            break
                self.assertEqual(stream3_window_updates, 0, "RFC 7540 §6.9 violation: stream WINDOW_UPDATE after END_STREAM")
                self.assertEqual(resp_hdrs.get("grpc-status"), "0")

            req_b = h2.wait_for_requests(min_count=1, timeout=5.0)[0]
            self.assertIsNone(req_b.validation_error)
            self.assertEqual(req_b.path, "/server_status.ServerStatus/Report")
            self.assertEqual(req_b.authorization, "g1@_@pp")
            self.assertEqual(req_b.ssr_auth, "group")
            self.assertEqual(req_b.decoded_proto["name"], "node-test-01")

            # (c) Malformed empty FLAG_PADDED / truncated FLAG_PRIORITY / over-padded frames do not crash or stall server
            malformed_frames = (
                _pack_h2_frame(FT_HEADERS, FLAG_PADDED | FLAG_END_HEADERS, 1, b""),
                _pack_h2_frame(FT_HEADERS, FLAG_PRIORITY | FLAG_END_HEADERS, 1, b"\x00\x01"),
                _pack_h2_frame(FT_HEADERS, FLAG_PADDED | FLAG_END_HEADERS, 1, b"\x05ab"),
                _pack_h2_frame(FT_DATA, FLAG_PADDED | FLAG_END_STREAM, 1, b""),
                _pack_h2_frame(FT_DATA, FLAG_PADDED | FLAG_END_STREAM, 1, b"\x09xy"),
            )
            for bad_frame in malformed_frames:
                with socket.create_connection(("127.0.0.1", h2.port), timeout=5.0) as s:
                    s.settimeout(2.0)
                    s.sendall(H2_CLIENT_PREFACE)
                    s.sendall(_pack_h2_frame(FT_SETTINGS, 0, 0, b""))
                    s.sendall(bad_frame)

            # Subsequent valid unary RPC must succeed cleanly without stalling
            hdrs_ok, resp_ok = send_grpc_unary_request(
                "127.0.0.1", h2.port, payload, authorization="h1@_@p1", ssr_auth="single"
            )
            self.assertEqual(hdrs_ok.get("grpc-status"), "0")
            self.assertEqual(resp_ok, {"code": 0, "message": "ok"})


# ===========================================================================
# 9. BusyBox PATH Attack & ReadOnlyDir
# ===========================================================================


class TestBusyBoxPathAttackFixture(unittest.TestCase):
    def test_busybox_shim_lacks_ss_and_failing_ps_df_log_calls(self) -> None:
        with BusyBoxShim() as bb:
            self.assertIsNone(shutil.which("ss", path=bb.bin_dir))
            self.assertIsNone(shutil.which("vnstat", path=bb.bin_dir))
            env = bb.env_with_stripped_path()
            for cmd in (["ps", "-ef"], ["ps", "-eLf"], ["df", "-Tlm"]):
                res = run_cli(cmd, env=env, timeout=5.0)
                self.assertNotEqual(res.returncode, 0)
            log = bb.calls_log_contents()
            self.assertIn("ps -ef", log)
            self.assertIn("ps -eLf", log)
            self.assertIn("df -Tlm", log)

        with BusyBoxShim(broken_vnstat_mode="malformed_json") as bb_vn:
            res = run_cli(["vnstat", "--json", "m"], env=bb_vn.env_with_stripped_path(), timeout=5.0)
            self.assertEqual(res.returncode, 0)
            self.assertIn("{broken", res.stdout)

    def test_read_only_dir_blocks_writes_and_cleans_up(self) -> None:
        saved_path = ""
        with ReadOnlyDir() as ro:
            saved_path = ro
            with self.assertRaises(PermissionError):
                with open(os.path.join(ro, "forbidden.txt"), "w", encoding="utf-8") as fh:
                    fh.write("x")
        self.assertFalse(os.path.exists(saved_path))

    def test_temporary_sys_id_guard_cleans_new_files_and_preserves_preexisting(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ssr_self_sysid_") as tmp:
            existing = os.path.join(tmp, "existing_sys_id")
            created = os.path.join(tmp, "created_sys_id")
            exc_file = os.path.join(tmp, "exc_sys_id")

            with open(existing, "w", encoding="utf-8") as fh:
                fh.write("preexisting-id\n")

            with TemporarySysIdGuard(paths=(existing, created)):
                with open(created, "w", encoding="utf-8") as fh:
                    fh.write("newly-created-id\n")
                self.assertTrue(os.path.isfile(created))

            self.assertTrue(os.path.isfile(existing), "TemporarySysIdGuard deleted a pre-existing file!")
            with open(existing, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip(), "preexisting-id")
            self.assertFalse(os.path.exists(created), "TemporarySysIdGuard failed to unlink newly created file")

            # Also verify cleanup happens even when an exception unwinds the block
            with self.assertRaises(RuntimeError):
                with TemporarySysIdGuard(paths=(exc_file,)):
                    with open(exc_file, "w", encoding="utf-8") as fh:
                        fh.write("leak-on-error\n")
                    raise RuntimeError("simulated test failure")
            self.assertFalse(os.path.exists(exc_file), "TemporarySysIdGuard leaked file on exception")


# ===========================================================================
# 10. Pure-Python ELF Parser, Zero-COP1 Scanner, Script & SHA256 Auditor
# ===========================================================================


class TestELFParserAndCOP1Audit(unittest.TestCase):
    def test_synthetic_elf_all_9_arches_static_dynamic_upx_and_mips_flags(self) -> None:
        cases = [
            ("386", ArchSpec("386", ELFCLASS32, ELFDATA2LSB, EM_386), 0),
            ("mipsle", ArchSpec("mipsle", ELFCLASS32, ELFDATA2LSB, EM_MIPS, is_mips32_softfloat=True), EF_MIPS_ARCH_32 | EF_MIPS_ABI_O32),
            ("mips-be", ArchSpec("mips", ELFCLASS32, ELFDATA2MSB, EM_MIPS, is_mips32_softfloat=True), EF_MIPS_ARCH_32 | EF_MIPS_ABI_O32),
            ("mips64le", ArchSpec("mips64le", ELFCLASS64, ELFDATA2LSB, EM_MIPS), 0),
            ("arm", ArchSpec("arm", ELFCLASS32, ELFDATA2LSB, EM_ARM), 0),
            ("arm64", ArchSpec("arm64", ELFCLASS64, ELFDATA2LSB, EM_AARCH64), 0),
            ("amd64", ArchSpec("amd64", ELFCLASS64, ELFDATA2LSB, EM_X86_64), 0),
            ("riscv64", ArchSpec("riscv64", ELFCLASS64, ELFDATA2LSB, EM_RISCV), 0),
        ]
        for label, spec, flags in cases:
            raw = _build_synthetic_elf(ei_class=spec.ei_class, ei_data=spec.ei_data, e_machine=spec.e_machine, e_flags=flags)
            assert_elf_matches_arch(parse_elf_bytes(raw), spec, label=label)

        # UPX pass
        upx_spec = ArchSpec("mipsle-upx", ELFCLASS32, ELFDATA2LSB, EM_MIPS, is_upx=True, is_mips32_softfloat=True)
        upx_raw = _build_synthetic_elf(ei_class=ELFCLASS32, ei_data=ELFDATA2LSB, e_machine=EM_MIPS, extra_tail=b"UPX!")
        assert_elf_matches_arch(parse_elf_bytes(upx_raw), upx_spec, label="upx")

        # Reject PT_INTERP and PT_DYNAMIC on raw
        spec_amd64 = ArchSpec("amd64", ELFCLASS64, ELFDATA2LSB, EM_X86_64)
        with self.assertRaises(ElfAuditError):
            assert_elf_matches_arch(
                parse_elf_bytes(_build_synthetic_elf(ei_class=ELFCLASS64, ei_data=ELFDATA2LSB, e_machine=EM_X86_64, ph_types=(PT_LOAD, PT_INTERP))),
                spec_amd64,
            )
        with self.assertRaises(ElfAuditError):
            assert_elf_matches_arch(
                parse_elf_bytes(_build_synthetic_elf(ei_class=ELFCLASS64, ei_data=ELFDATA2LSB, e_machine=EM_X86_64, ph_types=(PT_LOAD, PT_DYNAMIC))),
                spec_amd64,
            )

        # Reject forbidden MIPS flags (FP64, NAN2008, MIPS32R6)
        mips_spec = ArchSpec("mipsle", ELFCLASS32, ELFDATA2LSB, EM_MIPS, is_mips32_softfloat=True)
        for bad_flag in (EF_MIPS_ARCH_32 | EF_MIPS_FP64, EF_MIPS_ARCH_32 | EF_MIPS_NAN2008, EF_MIPS_ARCH_32R6):
            with self.assertRaises(ElfAuditError):
                assert_elf_matches_arch(
                    parse_elf_bytes(_build_synthetic_elf(ei_class=ELFCLASS32, ei_data=ELFDATA2LSB, e_machine=EM_MIPS, e_flags=bad_flag)),
                    mips_spec,
                )

        # Reject non-ELF garbage
        with self.assertRaises(ElfAuditError):
            parse_elf_bytes(b"NOT_AN_ELF_FILE_AT_ALL" * 10)

    def test_cop1_scanner_ignores_symbols_catches_20_plus_ops_and_rejects_empty(self) -> None:
        # Clean soft-float disassembly with deliberately misleading symbol names & comments
        clean_lines = [
            "00400000 <main.add_data>:",
            "00400000 <lwc1_stub>:",
            "  400000:\t27bdffe0 \taddiu\tsp,sp,-32 # add.d comment",
            "  400004:\tafbf001c \tsw\tra,28(sp) # lwc1 $f0,0(a0)",
            "  400008:\t0c100020 \tjal\t400080 <main.cvt.d.w_emu>",
            "  40000c:\t00000000 \tnop",
        ] * 300
        res = scan_objdump_cop1("\n".join(clean_lines), min_instructions=1000)
        self.assertEqual(res.total_instructions, 1200)
        self.assertEqual(len(res.violations), 0)

        # Reject vacuous / empty disassembly
        with self.assertRaises(ElfAuditError):
            scan_objdump_cop1("", min_instructions=1000)

        # Catch 22 distinct COP1 hard-float mnemonics
        cop1_ops = [
            "lwc1", "swc1", "ldc1", "sdc1", "mfc1", "mtc1", "cfc1", "ctc1",
            "bc1t", "bc1f", "add.d", "sub.s", "mul.d", "div.s", "mov.d",
            "cvt.d.w", "trunc.w.d", "c.eq.d", "c.lt.s", "c.le.d", "movf", "movt",
        ]
        for op in cop1_ops:
            injected = "\n".join(clean_lines + [f"  409990:\t46200000 \t{op}\t$f0,$f0,$f2"])
            r = scan_objdump_cop1(injected, min_instructions=1000)
            self.assertEqual(len(r.violations), 1, f"Failed to detect COP1 mnemonic {op!r}")
            self.assertEqual(r.violations[0][1], op)

    def test_shell_script_and_sha256sums_auditors(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ssr_self_audit_") as tmp:
            good_sh = os.path.join(tmp, "good.sh")
            with open(good_sh, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\necho stat_client\n")
            audit_shell_script(good_sh, required_shebang_prefix="#!/bin/sh", required_markers=("stat_client",))

            rc_sh = os.path.join(tmp, "rc_common.sh")
            with open(rc_sh, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh /etc/rc.common\necho stat_client\n")
            audit_shell_script(rc_sh, require_posix_no_crlf=True, required_shebang_prefix="#!/bin/sh /etc/rc.common")

            tab_sh = os.path.join(tmp, "tab_arg.sh")
            with open(tab_sh, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\t-e\necho stat_client\n")
            audit_shell_script(tab_sh, require_posix_no_crlf=True)

            crlf_sh = os.path.join(tmp, "crlf.sh")
            with open(crlf_sh, "wb") as fh:
                fh.write(b"#!/bin/sh\r\necho ok\r\n")
            with self.assertRaises(ElfAuditError):
                audit_shell_script(crlf_sh, require_posix_no_crlf=True)

            # Reject 0-byte, whitespace-only, bare \r, NUL bytes, non-LF Unicode/VT breaks, and invalid #!/bin/sh
            bad_scripts = (
                ("empty.sh", b""),
                ("whitespace.sh", b"   \n\t\n"),
                ("bare_cr.sh", b"#!/bin/sh\recho ok\n"),
                ("nul_shebang.sh", b"#!/bin/sh \x00\necho ok\n"),
                ("nul_body.sh", b"#!/bin/sh\necho \x00ok\n"),
                ("vt_break.sh", b"#!/bin/sh\x0becho ok\n"),
                ("unicode_ls.sh", "#!/bin/sh\u2028echo ok\n".encode("utf-8")),
                ("no_shebang.sh", b"echo ok\n"),
                ("env_sh.sh", b"#!/usr/bin/env sh\necho ok\n"),
                ("bash_sh.sh", b"#!/bin/bash\necho ok\n"),
                ("shfoo.sh", b"#!/bin/shfoo\necho ok\n"),
            )
            for fname, content in bad_scripts:
                p = os.path.join(tmp, fname)
                with open(p, "wb") as fh:
                    fh.write(content)
                with self.assertRaises(ElfAuditError, msg=f"audit_shell_script failed to reject {fname}"):
                    audit_shell_script(p, require_posix_no_crlf=True)

            # SHA256SUMS pass, missing required file detection, & tamper detection
            artifact = os.path.join(tmp, "bin_a")
            with open(artifact, "wb") as fh:
                fh.write(b"binary-content-123")
            digest = hashlib.sha256(b"binary-content-123").hexdigest()
            sums = os.path.join(tmp, "SHA256SUMS.txt")
            with open(sums, "w", encoding="utf-8") as fh:
                fh.write(f"{digest}  bin_a\n")
            entries = verify_sha256sums(tmp, required_files=("bin_a",))
            self.assertEqual(entries["bin_a"], digest)

            with self.assertRaises(ElfAuditError):
                verify_sha256sums(tmp, required_files=("bin_a", "bin_missing"))

            with open(artifact, "wb") as fh:
                fh.write(b"tampered")
            with self.assertRaises(ElfAuditError):
                verify_sha256sums(tmp)


# ===========================================================================
# 11. stat_server TOML Config Generator & QEMU CPU Probe Logic
# ===========================================================================


class TestStatServerConfigAndQemuProbe(unittest.TestCase):
    def test_stat_server_toml_parses_cleanly_with_tomllib(self) -> None:
        toml_text = generate_config_toml(
            http_addr="127.0.0.1:18080",
            grpc_addr="127.0.0.1:19394",
            grpc_tls=2,
            tls_dir="/tmp/e2e_tls",
            admin_user="adm",
            admin_pass="sec",
            jwt_secret="jwt123456",
            hosts=[{"name": "h1", "password": "p1", "alias": "A1", "location": "cn", "type": "router", "notify": True}],
            hosts_group=[{"gid": "g1", "password": "gp1", "location": "us", "type": "openwrt", "notify": False}],
        )
        parsed = tomllib.loads(toml_text)
        self.assertEqual(parsed["http_addr"], "127.0.0.1:18080")
        self.assertEqual(parsed["grpc_tls"], 2)
        self.assertEqual(parsed["tls_dir"], "/tmp/e2e_tls")
        self.assertEqual(parsed["hosts"][0]["name"], "h1")
        self.assertEqual(parsed["hosts_group"][0]["gid"], "g1")
        self.assertFalse(parsed["hosts_group"][0]["notify"])

    def test_qemu_cpu_help_probe_preference_and_missing_tool(self) -> None:
        self.assertEqual(parse_qemu_cpu_help("MIPS '24Kf'\nMIPS '24KEc'\nMIPS '24Kc'\n"), "24KEc")
        # Must NOT match 24Kf when selecting 24Kc!
        self.assertEqual(parse_qemu_cpu_help("MIPS '24Kf'\nMIPS '24Kc'\n"), "24Kc")
        self.assertIsNone(parse_qemu_cpu_help("MIPS '24Kf'\nMIPS '74Kf'\n"))
        self.assertEqual(parse_qemu_cpu_help("Available CPUs: M14Kc 4KEc\n"), "M14Kc")
        self.assertEqual(parse_qemu_cpu_help("Available CPUs: 4KEc\n"), "4KEc")
        with self.assertRaises(MissingToolError):
            probe_qemu_config("/nonexistent/qemu-mipsel")


if __name__ == "__main__":
    unittest.main()
