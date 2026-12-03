"""Tier 2 Boundary & Corner-Case tests across all 9 Feature Areas (FA1..FA9, 6 tests each = 54 tests)."""

from __future__ import annotations

import os
import re
import shutil
import socket
import tempfile
import time

from ..lib.busybox_shim import BusyBoxShim, ReadOnlyDir, TemporarySysIdGuard
from ..lib.config import (
    E2EConfig,
    detect_ipv6_loopback,
    discover_host_mounts,
)
from ..lib.elf_audit import (
    ELFCLASS32,
    ELFDATA2LSB,
    ELFDATA2MSB,
    EM_MIPS,
    ArchSpec,
    assert_elf_matches_arch,
    audit_shell_script,
    parse_elf,
    sha256_file,
    verify_sha256sums,
)
from ..lib.json_schema import validate_server_stats_entry, validate_sys_info_json
from ..lib.mock_h2_grpc import MockH2GRPCServer
from ..lib.mock_servers import (
    MockHTTPReportServer,
    PortReservation,
    alloc_closed_port,
    require_valid_json,
    require_valid_proto,
)
from ..lib.process import (
    ManagedProcess,
    build_client_cmd,
    probe_qemu_config,
    run_cli,
    stop_and_assert_clean,
)
from ..lib.registry import register_test
from ..lib.stat_server import StatServerFixture
from ..lib.tls_certs import generate_cert_bundle

HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
HEX32_SEARCH_RE = re.compile(r"\b[0-9a-f]{32}\b")
UNDERFLOW_SENTINELS = (4294967294, 4294967295)


# ===========================================================================
# FA1 Edge Cases (T2-FA1-01 .. T2-FA1-06)
# ===========================================================================


@register_test(
    "T2-FA1-01",
    tier=2,
    feature="FA1",
    name="Router Edition OpenWrt /overlay + / deduplication avoids double-counting hdd_total",
)
def test_t2_fa1_01_openwrt_overlay_dedup(cfg: E2EConfig) -> None:
    """Verify Router Edition reports hdd_total without double-counting / (overlay) + /overlay backing store."""
    rtr_bin = cfg.require_router()
    mounts = discover_host_mounts()
    root_ov = next((m for m in mounts if m.mount_point == "/" and m.fs_type == "overlay"), None)
    backing_ov = next((m for m in mounts if m.mount_point == "/overlay"), None)

    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa1_01_") as tmp:
        args = [
            "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
            "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
            req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)

        js = require_valid_json(req)
        assert js["hdd_total"] > 0 and 0 <= js["hdd_used"] <= js["hdd_total"]

        if root_ov is not None and backing_ov is not None and root_ov.total_mib > 0:
            single_mib = max(root_ov.total_mib, backing_ov.total_mib)
            assert js["hdd_total"] < int(1.75 * single_mib), (
                f"Router Edition double-counted / and /overlay: hdd_total={js['hdd_total']} MiB "
                f"vs single backing={single_mib} MiB (disks={js['disks']})"
            )
            assert js["hdd_total"] >= int(0.8 * single_mib), (
                f"Router Edition hdd_total unexpectedly tiny: {js['hdd_total']} MiB vs {single_mib} MiB"
            )

            # Also verify explicit --include-fs overlay still reports overlay cleanly
            srv.clear_requests()
            with ManagedProcess([rtr_bin, *args, "--include-fs", "overlay"], cwd=tmp) as proc2:
                req2 = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
                stop_and_assert_clean(proc2)
            js2 = require_valid_json(req2, context="--include-fs overlay")
            assert js2["hdd_total"] > 0
            assert any(d["file_system"] == "overlay" for d in js2["disks"])


@register_test(
    "T2-FA1-02",
    tier=2,
    feature="FA1",
    name="General Edition default FS excludes overlay while --include-fs +overlay adds it",
)
def test_t2_fa1_02_general_include_fs_additive(cfg: E2EConfig) -> None:
    """Verify General Edition omits overlay by default and includes it with --include-fs +overlay."""
    gen_bin = cfg.require_general()
    mounts = discover_host_mounts()
    target_fs = "overlay" if any(m.fs_type == "overlay" for m in mounts) else "tmpfs"

    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa1_02_") as tmp:
        base = [
            "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
            "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *base], cwd=tmp) as proc1:
            r1 = require_valid_json(srv.wait_for_requests(min_count=1, timeout=12.0)[0], context="default FS")
            stop_and_assert_clean(proc1)
        fs1 = {d["file_system"] for d in r1["disks"]}
        assert target_fs not in fs1, f"Expected {target_fs!r} excluded by default in General Edition, got {fs1}"

        srv.clear_requests()
        with ManagedProcess([gen_bin, *base, "--include-fs", f"+{target_fs}"], cwd=tmp) as proc2:
            r2 = require_valid_json(srv.wait_for_requests(min_count=1, timeout=12.0)[0], context=f"+{target_fs}")
            stop_and_assert_clean(proc2)
        fs2 = {d["file_system"] for d in r2["disks"]}
        assert target_fs in fs2, f"Expected {target_fs!r} included with --include-fs +{target_fs}, got {fs2}"
        assert fs1.issubset(fs2), f"Additive +mode dropped default filesystems: {fs1 - fs2}"


@register_test(
    "T2-FA1-03",
    tier=2,
    feature="FA1",
    name="Router Edition --mem-limit boundary values (0, off, unlimited, 16MiB)",
)
def test_t2_fa1_03_router_mem_limit_boundaries(cfg: E2EConfig) -> None:
    """Verify Router Edition accepts --mem-limit 0, off, unlimited, and 16MiB cleanly without panic."""
    rtr_bin = cfg.require_router()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa1_03_") as tmp:
        for val in ("0", "off", "unlimited", "16MiB"):
            srv.clear_requests()
            args = [
                "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
                "--mem-limit", val, "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
            ]
            with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
                req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
                stop_and_assert_clean(proc)
            require_valid_json(req, context=f"--mem-limit {val}")


@register_test(
    "T2-FA1-04",
    tier=2,
    feature="FA1",
    name="Router Edition respects ambient GOMEMLIMIT and GOGC env vars without crash",
)
def test_t2_fa1_04_router_ambient_gomemlimit_gogc(cfg: E2EConfig) -> None:
    """Verify Router Edition runs cleanly when GOMEMLIMIT=32MiB and GOGC=100 are set externally."""
    rtr_bin = cfg.require_router()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa1_04_") as tmp:
        env = dict(os.environ)
        env["GOMEMLIMIT"] = "32MiB"
        env["GOGC"] = "100"
        args = [
            "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
            "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([rtr_bin, *args], env=env, cwd=tmp) as proc:
            req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)
        require_valid_json(req)


@register_test(
    "T2-FA1-05",
    tier=2,
    feature="FA1",
    name="Bare router missing system CA store (stripped SSL_CERT_FILE/DIR) still operates with HTTP and --ca-cert",
)
def test_t2_fa1_05_stripped_system_ca_store(cfg: E2EConfig) -> None:
    """Verify missing OS CA bundle never crashes Router/General Edition and --ca-cert works cleanly."""
    rtr_bin = cfg.require_router()
    gen_bin = cfg.require_general()
    openssl_bin = cfg.require_openssl()
    stripped_env = dict(os.environ)
    stripped_env["SSL_CERT_FILE"] = "/nonexistent/ca-bundle.crt"
    stripped_env["SSL_CERT_DIR"] = "/nonexistent/certs"

    with generate_cert_bundle(openssl_bin=openssl_bin) as certs:
        with (
            MockHTTPReportServer() as http_srv,
            MockHTTPReportServer(ssl_context=certs.make_server_ssl_context()) as https_srv,
            tempfile.TemporaryDirectory(prefix="ssr_t2_fa1_05_") as tmp,
        ):
            # Router HTTP with missing system CA store
            args_h = [
                "-a", http_srv.report_url, "--json", "-u", "h1", "-p", "p1",
                "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
            ]
            with ManagedProcess([rtr_bin, *args_h], env=stripped_env, cwd=tmp) as p1:
                r1 = http_srv.wait_for_requests(min_count=1, timeout=12.0)[0]
                stop_and_assert_clean(p1)
            require_valid_json(r1, context="Router HTTP bare CA")

            # Router & General HTTPS with explicit --ca-cert despite missing system CA store
            for binary in (rtr_bin, gen_bin):
                https_srv.clear_requests()
                args_s = [
                    "-a", https_srv.report_url, "--ca-cert", certs.ca_cert, "--json",
                    "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
                ]
                with ManagedProcess([binary, *args_s], env=stripped_env, cwd=tmp) as p2:
                    r2 = https_srv.wait_for_requests(min_count=1, timeout=12.0)[0]
                    stop_and_assert_clean(p2)
                require_valid_json(r2, context=f"{os.path.basename(binary)} HTTPS --ca-cert")


@register_test(
    "T2-FA1-06",
    tier=2,
    feature="FA1",
    name="--sys-info succeeds cleanly inside a read-only (0555) working directory",
)
def test_t2_fa1_06_sys_info_readonly_cwd(cfg: E2EConfig) -> None:
    """Verify both editions execute --sys-info inside a read-only 0555 CWD without panic."""
    gen_bin = cfg.require_general()
    rtr_bin = cfg.require_router()
    with TemporarySysIdGuard(), ReadOnlyDir(prefix="ssr_t2_fa1_06_ro_") as ro_cwd:
        for label, binary in (("general", gen_bin), ("router", rtr_bin)):
            res = run_cli([binary, "--sys-info"], cwd=ro_cwd, timeout=8.0)
            res.assert_no_panic()
            assert res.returncode == 0, f"{label} --sys-info failed in RO CWD: {res.combined}"
            assert HEX32_SEARCH_RE.search(res.stdout), f"{label} --sys-info missing sys_id: {res.stdout}"


# ===========================================================================
# FA2 Edge Cases (T2-FA2-01 .. T2-FA2-06)
# ===========================================================================


@register_test(
    "T2-FA2-01",
    tier=2,
    feature="FA2",
    name="Unknown/malformed CLI flags exit non-zero quickly with zero panics",
)
def test_t2_fa2_01_invalid_cli_flags(cfg: E2EConfig) -> None:
    """Verify unknown flags and missing flag values exit non-zero cleanly on both editions."""
    gen_bin = cfg.require_general()
    rtr_bin = cfg.require_router()
    for binary in (gen_bin, rtr_bin):
        for bad_args in (["--unknown-flag-xyz"], ["-Z"], ["--addr"]):
            res = run_cli([binary, *bad_args], timeout=5.0)
            res.assert_no_panic()
            assert res.returncode != 0, f"Expected non-zero exit for {bad_args}, got 0"
            assert res.combined.strip(), f"Expected diagnostic message for {bad_args}"


@register_test(
    "T2-FA2-02",
    tier=2,
    feature="FA2",
    name="Invalid --addr URL schemes exit non-zero without hanging",
)
def test_t2_fa2_02_invalid_addr_schemes(cfg: E2EConfig) -> None:
    """Verify unsupported/malformed --addr URL schemes fail fast with non-zero exit."""
    gen_bin = cfg.require_general()
    for bad_addr in ("ftp://127.0.0.1:8080/report", "ws://127.0.0.1:8080/report", "://malformed", ""):
        res = run_cli([gen_bin, "--addr", bad_addr], timeout=5.0)
        res.assert_no_panic()
        assert res.returncode != 0, f"Expected non-zero exit for --addr {bad_addr!r}, got 0"


@register_test(
    "T2-FA2-03",
    tier=2,
    feature="FA2",
    name="Out-of-range numeric CLI flags (--vnstat-mr, -o, --interval, --weight) exit non-zero",
)
def test_t2_fa2_03_out_of_range_numeric_flags(cfg: E2EConfig) -> None:
    """Verify invalid numeric boundaries fail config validation cleanly with non-zero exit."""
    gen_bin = cfg.require_general()
    bad_cases = (
        ["--vnstat-mr", "0"],
        ["--vnstat-mr", "29"],
        ["-o", "4"],
        ["-o", "255"],
        ["--interval", "0"],
        ["--interval", "-1"],
        ["--weight", "-5"],
    )
    for bad_args in bad_cases:
        res = run_cli([gen_bin, *bad_args], timeout=5.0)
        res.assert_no_panic()
        assert res.returncode != 0, f"Expected non-zero exit for {bad_args}, got 0"


@register_test(
    "T2-FA2-04",
    tier=2,
    feature="FA2",
    name="Invalid --mem-limit and SSR_MEM_LIMIT values exit non-zero cleanly",
)
def test_t2_fa2_04_invalid_mem_limit(cfg: E2EConfig) -> None:
    """Verify malformed or negative --mem-limit / SSR_MEM_LIMIT fail cleanly with non-zero exit."""
    rtr_bin = cfg.require_router()
    for bad_val in ("invalid", "-5", "-8MiB"):
        res = run_cli([rtr_bin, "--mem-limit", bad_val], timeout=5.0)
        res.assert_no_panic()
        assert res.returncode != 0, f"Expected non-zero exit for --mem-limit {bad_val!r}"

    env = dict(os.environ)
    env["SSR_MEM_LIMIT"] = "bogus"
    res_env = run_cli([rtr_bin], env=env, timeout=5.0)
    res_env.assert_no_panic()
    assert res_env.returncode != 0, "Expected non-zero exit for SSR_MEM_LIMIT=bogus"


@register_test(
    "T2-FA2-05",
    tier=2,
    feature="FA2",
    name="Missing explicit --ca-cert or --mtls --tls-dir files exit non-zero immediately",
)
def test_t2_fa2_05_missing_tls_files_fail_fast(cfg: E2EConfig) -> None:
    """Verify fatal config errors on nonexistent --ca-cert or --mtls --tls-dir exit non-zero immediately."""
    gen_bin = cfg.require_general()
    r1 = run_cli(
        [gen_bin, "-a", "https://127.0.0.1:1/report", "--ca-cert", "/nonexistent/path/ca.pem"],
        timeout=5.0,
    )
    r1.assert_no_panic()
    assert r1.returncode != 0 and r1.combined.strip(), "Expected immediate non-zero exit for missing --ca-cert"

    r2 = run_cli(
        [gen_bin, "-a", "grpcs://127.0.0.1:1", "--mtls", "--tls-dir", "/nonexistent/tls_dir"],
        timeout=5.0,
    )
    r2.assert_no_panic()
    assert r2.returncode != 0 and r2.combined.strip(), "Expected immediate non-zero exit for missing --mtls dir"


@register_test(
    "T2-FA2-06",
    tier=2,
    feature="FA2",
    name="Boolean SSR_* representations (1/0/TRUE) and numeric --mem-limit formats (8388608/8M/8MiB)",
)
def test_t2_fa2_06_bool_env_and_mem_limit_formats(cfg: E2EConfig) -> None:
    """Verify 1/0/TRUE boolean env parsing and bytes/M/MiB --mem-limit units."""
    gen_bin = cfg.require_general()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa2_06_") as tmp:
        env = dict(os.environ)
        env.update(
            {
                "SSR_DISABLE_TUPD": "1",
                "SSR_DISABLE_EXTRA": "0",
                "SSR_DISABLE_NOTIFY": "TRUE",
            }
        )
        for limit in ("8388608", "8M", "8MiB"):
            srv.clear_requests()
            args = [
                "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
                "--mem-limit", limit, "--interval", "1", "--disable-ping", "-o", "1",
            ]
            with ManagedProcess([gen_bin, *args], env=env, cwd=tmp) as proc:
                req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
                stop_and_assert_clean(proc)
            js = require_valid_json(req, context=f"--mem-limit {limit}")
            assert js["tcp"] == 0 and js["udp"] == 0 and js["process"] == 0 and js["thread"] == 0
            assert js["sys_info"] is not None, "SSR_DISABLE_EXTRA=0 should keep sys_info enabled"
            assert js["notify"] is False


# ===========================================================================
# FA3 Edge Cases (T2-FA3-01 .. T2-FA3-06)
# ===========================================================================


@register_test(
    "T2-FA3-01",
    tier=2,
    feature="FA3",
    name="HTTP Protobuf client survives HTTP 401 Unauthorized retries without crash",
)
def test_t2_fa3_01_http_proto_401_resilience(cfg: E2EConfig) -> None:
    """Verify HTTP Protobuf client stays alive and keeps retrying across HTTP 401 responses."""
    gen_bin = cfg.require_general()
    with MockHTTPReportServer(status_code=401) as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa3_01_") as tmp:
        args = ["-a", srv.report_url, "-u", "h1", "-p", "wrong", "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1"]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            reqs = srv.wait_for_requests(min_count=2, timeout=12.0)
            assert proc.is_running(), "Client exited unexpectedly on HTTP 401"
            stop_and_assert_clean(proc)
        assert len(reqs) >= 2


@register_test(
    "T2-FA3-02",
    tier=2,
    feature="FA3",
    name="HTTP Protobuf client survives HTTP 415 Unsupported Media Type without crash",
)
def test_t2_fa3_02_http_proto_415_resilience(cfg: E2EConfig) -> None:
    """Verify Router Edition HTTP Protobuf client stays alive across HTTP 415 responses."""
    rtr_bin = cfg.require_router()
    with MockHTTPReportServer(status_code=415) as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa3_02_") as tmp:
        args = ["-a", srv.report_url, "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1"]
        with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
            reqs = srv.wait_for_requests(min_count=2, timeout=12.0)
            assert proc.is_running(), "Client exited unexpectedly on HTTP 415"
            stop_and_assert_clean(proc)
        assert len(reqs) >= 2


@register_test(
    "T2-FA3-03",
    tier=2,
    feature="FA3",
    name="HTTP Protobuf client survives HTTP 400 Bad Request and 500 Internal Server Error",
)
def test_t2_fa3_03_http_proto_400_500_resilience(cfg: E2EConfig) -> None:
    """Verify HTTP Protobuf client survives both HTTP 400 and HTTP 500 server rejections."""
    gen_bin = cfg.require_general()
    with tempfile.TemporaryDirectory(prefix="ssr_t2_fa3_03_") as tmp:
        for code in (400, 500):
            with MockHTTPReportServer(status_code=code) as srv:
                args = ["-a", srv.report_url, "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1"]
                with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
                    reqs = srv.wait_for_requests(min_count=2, timeout=12.0)
                    assert proc.is_running(), f"Client died on HTTP {code}"
                    stop_and_assert_clean(proc)
                assert len(reqs) >= 2


@register_test(
    "T2-FA3-04",
    tier=2,
    feature="FA3",
    name="Protobuf sys_info (tag 37) persists across reports #1..#3 vs absent under --disable-extra",
)
def test_t2_fa3_04_proto_sysinfo_every_report(cfg: E2EConfig) -> None:
    """Verify Router Edition sends tag 37 on every report (#1, #2, #3) unless --disable-extra is set."""
    rtr_bin = cfg.require_router()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa3_04_") as tmp:
        base = ["-a", srv.report_url, "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "-o", "1"]
        with ManagedProcess([rtr_bin, *base], cwd=tmp) as proc1:
            reqs1 = srv.wait_for_requests(min_count=3, timeout=12.0)
            stop_and_assert_clean(proc1)
        for i in range(3):
            pb1 = require_valid_proto(reqs1[i], context=f"report #{i + 1}")
            assert 37 in reqs1[i].proto_tags and pb1["sys_info"] is not None, (
                f"sys_info missing on Protobuf report #{i + 1}"
            )

        srv.clear_requests()
        with ManagedProcess([rtr_bin, *base, "--disable-extra"], cwd=tmp) as proc2:
            reqs2 = srv.wait_for_requests(min_count=2, timeout=12.0)
            stop_and_assert_clean(proc2)
        for i in range(2):
            require_valid_proto(reqs2[i], context=f"--disable-extra report #{i + 1}")
            assert 37 not in reqs2[i].proto_tags and 38 not in reqs2[i].proto_tags


@register_test(
    "T2-FA3-05",
    tier=2,
    feature="FA3",
    name="Proto3 online4 (tag 7) and online6 (tag 8) wire encoding under -o 1 and -o 3",
)
def test_t2_fa3_05_proto_online_wire_encoding(cfg: E2EConfig) -> None:
    """Verify Proto3 online4/online6 bool wire tags match -o 1 and -o 3 bitmasks."""
    gen_bin = cfg.require_general()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa3_05_") as tmp:
        base = ["-a", srv.report_url, "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "--disable-extra"]
        with ManagedProcess([gen_bin, *base, "-o", "1"], cwd=tmp) as p1:
            r1 = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(p1)
        pb1 = require_valid_proto(r1, context="-o 1")
        assert 7 in r1.proto_tags and pb1["online4"] is True and pb1["online6"] is False

        srv.clear_requests()
        with ManagedProcess([gen_bin, *base, "-o", "3"], cwd=tmp) as p2:
            r2 = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(p2)
        pb2 = require_valid_proto(r2, context="-o 3")
        assert 7 in r2.proto_tags and 8 in r2.proto_tags
        assert pb2["online4"] is True and pb2["online6"] is True


@register_test(
    "T2-FA3-06",
    tier=2,
    feature="FA3",
    name="Protobuf multi-byte UTF-8 metadata (CJK + emoji) round-trips through mock and real stat_server",
)
def test_t2_fa3_06_proto_multibyte_utf8(cfg: E2EConfig) -> None:
    """Verify UTF-8 byte-length prefixes for CJK/emoji alias & location on mock and real stat_server."""
    rtr_bin = cfg.require_router()
    srv_bin = cfg.require_stat_server()
    alias_u = "路由器-MT7620 🚀"
    loc_u = "🇨🇳"
    type_u = "openwrt/23.05"

    with MockHTTPReportServer() as msrv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa3_06_m_") as tmp:
        args = [
            "-a", msrv.report_url, "-g", "g1", "-p", "pp", "-u", "utf8pb",
            "--alias", alias_u, "--location", loc_u, "-t", type_u,
            "--interval", "1", "--disable-ping", "-o", "1",
        ]
        with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
            req = msrv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)
        pb = require_valid_proto(req)
        assert pb["alias"] == alias_u and pb["location"] == loc_u and pb["type"] == type_u

    with StatServerFixture(srv_bin) as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa3_06_s_") as tmp:
        args = [
            "-a", srv.http_report_url, "-g", "g1", "-p", "pp", "-u", "utf8pb",
            "--alias", alias_u, "--location", loc_u, "-t", type_u,
            "--interval", "1", "--disable-ping", "-o", "1",
        ]
        with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(lambda s: s.get("name") == "utf8pb" and s.get("online4") is True, timeout=15.0)
            assert pub["alias"] == alias_u and pub["location"] == loc_u and pub["type"] == type_u
            stop_and_assert_clean(proc)


# ===========================================================================
# FA4 Edge Cases (T2-FA4-01 .. T2-FA4-06)
# ===========================================================================


@register_test(
    "T2-FA4-01",
    tier=2,
    feature="FA4",
    name="JSON sys_info persists on reports #1..#3 (all 11 keys) vs null/omitted on --disable-extra",
)
def test_t2_fa4_01_json_sysinfo_every_report(cfg: E2EConfig) -> None:
    """Verify HTTP JSON includes full 11-key sys_info on every report unless --disable-extra is set."""
    gen_bin = cfg.require_general()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa4_01_") as tmp:
        base = ["-a", srv.report_url, "--json", "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "-o", "1"]
        with ManagedProcess([gen_bin, *base], cwd=tmp) as p1:
            reqs1 = srv.wait_for_requests(min_count=3, timeout=12.0)
            stop_and_assert_clean(p1)
        for i in range(3):
            si = require_valid_json(reqs1[i], context=f"report #{i + 1}").get("sys_info")
            assert isinstance(si, dict), f"JSON sys_info missing on report #{i + 1}"
            validate_sys_info_json(si)

        srv.clear_requests()
        with ManagedProcess([gen_bin, *base, "--disable-extra"], cwd=tmp) as p2:
            reqs2 = srv.wait_for_requests(min_count=2, timeout=12.0)
            stop_and_assert_clean(p2)
        for i in range(2):
            js2 = require_valid_json(reqs2[i], context=f"--disable-extra report #{i + 1}")
            assert js2.get("sys_info") is None
            assert js2.get("ip_info") is None


@register_test(
    "T2-FA4-02",
    tier=2,
    feature="FA4",
    name="Empty disks array serializes as JSON [] (never null) and is accepted by real stat_server",
)
def test_t2_fa4_02_json_empty_disks_not_null(cfg: E2EConfig) -> None:
    """Verify --include-fs nonexistent_fs_xyz emits disks: [] (never null) and hdd_total==0."""
    gen_bin = cfg.require_general()
    srv_bin = cfg.require_stat_server()

    with MockHTTPReportServer() as msrv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa4_02_m_") as tmp:
        args = [
            "-a", msrv.report_url, "--json", "-u", "h1", "-p", "p1",
            "--include-fs", "nonexistent_fs_xyz", "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            req = msrv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)
        js = require_valid_json(req)
        assert "disks" in js and js["disks"] == []
        assert js["hdd_total"] == 0 and js["hdd_used"] == 0

    with StatServerFixture(srv_bin) as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa4_02_s_") as tmp:
        args = [
            "-a", srv.http_report_url, "--json", "-u", "h1", "-p", "p1",
            "--include-fs", "nonexistent_fs_xyz", "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(lambda s: s.get("name") == "h1" and s.get("online4") is True, timeout=15.0)
            assert pub["hdd_total"] == 0 and pub["hdd_used"] == 0
            stop_and_assert_clean(proc)


@register_test(
    "T2-FA4-03",
    tier=2,
    feature="FA4",
    name="Zero-valued HostStat JSON fields never dropped by omitempty",
)
def test_t2_fa4_03_json_zero_fields_anti_omitempty(cfg: E2EConfig) -> None:
    """Verify zero/false scalar fields remain explicitly present in JSON and accepted by real stat_server."""
    rtr_bin = cfg.require_router()
    srv_bin = cfg.require_stat_server()
    zero_keys = (
        "tcp", "udp", "process", "thread",
        "ping_10010", "ping_189", "ping_10086",
        "time_10010", "time_189", "time_10086",
        "weight", "notify", "vnstat", "online6", "si", "swap_used",
    )
    with MockHTTPReportServer() as msrv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa4_03_m_") as tmp:
        args = [
            "-a", msrv.report_url, "--json", "-u", "h1", "-p", "p1",
            "--disable-tupd", "--disable-ping", "--disable-notify", "-w", "0", "-o", "1", "--interval", "1",
        ]
        with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
            req = msrv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)
        js = require_valid_json(req)
        missing = [k for k in zero_keys if k not in js]
        assert not missing, f"Zero/false keys omitted from JSON: {missing}"

    with StatServerFixture(srv_bin) as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa4_03_s_") as tmp:
        args = [
            "-a", srv.http_report_url, "--json", "-u", "h1", "-p", "p1",
            "--disable-tupd", "--disable-ping", "--disable-notify", "-w", "0", "-o", "1", "--interval", "1",
        ]
        with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(lambda s: s.get("name") == "h1" and s.get("online4") is True, timeout=15.0)
            assert pub["notify"] is False and pub["tcp_count"] == 0
            stop_and_assert_clean(proc)


@register_test(
    "T2-FA4-04",
    tier=2,
    feature="FA4",
    name="HTTP JSON client survives 401, 415, 400, and 500 server rejections without crash",
)
def test_t2_fa4_04_json_error_resilience(cfg: E2EConfig) -> None:
    """Verify --json client stays alive across HTTP 401, 415, 400, and 500 responses."""
    gen_bin = cfg.require_general()
    with tempfile.TemporaryDirectory(prefix="ssr_t2_fa4_04_") as tmp:
        for code in (401, 415, 400, 500):
            with MockHTTPReportServer(status_code=code) as srv:
                args = [
                    "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
                    "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
                ]
                with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
                    reqs = srv.wait_for_requests(min_count=2, timeout=12.0)
                    assert proc.is_running(), f"--json client died on HTTP {code}"
                    stop_and_assert_clean(proc)
                assert len(reqs) >= 2


@register_test(
    "T2-FA4-05",
    tier=2,
    feature="FA4",
    name="JSON escaping of quotes, backslashes, and slashes round-trips on mock and real stat_server",
)
def test_t2_fa4_05_json_special_escaping(cfg: E2EConfig) -> None:
    """Verify quotes and backslashes in --alias escape cleanly into valid JSON and real stat_server."""
    gen_bin = cfg.require_general()
    srv_bin = cfg.require_stat_server()
    special_alias = 'node "alpha" \\ beta'

    with MockHTTPReportServer() as msrv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa4_05_m_") as tmp:
        args = [
            "-a", msrv.report_url, "--json", "-g", "g1", "-p", "pp", "-u", "esc1",
            "--alias", special_alias, "--location", "cn/hk", "-t", "kvm/x86",
            "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            req = msrv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)
        assert require_valid_json(req)["alias"] == special_alias

    with StatServerFixture(srv_bin) as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa4_05_s_") as tmp:
        args = [
            "-a", srv.http_report_url, "--json", "-g", "g1", "-p", "pp", "-u", "esc1",
            "--alias", special_alias, "--location", "cn/hk", "-t", "kvm/x86",
            "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(lambda s: s.get("name") == "esc1" and s.get("online4") is True, timeout=15.0)
            assert pub["alias"] == special_alias
            stop_and_assert_clean(proc)


@register_test(
    "T2-FA4-06",
    tier=2,
    feature="FA4",
    name="Explicit JSON online4 and online6 boolean keys present across -o 1, -o 2 (IPv6), and -o 3",
)
def test_t2_fa4_06_json_explicit_online_keys(cfg: E2EConfig) -> None:
    """Verify both 'online4' and 'online6' keys are always emitted explicitly in JSON."""
    gen_bin = cfg.require_general()
    assert detect_ipv6_loopback(), "IPv6 loopback required for T2-FA4-06"
    with (
        MockHTTPReportServer(host="127.0.0.1") as srv4,
        MockHTTPReportServer(host="::1") as srv6,
        tempfile.TemporaryDirectory(prefix="ssr_t2_fa4_06_") as tmp,
    ):
        for srv, opt, exp4, exp6 in (
            (srv4, "1", True, False),
            (srv6, "2", False, True),
            (srv4, "3", True, True),
        ):
            srv.clear_requests()
            args = [
                "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
                "-o", opt, "--interval", "1", "--disable-ping", "--disable-extra",
            ]
            with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
                req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
                stop_and_assert_clean(proc)
            js = require_valid_json(req, context=f"-o {opt}")
            assert "online4" in js and "online6" in js
            assert js["online4"] is exp4 and js["online6"] is exp6


# ===========================================================================
# FA5 Edge Cases (T2-FA5-01 .. T2-FA5-06)
# ===========================================================================


@register_test(
    "T2-FA5-01",
    tier=2,
    feature="FA5",
    name="gRPC client survives UNAUTHENTICATED (grpc-status 16) on mock and real stat_server",
)
def test_t2_fa5_01_grpc_unauthenticated_resilience(cfg: E2EConfig) -> None:
    """Verify gRPC client retries cleanly on grpc-status 16 and never registers with wrong password."""
    gen_bin = cfg.require_general()
    srv_bin = cfg.require_stat_server()

    # (a) Mock h2c server injecting grpc-status: 16
    with MockH2GRPCServer(grpc_status=16, grpc_message="invalid user/group && pass") as h2srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa5_01_m_") as tmp:
        args = ["-a", h2srv.grpc_url, "-u", "h1", "-p", "bad", "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1"]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            reqs = h2srv.wait_for_requests(min_count=2, timeout=12.0)
            assert proc.is_running(), "gRPC client crashed on UNAUTHENTICATED"
            stop_and_assert_clean(proc)
        assert len(reqs) >= 2

    # (b) Real stat_server rejecting bad password
    with StatServerFixture(srv_bin, grpc_tls=0) as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa5_01_s_") as tmp:
        args = ["-a", srv.grpc_url, "-u", "h1", "-p", "wrong_pass", "--interval", "1", "--disable-ping", "-o", "1"]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            time.sleep(3.0)
            assert proc.is_running(), "gRPC client died on real stat_server bad password"
            h1 = srv.find_host(name="h1")
            assert h1 is None or not (h1.get("online4") or h1.get("online6")), f"Unauthorized gRPC host went online: {h1}"
            stop_and_assert_clean(proc)


@register_test(
    "T2-FA5-02",
    tier=2,
    feature="FA5",
    name="grpcs:// rejects untrusted self-signed server cert without --ca-cert or -k",
)
def test_t2_fa5_02_grpcs_rejects_untrusted_cert(cfg: E2EConfig) -> None:
    """Verify grpcs:// refuses self-signed cert when neither --ca-cert nor -k is provided."""
    gen_bin = cfg.require_general()
    srv_bin = cfg.require_stat_server()
    openssl_bin = cfg.require_openssl()
    with generate_cert_bundle(openssl_bin=openssl_bin) as certs:
        with StatServerFixture(srv_bin, grpc_tls=1, cert_bundle=certs) as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa5_02_") as tmp:
            url = f"grpcs://localhost:{srv.grpc_port}"
            args = ["-a", url, "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "-o", "1"]
            with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
                time.sleep(3.5)
                assert proc.is_running(), "Client crashed instead of retrying on TLS failure"
                h1 = srv.find_host(name="h1")
                assert h1 is None or h1.get("latest_ts", 0) == 0, (
                    f"Untrusted grpcs:// server unexpectedly accepted report: {h1}"
                )
                stop_and_assert_clean(proc)


@register_test(
    "T2-FA5-03",
    tier=2,
    feature="FA5",
    name="mTLS-enforcing stat_server (grpc_tls=2) rejects client lacking --mtls client certificate",
)
def test_t2_fa5_03_grpcs_mtls_rejects_missing_client_cert(cfg: E2EConfig) -> None:
    """Verify grpc_tls=2 rejects client passing only --ca-cert without --mtls client cert."""
    rtr_bin = cfg.require_router()
    srv_bin = cfg.require_stat_server()
    openssl_bin = cfg.require_openssl()
    with generate_cert_bundle(openssl_bin=openssl_bin) as certs:
        with StatServerFixture(srv_bin, grpc_tls=2, cert_bundle=certs) as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa5_03_") as tmp:
            url = f"grpcs://localhost:{srv.grpc_port}"
            args = ["-a", url, "--ca-cert", certs.ca_cert, "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "-o", "1"]
            with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
                time.sleep(3.5)
                assert proc.is_running()
                h1 = srv.find_host(name="h1")
                assert h1 is None or h1.get("latest_ts", 0) == 0, (
                    f"mTLS server unexpectedly accepted client without client cert: {h1}"
                )
                stop_and_assert_clean(proc)


@register_test(
    "T2-FA5-04",
    tier=2,
    feature="FA5",
    name="--mtls --tls-dir fails fast when any of client.key, client.pem, or ca.pem is missing",
)
def test_t2_fa5_04_mtls_incomplete_tls_dir(cfg: E2EConfig) -> None:
    """Verify incomplete --tls-dir missing any single mTLS file exits non-zero immediately."""
    rtr_bin = cfg.require_router()
    openssl_bin = cfg.require_openssl()
    with generate_cert_bundle(openssl_bin=openssl_bin) as certs:
        for omit_file in ("client.key", "client.pem", "ca.pem"):
            with tempfile.TemporaryDirectory(prefix="ssr_t2_fa5_04_") as inc_dir:
                for fname in ("ca.pem", "client.pem", "client.key"):
                    if fname != omit_file:
                        shutil.copy2(os.path.join(certs.tls_dir, fname), os.path.join(inc_dir, fname))
                res = run_cli(
                    [rtr_bin, "-a", "grpcs://127.0.0.1:1", "--mtls", "--tls-dir", inc_dir],
                    timeout=5.0,
                )
                res.assert_no_panic()
                assert res.returncode != 0, f"Expected non-zero exit when {omit_file} missing from --tls-dir"


@register_test(
    "T2-FA5-05",
    tier=2,
    feature="FA5",
    name="gRPC boot-before-server recovery: client started before stat_server connects automatically",
)
def test_t2_fa5_05_grpc_delayed_server_recovery(cfg: E2EConfig) -> None:
    """Verify gRPC client survives startup when server is down and connects once stat_server starts."""
    rtr_bin = cfg.require_router()
    srv_bin = cfg.require_stat_server()

    with PortReservation("127.0.0.1") as hp_res, PortReservation("127.0.0.1") as gp_res, tempfile.TemporaryDirectory(prefix="ssr_t2_fa5_05_") as tmp:
        http_port = hp_res.port
        grpc_port = gp_res.port
        args = [
            "-a", f"grpc://127.0.0.1:{grpc_port}", "-u", "h1", "-p", "p1",
            "--interval", "1", "--disable-ping", "-o", "1",
        ]
        with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
            for _ in range(5):
                time.sleep(0.4)
                assert proc.is_running(), f"gRPC client exited while server was down: {proc.combined_output}"
            hp_res.release()
            gp_res.release()
            with StatServerFixture(srv_bin, grpc_tls=0, http_port=http_port, grpc_port=grpc_port) as srv:
                pub = srv.wait_for_host(
                    lambda s: s.get("name") == "h1" and s.get("online4") is True and s.get("latest_ts", 0) > 0,
                    timeout=20.0,
                )
                validate_server_stats_entry(pub, admin=False)
                stop_and_assert_clean(proc)


@register_test(
    "T2-FA5-06",
    tier=2,
    feature="FA5",
    name="gRPC peer-IP online4 fallback rescues host when initial probes fail (Edge Case #15)",
)
def test_t2_fa5_06_grpc_peer_ip_online_fallback(cfg: E2EConfig) -> None:
    """Verify gRPC connected peer IP sets online4=True even when --ipv4-addr/--ipv6-addr fail."""
    rtr_bin = cfg.require_router()
    srv_bin = cfg.require_stat_server()
    closed_v4 = alloc_closed_port("127.0.0.1")
    closed_v6 = alloc_closed_port("::1") if detect_ipv6_loopback() else 1

    with StatServerFixture(srv_bin, grpc_tls=0) as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa5_06_") as tmp:
        args = [
            "-a", srv.grpc_url, "-u", "h1", "-p", "p1", "-o", "0",
            "--ipv4-addr", f"127.0.0.1:{closed_v4}",
            "--ipv6-addr", f"[::1]:{closed_v6}",
            "--interval", "1", "--disable-ping",
        ]
        with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("name") == "h1" and s.get("online4") is True and s.get("latest_ts", 0) > 0,
                timeout=15.0,
                desc="h1 rescued online4=True via gRPC peer IP fallback",
            )
            validate_server_stats_entry(pub, admin=False)
            assert pub["online4"] is True
            stop_and_assert_clean(proc)


# ===========================================================================
# FA6 Edge Cases (T2-FA6-01 .. T2-FA6-06)
# ===========================================================================


@register_test(
    "T2-FA6-01",
    tier=2,
    feature="FA6",
    name="Read-only CWD (0555) in group mode operates cleanly without crash on both editions",
)
def test_t2_fa6_01_readonly_cwd_group_mode(cfg: E2EConfig) -> None:
    """Verify group mode runs cleanly from a read-only 0555 CWD on both General and Router editions."""
    gen_bin = cfg.require_general()
    rtr_bin = cfg.require_router()
    with TemporarySysIdGuard(), MockHTTPReportServer() as srv, ReadOnlyDir(prefix="ssr_t2_fa6_01_ro_") as ro_cwd:
        for label, binary in (("general", gen_bin), ("router", rtr_bin)):
            srv.clear_requests()
            args = [
                "-a", srv.report_url, "--json", "-g", "g1", "-p", "pp",
                "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
            ]
            with ManagedProcess([binary, *args], cwd=ro_cwd) as proc:
                req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
                stop_and_assert_clean(proc)
            js = require_valid_json(req, context=label)
            assert HEX32_RE.match(js["name"]), f"{label}: {js['name']!r}"


@register_test(
    "T2-FA6-02",
    tier=2,
    feature="FA6",
    name="Unwritable --sys-id-file inside 0555 directory falls back cleanly to in-memory sys_id",
)
def test_t2_fa6_02_unwritable_sys_id_file(cfg: E2EConfig) -> None:
    """Verify unwritable --sys-id-file does not panic and continues reporting with 32-hex sys_id."""
    gen_bin = cfg.require_general()
    rtr_bin = cfg.require_router()
    with MockHTTPReportServer() as srv, ReadOnlyDir(prefix="ssr_t2_fa6_02_ro_") as ro_dir:
        sid_path = os.path.join(ro_dir, "sys_id")
        for label, binary in (("general", gen_bin), ("router", rtr_bin)):
            srv.clear_requests()
            args = [
                "-a", srv.report_url, "--json", "-g", "g1", "-p", "pp",
                "--sys-id-file", sid_path, "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
            ]
            with ManagedProcess([binary, *args], cwd=ro_dir) as proc:
                req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
                stop_and_assert_clean(proc)
            js = require_valid_json(req, context=label)
            assert HEX32_RE.match(js["name"])


@register_test(
    "T2-FA6-03",
    tier=2,
    feature="FA6",
    name="Group mode omitting --alias registers cleanly on real stat_server with non-empty alias",
)
def test_t2_fa6_03_group_default_alias(cfg: E2EConfig) -> None:
    """Verify group mode without --alias registers cleanly with non-empty alias on real stat_server."""
    gen_bin = cfg.require_general()
    srv_bin = cfg.require_stat_server()
    with StatServerFixture(srv_bin) as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa6_03_") as tmp:
        args = ["-a", srv.http_report_url, "-g", "g1", "-p", "pp", "--interval", "1", "--disable-ping", "-o", "1"]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("gid") == "g1" and s.get("online4") is True,
                timeout=15.0,
            )
            assert isinstance(pub["alias"], str) and len(pub["alias"]) > 0
            stop_and_assert_clean(proc)


@register_test(
    "T2-FA6-04",
    tier=2,
    feature="FA6",
    name="Whitespace-only -g '   ' uses single-host authentication mode",
)
def test_t2_fa6_04_whitespace_gid_uses_single_mode(cfg: E2EConfig) -> None:
    """Verify whitespace-only -g trims to empty so IsGroupMode() is False (single auth)."""
    gen_bin = cfg.require_general()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa6_04_") as tmp:
        args = [
            "-a", srv.report_url, "--json", "-g", "   ", "-u", "h1", "-p", "p1",
            "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)
        assert req.ssr_auth == "single", f"Expected ssr-auth='single', got {req.ssr_auth!r}"
        assert req.basic_user == "h1" and req.basic_pass == "p1"
        assert require_valid_json(req)["name"] == "h1"


@register_test(
    "T2-FA6-05",
    tier=2,
    feature="FA6",
    name="Wrong password rejected in both single and group modes on real stat_server",
)
def test_t2_fa6_05_wrong_password_single_and_group(cfg: E2EConfig) -> None:
    """Verify bad credentials never bring host online in either single or group mode."""
    gen_bin = cfg.require_general()
    srv_bin = cfg.require_stat_server()
    with StatServerFixture(srv_bin) as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa6_05_") as tmp:
        # Single mode bad pass
        args_s = ["-a", srv.http_report_url, "-u", "h1", "-p", "bad_single", "--interval", "1", "--disable-ping", "-o", "1"]
        with ManagedProcess([gen_bin, *args_s], cwd=tmp) as p1:
            time.sleep(3.0)
            assert p1.is_running()
            h1 = srv.find_host(name="h1")
            assert h1 is None or h1.get("latest_ts", 0) == 0
            stop_and_assert_clean(p1)

        # Group mode bad pass
        args_g = ["-a", srv.http_report_url, "-g", "g1", "-p", "bad_group", "--alias", "bad_grp_node", "--interval", "1", "--disable-ping", "-o", "1"]
        with ManagedProcess([gen_bin, *args_g], cwd=tmp) as p2:
            time.sleep(3.0)
            assert p2.is_running()
            assert srv.find_host(alias="bad_grp_node") is None
            stop_and_assert_clean(p2)


@register_test(
    "T2-FA6-06",
    tier=2,
    feature="FA6",
    name="Empty or whitespace-only pre-existing --sys-id-file regenerates valid 32-hex sys_id",
)
def test_t2_fa6_06_blank_sys_id_file_regenerates(cfg: E2EConfig) -> None:
    """Verify 0-byte or whitespace-only --sys-id-file never yields empty name and writes valid 32-hex ID."""
    rtr_bin = cfg.require_router()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa6_06_") as tmp:
        for idx, content in enumerate(("", "   \n\t\n")):
            srv.clear_requests()
            sid_path = os.path.join(tmp, f"blank_{idx}")
            with open(sid_path, "w", encoding="utf-8") as fh:
                fh.write(content)
            args = [
                "-a", srv.report_url, "--json", "-g", "g1", "-p", "pp",
                "--sys-id-file", sid_path, "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
            ]
            with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
                req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
                stop_and_assert_clean(proc)
            name = require_valid_json(req)["name"]
            assert HEX32_RE.match(name), f"Expected regenerated 32-hex sys_id, got {name!r}"
            with open(sid_path, "r", encoding="utf-8") as fh:
                assert fh.read().strip() == name


# ===========================================================================
# FA7 Edge Cases (T2-FA7-01 .. T2-FA7-06)
# ===========================================================================


@register_test(
    "T2-FA7-01",
    tier=2,
    feature="FA7",
    name="BusyBox/OpenWrt PATH attack (Issue #361): zero ss/ps/df calls and zero uint32 underflow",
)
def test_t2_fa7_01_busybox_path_attack_issue_361(cfg: E2EConfig) -> None:
    """Verify both editions collect T/U/P/D & disks via pure /proc+statfs with zero ps/df/ss invocations."""
    rtr_bin = cfg.require_router()
    gen_bin = cfg.require_general()
    srv_bin = cfg.require_stat_server()

    with (
        BusyBoxShim() as bb,
        MockHTTPReportServer() as msrv,
        StatServerFixture(srv_bin) as real_srv,
        tempfile.TemporaryDirectory(prefix="ssr_t2_fa7_01_") as tmp,
    ):
        bb_env = bb.env_with_stripped_path()
        for label, binary in (("router", rtr_bin), ("general", gen_bin)):
            msrv.clear_requests()
            args = [
                "-a", msrv.report_url, "--json", "-u", "h1", "-p", "p1",
                "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
            ]
            with ManagedProcess([binary, *args], env=bb_env, cwd=tmp) as proc:
                req = msrv.wait_for_requests(min_count=1, timeout=12.0)[0]
                stop_and_assert_clean(proc)
            js = require_valid_json(req, context=label)
            for cf in ("tcp", "udp", "process", "thread"):
                assert js[cf] not in UNDERFLOW_SENTINELS, f"{label} {cf} underflowed: {js[cf]}"
            assert 0 <= js["tcp"] < 100000 and 0 <= js["udp"] < 100000
            assert 1 <= js["process"] <= js["thread"] < 100000
            assert js["hdd_total"] > 0

        # Also verify live on real stat_server with Router Edition under stripped BusyBox PATH
        args_s = [
            "-a", real_srv.http_report_url, "-u", "h1", "-p", "p1",
            "--interval", "1", "--disable-ping", "-o", "1",
        ]
        with ManagedProcess([rtr_bin, *args_s], env=bb_env, cwd=tmp) as proc_s:
            pub = real_srv.wait_for_host(
                lambda s: s.get("name") == "h1" and s.get("online4") is True and s.get("latest_ts", 0) > 0,
                timeout=15.0,
            )
            validate_server_stats_entry(pub, admin=False)
            assert 1 <= pub["process_count"] <= pub["thread_count"] < 100000
            stop_and_assert_clean(proc_s)

        assert bb.calls_log_contents().strip() == "", (
            f"Client shelled out to BusyBox stubs ps/df:\n{bb.calls_log_contents()}"
        )


@register_test(
    "T2-FA7-02",
    tier=2,
    feature="FA7",
    name="Missing vnstat binary with -n/--vnstat falls back gracefully to /proc/net/dev",
)
def test_t2_fa7_02_missing_vnstat_graceful_fallback(cfg: E2EConfig) -> None:
    """Verify -n with empty PATH never panics and falls back to /proc/net/dev with vnstat=false."""
    rtr_bin = cfg.require_router()
    gen_bin = cfg.require_general()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa7_02_") as tmp:
        empty_bin = os.path.join(tmp, "empty_bin")
        os.makedirs(empty_bin)
        env = {"PATH": empty_bin}
        for label, binary in (("router", rtr_bin), ("general", gen_bin)):
            srv.clear_requests()
            args = [
                "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
                "-n", "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
            ]
            with ManagedProcess([binary, *args], env=env, cwd=tmp) as proc:
                req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
                stop_and_assert_clean(proc)
            assert require_valid_json(req, context=label)["vnstat"] is False


@register_test(
    "T2-FA7-03",
    tier=2,
    feature="FA7",
    name="Broken vnstat stub (malformed JSON & exit 1) falls back gracefully without panic",
)
def test_t2_fa7_03_broken_vnstat_stub_fallback(cfg: E2EConfig) -> None:
    """Verify malformed vnstat JSON and failing vnstat exit code never panic the client."""
    gen_bin = cfg.require_general()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa7_03_") as tmp:
        for mode in ("malformed_json", "exit_fail"):
            srv.clear_requests()
            with BusyBoxShim(broken_vnstat_mode=mode) as bb:
                args = [
                    "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
                    "-n", "--vnstat-mr", "1", "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
                ]
                with ManagedProcess([gen_bin, *args], env=bb.env_with_stripped_path(), cwd=tmp) as proc:
                    req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
                    stop_and_assert_clean(proc)
                assert require_valid_json(req, context=f"vnstat {mode}")["vnstat"] is False


@register_test(
    "T2-FA7-04",
    tier=2,
    feature="FA7",
    name="Real stat_server auto-populates os= label from reported sys_info.os_release",
)
def test_t2_fa7_04_auto_os_label_from_sys_info(cfg: E2EConfig) -> None:
    """Verify sys_info.os_release enables stat_server's automatic os=<distro> label detection."""
    gen_bin = cfg.require_general()
    srv_bin = cfg.require_stat_server()
    hosts = [{"name": "h1", "password": "p1", "alias": "h1", "location": "cn", "type": "kvm", "notify": True, "labels": ""}]
    keywords = ("centos", "debian", "ubuntu", "arch", "windows", "macos", "pi", "android", "linux", "freebsd")

    with StatServerFixture(srv_bin, hosts=hosts) as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa7_04_") as tmp:
        args = ["-a", srv.http_report_url, "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "-o", "1"]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            adm = srv.wait_for_host(
                lambda s: s.get("name") == "h1" and s.get("sys_info") is not None,
                timeout=15.0,
                admin=True,
            )
            os_rel = adm["sys_info"]["os_release"]
            assert isinstance(os_rel, str) and len(os_rel) > 0, f"Empty sys_info.os_release: {adm['sys_info']}"
            if any(k in os_rel.lower() for k in keywords):
                pub = srv.wait_for_host(
                    lambda s: s.get("name") == "h1" and "os=" in s.get("labels", ""),
                    timeout=10.0,
                    desc="auto os= label in /json/stats.json",
                )
                assert "os=" in pub["labels"]
            stop_and_assert_clean(proc)


@register_test(
    "T2-FA7-05",
    tier=2,
    feature="FA7",
    name="--include-fs replacement mode (tmpfs only) vs additive mode (+tmpfs preserves defaults)",
)
def test_t2_fa7_05_include_fs_replace_vs_additive(cfg: E2EConfig) -> None:
    """Verify --include-fs tmpfs restricts disks strictly to tmpfs while +tmpfs keeps default FS."""
    gen_bin = cfg.require_general()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa7_05_") as tmp:
        base = ["-a", srv.report_url, "--json", "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1"]

        # Replacement mode: ONLY tmpfs
        with ManagedProcess([gen_bin, *base, "--include-fs", "tmpfs"], cwd=tmp) as p1:
            r1 = require_valid_json(srv.wait_for_requests(min_count=1, timeout=12.0)[0], context="tmpfs only")
            stop_and_assert_clean(p1)
        assert len(r1["disks"]) >= 1
        assert all(d["file_system"] == "tmpfs" for d in r1["disks"]), (
            f"Replacement --include-fs tmpfs leaked non-tmpfs disks: {r1['disks']}"
        )

        # Additive mode: tmpfs + default FS
        srv.clear_requests()
        with ManagedProcess([gen_bin, *base, "--include-fs", "+tmpfs"], cwd=tmp) as p2:
            r2 = require_valid_json(srv.wait_for_requests(min_count=1, timeout=12.0)[0], context="+tmpfs")
            stop_and_assert_clean(p2)
        fs2 = {d["file_system"] for d in r2["disks"]}
        assert "tmpfs" in fs2
        assert len(fs2) >= 2, f"Additive --include-fs +tmpfs lost default filesystems: {fs2}"


@register_test(
    "T2-FA7-06",
    tier=2,
    feature="FA7",
    name="SysInfo field accuracy matches live host hostname, CPU count, and kernel release",
)
def test_t2_fa7_06_sysinfo_field_accuracy(cfg: E2EConfig) -> None:
    """Verify SysInfo reports exact host_name, cpu_num, kernel_version, and non-empty OS metadata."""
    gen_bin = cfg.require_general()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa7_06_") as tmp:
        args = ["-a", srv.report_url, "--json", "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "-o", "1"]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)
        si = require_valid_json(req)["sys_info"]
        validate_sys_info_json(si)
        assert si["host_name"] == socket.gethostname()
        assert si["cpu_num"] == (os.cpu_count() or 1)
        assert os.uname().release in si["kernel_version"]
        for k in ("os_arch", "os_name", "os_family", "version"):
            assert si[k], f"SysInfo.{k} should be non-empty: {si}"


# ===========================================================================
# FA8 Edge Cases (T2-FA8-01 .. T2-FA8-06)
# ===========================================================================


@register_test(
    "T2-FA8-01",
    tier=2,
    feature="FA8",
    name="Unresolvable Ping DNS (--cu/--ct/--cm .invalid) never crashes startup (Edge Case #9)",
)
def test_t2_fa8_01_unresolvable_ping_dns_resilience(cfg: E2EConfig) -> None:
    """Verify unresolvable .invalid TCPing targets do not panic client on startup on both editions."""
    rtr_bin = cfg.require_router()
    gen_bin = cfg.require_general()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa8_01_") as tmp:
        for label, binary in (("router", rtr_bin), ("general", gen_bin)):
            srv.clear_requests()
            args = [
                "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
                "--cu", "nonexistent-e2e-cu.invalid:80",
                "--ct", "nonexistent-e2e-ct.invalid:80",
                "--cm", "nonexistent-e2e-cm.invalid:80",
                "--interval", "1", "--disable-extra", "-o", "1",
            ]
            with ManagedProcess([binary, *args], cwd=tmp) as proc:
                reqs = srv.wait_for_requests(min_count=2, timeout=12.0)
                assert proc.is_running(), f"{label} crashed on unresolvable ping DNS"
                stop_and_assert_clean(proc)
            js = require_valid_json(reqs[-1], context=label)
            assert js["ping_10010"] == 0.0 and js["ping_189"] == 0.0 and js["ping_10086"] == 0.0


@register_test(
    "T2-FA8-02",
    tier=2,
    feature="FA8",
    name="Boot-before-WAN --addr resilience: unresolvable DNS stays alive & delayed HTTP server recovers",
)
def test_t2_fa8_02_boot_before_wan_http_recovery(cfg: E2EConfig) -> None:
    """Verify Router Edition survives unresolvable server DNS and recovers when HTTP server starts late."""
    rtr_bin = cfg.require_router()
    with tempfile.TemporaryDirectory(prefix="ssr_t2_fa8_02_") as tmp:
        # (a) Unresolvable --addr stays alive cleanly
        args_bad = [
            "-a", "http://nonexistent-e2e-srv.invalid:8080/report",
            "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([rtr_bin, *args_bad], cwd=tmp) as p1:
            for _ in range(6):
                time.sleep(0.5)
                assert p1.is_running(), f"Client died on unresolvable --addr: {p1.combined_output}"
            stop_and_assert_clean(p1)

        # (b) Delayed mock HTTP server startup via PortReservation
        with PortReservation("127.0.0.1") as res:
            port = res.port
            args_late = [
                "-a", f"http://127.0.0.1:{port}/report", "--json",
                "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
            ]
            with ManagedProcess([rtr_bin, *args_late], cwd=tmp) as p2:
                for _ in range(4):
                    time.sleep(0.5)
                    assert p2.is_running(), "Client exited while HTTP server was stopped"
                res.release()
                with MockHTTPReportServer(host="127.0.0.1", port=port) as srv:
                    reqs = srv.wait_for_requests(min_count=1, timeout=15.0)
                    require_valid_json(reqs[0], context="delayed HTTP recovery")
                    stop_and_assert_clean(p2)


@register_test(
    "T2-FA8-03",
    tier=2,
    feature="FA8",
    name="IPv6 literal URL http://[::1]:<port>/report parsing and reporting (Edge Case #11)",
)
def test_t2_fa8_03_ipv6_literal_url(cfg: E2EConfig) -> None:
    """Verify IPv6 literal bracketed URLs work cleanly over HTTP JSON."""
    gen_bin = cfg.require_general()
    assert detect_ipv6_loopback(), "IPv6 loopback (::1) required for T2-FA8-03"
    with MockHTTPReportServer(host="::1") as srv6, tempfile.TemporaryDirectory(prefix="ssr_t2_fa8_03_") as tmp:
        args = [
            "-a", srv6.report_url, "--json", "-u", "h1", "-p", "p1",
            "--interval", "1", "--disable-ping", "--disable-extra", "-o", "2",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            req = srv6.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)
        js = require_valid_json(req)
        assert js["online6"] is True and js["online4"] is False and js["name"] == "h1"


@register_test(
    "T2-FA8-04",
    tier=2,
    feature="FA8",
    name="Self-signed HTTPS server rejected without --ca-cert or -k (zero requests delivered)",
)
def test_t2_fa8_04_https_rejects_untrusted_cert(cfg: E2EConfig) -> None:
    """Verify HTTPS client rejects untrusted self-signed cert without --ca-cert/-k and stays alive."""
    gen_bin = cfg.require_general()
    openssl_bin = cfg.require_openssl()
    with generate_cert_bundle(openssl_bin=openssl_bin) as certs:
        with (
            MockHTTPReportServer(ssl_context=certs.make_server_ssl_context(untrusted=True)) as srv,
            tempfile.TemporaryDirectory(prefix="ssr_t2_fa8_04_") as tmp,
        ):
            args = [
                "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
                "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
            ]
            with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
                time.sleep(3.5)
                assert proc.is_running()
                assert len(srv.get_requests()) == 0, "Client delivered report to untrusted HTTPS cert!"
                stop_and_assert_clean(proc)


@register_test(
    "T2-FA8-05",
    tier=2,
    feature="FA8",
    name="HTTP connected server peer-IP rescues online4 (IPv4) and online6 (IPv6) (Edge Case #15)",
)
def test_t2_fa8_05_http_peer_ip_online_fallback(cfg: E2EConfig) -> None:
    """Verify HTTP peer-IP fallback rescues online4 on 127.0.0.1 and online6 on [::1] by report #2/#3."""
    rtr_bin = cfg.require_router()
    assert detect_ipv6_loopback(), "IPv6 loopback (::1) required for T2-FA8-05"
    closed_v4 = alloc_closed_port("127.0.0.1")
    closed_v6 = alloc_closed_port("::1")

    with (
        MockHTTPReportServer(host="127.0.0.1") as srv4,
        MockHTTPReportServer(host="::1") as srv6,
        tempfile.TemporaryDirectory(prefix="ssr_t2_fa8_05_") as tmp,
    ):
        # (a) IPv4 HTTP server rescues online4
        args4 = [
            "-a", srv4.report_url, "--json", "-u", "h1", "-p", "p1", "-o", "0",
            "--ipv4-addr", f"127.0.0.1:{closed_v4}", "--ipv6-addr", f"[::1]:{closed_v6}",
            "--interval", "1", "--disable-ping", "--disable-extra",
        ]
        with ManagedProcess([rtr_bin, *args4], cwd=tmp) as p4:
            reqs4 = srv4.wait_for_requests(min_count=3, timeout=12.0)
            stop_and_assert_clean(p4)
        js4_list = [require_valid_json(r, context=f"IPv4 report #{i + 1}") for i, r in enumerate(reqs4)]
        assert any(js["online4"] is True for js in js4_list), (
            f"Expected online4=True by report #3 via HTTP peer IP, got {[js['online4'] for js in js4_list]}"
        )

        # (b) IPv6 HTTP server rescues online6
        args6 = [
            "-a", srv6.report_url, "--json", "-u", "h1", "-p", "p1", "-o", "0",
            "--ipv4-addr", f"127.0.0.1:{closed_v4}", "--ipv6-addr", f"[::1]:{closed_v6}",
            "--interval", "1", "--disable-ping", "--disable-extra",
        ]
        with ManagedProcess([rtr_bin, *args6], cwd=tmp) as p6:
            reqs6 = srv6.wait_for_requests(min_count=3, timeout=12.0)
            stop_and_assert_clean(p6)
        js6_list = [require_valid_json(r, context=f"IPv6 report #{i + 1}") for i, r in enumerate(reqs6)]
        assert any(js["online6"] is True for js in js6_list), (
            f"Expected online6=True by report #3 via HTTP IPv6 peer IP, got {[js['online6'] for js in js6_list]}"
        )


@register_test(
    "T2-FA8-06",
    tier=2,
    feature="FA8",
    name="TCPing initial 30-sample window suppresses loss % under 100% blackhole loss (Edge Case #14)",
)
def test_t2_fa8_06_tcping_30_sample_window_suppression(cfg: E2EConfig) -> None:
    """Verify RFC 5737 blackhole TCPing targets neither block reporting nor emit >0% loss within first 30 samples."""
    gen_bin = cfg.require_general()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t2_fa8_06_") as tmp:
        args = [
            "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
            "--cu", "192.0.2.1:80", "--ct", "192.0.2.1:80", "--cm", "192.0.2.1:80",
            "--interval", "1", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            reqs = srv.wait_for_requests(min_count=4, timeout=12.0)
            stop_and_assert_clean(proc)

        for idx, r in enumerate(reqs[:4], 1):
            js = require_valid_json(r, context=f"report #{idx}")
            assert js["ping_10010"] == 0.0 and js["ping_189"] == 0.0 and js["ping_10086"] == 0.0, (
                f"Report #{idx} reported non-zero loss inside initial 30-sample window: "
                f"{(js['ping_10010'], js['ping_189'], js['ping_10086'])}"
            )


# ===========================================================================
# FA9 Edge Cases (T2-FA9-01 .. T2-FA9-06)
# ===========================================================================


@register_test(
    "T2-FA9-01",
    tier=2,
    feature="FA9",
    name="MIPS32 ABI and endianness cross-check (mipsle LSB vs mips MSB soft-float e_flags)",
)
def test_t2_fa9_01_mips32_endianness_and_abi(cfg: E2EConfig) -> None:
    """Verify mipsle-softfloat is ELF32 LSB MIPS32 soft-float and mips-softfloat is ELF32 MSB."""
    rtr_le = cfg.require_router_mipsle()
    gen_le = cfg.require_general_mipsle()
    dist_dir = cfg.require_dist_dir()
    rtr_be = cfg.require_binary(
        os.path.join(dist_dir, "stat_client-router-linux-mips-softfloat"),
        "stat_client-router-linux-mips-softfloat",
    )
    spec_le = ArchSpec("mipsle", ELFCLASS32, ELFDATA2LSB, EM_MIPS, is_upx=False, is_mips32_softfloat=True)
    spec_be = ArchSpec("mips", ELFCLASS32, ELFDATA2MSB, EM_MIPS, is_upx=False, is_mips32_softfloat=True)

    assert_elf_matches_arch(parse_elf(rtr_le), spec_le, label="ROUTER_MIPSLE_BIN")
    assert_elf_matches_arch(parse_elf(gen_le), spec_le, label="GENERAL_MIPSLE_BIN")
    assert_elf_matches_arch(parse_elf(rtr_be), spec_be, label="ROUTER_MIPS_BE_BIN")


@register_test(
    "T2-FA9-02",
    tier=2,
    feature="FA9",
    name="UPX-packed MT7620 binaries pass static ELF audit and execute cleanly under qemu-mipsel",
)
def test_t2_fa9_02_upx_mipsle_qemu_execution(cfg: E2EConfig) -> None:
    """Verify both UPX MT7620 binaries decompress and run --version and --sys-info under QEMU."""
    rtr_upx = cfg.require_router_mipsle_upx()
    gen_upx = cfg.require_general_mipsle_upx()
    rtr_raw = cfg.require_router_mipsle()
    gen_raw = cfg.require_general_mipsle()
    qemu_cfg = probe_qemu_config(cfg.require_qemu())

    upx_spec = ArchSpec("mipsle-upx", ELFCLASS32, ELFDATA2LSB, EM_MIPS, is_upx=True, is_mips32_softfloat=True)
    for label, upx_p, raw_p, ed_marker in (
        ("router", rtr_upx, rtr_raw, "router"),
        ("general", gen_upx, gen_raw, "general"),
    ):
        assert_elf_matches_arch(parse_elf(upx_p), upx_spec, label=f"{label}-upx")
        assert os.path.getsize(upx_p) < os.path.getsize(raw_p)
        with tempfile.TemporaryDirectory(prefix=f"ssr_t2_fa9_02_{label}_") as tmp:
            rv = run_cli(build_client_cmd(upx_p, ["--version"], qemu_cfg), cwd=tmp, timeout=25.0)
            rv.assert_no_panic(qemu=True)
            assert rv.returncode == 0 and ed_marker in rv.stdout.lower(), f"{label} UPX --version: {rv.combined}"

            rs = run_cli(build_client_cmd(upx_p, ["--sys-info"], qemu_cfg), cwd=tmp, timeout=25.0)
            rs.assert_no_panic(qemu=True)
            assert rs.returncode == 0 and HEX32_SEARCH_RE.search(rs.stdout), f"{label} UPX --sys-info: {rs.combined}"


@register_test(
    "T2-FA9-03",
    tier=2,
    feature="FA9",
    name="Raw MT7620 binaries execute --version/--help/--sys-info cleanly on no-FPU QEMU CPU",
)
def test_t2_fa9_03_raw_mipsle_nofpu_qemu(cfg: E2EConfig) -> None:
    """Verify Raw MT7620 binaries execute under probed no-FPU MIPS32r2 CPU with zero SIGILL."""
    rtr_raw = cfg.require_router_mipsle()
    gen_raw = cfg.require_general_mipsle()
    qemu_cfg = probe_qemu_config(cfg.require_qemu())

    for ed_marker, path in (("router", rtr_raw), ("general", gen_raw)):
        with tempfile.TemporaryDirectory(prefix=f"ssr_t2_fa9_03_{ed_marker}_") as tmp:
            for args in (["--version"], ["--help"], ["--sys-info"]):
                res = run_cli(build_client_cmd(path, args, qemu_cfg), cwd=tmp, timeout=25.0)
                res.assert_no_panic(qemu=True)
                assert res.returncode == 0, f"{ed_marker} {args} rc={res.returncode}: {res.combined}"
                if args == ["--version"]:
                    assert ed_marker in res.stdout.lower()
                if args == ["--sys-info"]:
                    assert "mips" in res.stdout.lower(), f"Expected mips arch in --sys-info:\n{res.stdout}"
                    assert HEX32_SEARCH_RE.search(res.stdout)


@register_test(
    "T2-FA9-04",
    tier=2,
    feature="FA9",
    name="MT7620 SPI NOR flash-size budget check (UPX < 4 MiB, Raw < 12 MiB)",
)
def test_t2_fa9_04_mt7620_flash_size_budget(cfg: E2EConfig) -> None:
    """Verify Router Edition MT7620 binary sizes fit practical 8-16 MiB SPI NOR flash budgets."""
    rtr_upx = cfg.require_router_mipsle_upx()
    rtr_raw = cfg.require_router_mipsle()
    upx_sz = os.path.getsize(rtr_upx)
    raw_sz = os.path.getsize(rtr_raw)
    assert upx_sz < 4 * 1024 * 1024, f"ROUTER_MIPSLE_UPX_BIN exceeds 4 MiB budget: {upx_sz} bytes"
    assert raw_sz < 12 * 1024 * 1024, f"ROUTER_MIPSLE_BIN exceeds 12 MiB budget: {raw_sz} bytes"


@register_test(
    "T2-FA9-05",
    tier=2,
    feature="FA9",
    name="Router OpenWrt/Padavan scripts are strict UTF-8 POSIX /bin/sh with zero CRLF",
)
def test_t2_fa9_05_router_scripts_posix_no_crlf(cfg: E2EConfig) -> None:
    """Verify OpenWrt and Padavan scripts contain zero CRLF bytes, no bash shebang, and pass sh -n."""
    scripts_dir = cfg.require_scripts_dir()
    sh_bin = cfg.require_sh()
    for rel in ("openwrt/stat_client.init", "padavan/start_stat_client.sh"):
        audit_shell_script(
            os.path.join(scripts_dir, rel),
            sh_bin=sh_bin,
            require_posix_no_crlf=True,
            required_shebang_prefix="#!/bin/sh",
        )


@register_test(
    "T2-FA9-06",
    tier=2,
    feature="FA9",
    name="Real deliverable integrity: SHA256SUMS completeness, executable bits, and distinct dual-edition digests",
)
def test_t2_fa9_06_deliverable_integrity_and_distinct_editions(cfg: E2EConfig) -> None:
    """Verify SHA256SUMS.txt integrity and prove Router vs General binaries are genuinely distinct builds."""
    dist_dir = cfg.require_dist_dir()
    gen_amd64 = cfg.require_general()
    rtr_amd64 = cfg.require_router()
    rtr_mips = cfg.require_router_mipsle()
    rtr_mips_upx = cfg.require_router_mipsle_upx()
    gen_mips = cfg.require_general_mipsle()
    gen_mips_upx = cfg.require_general_mipsle_upx()

    core_paths = (gen_amd64, rtr_amd64, rtr_mips, rtr_mips_upx, gen_mips, gen_mips_upx)
    for p in core_paths:
        assert os.path.getsize(p) > 0 and os.access(p, os.X_OK), f"Core binary invalid: {p}"

    sums = verify_sha256sums(dist_dir, required_files=tuple(os.path.basename(p) for p in core_paths))
    assert len(sums) >= len(core_paths)

    assert sha256_file(rtr_amd64) != sha256_file(gen_amd64), (
        "ROUTER_BIN and GENERAL_BIN have identical SHA-256 (dual-edition builds are NOT distinct!)"
    )
    assert sha256_file(rtr_mips) != sha256_file(gen_mips), (
        "ROUTER_MIPSLE_BIN and GENERAL_MIPSLE_BIN have identical SHA-256!"
    )
    assert sha256_file(rtr_mips_upx) != sha256_file(gen_mips_upx), (
        "ROUTER_MIPSLE_UPX_BIN and GENERAL_MIPSLE_UPX_BIN have identical SHA-256!"
    )
