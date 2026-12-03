"""Tier 1 Feature Coverage tests for FA1 (Dual-Edition Identity/Defaults) and FA2 (CLI & SSR_* Env)."""

from __future__ import annotations

import os
import re
import socket
import tempfile

from ..lib.busybox_shim import TemporarySysIdGuard
from ..lib.config import E2EConfig, discover_host_mounts
from ..lib.mock_servers import (
    MockHTTPReportServer,
    MockTCPTarget,
    require_valid_json,
    require_valid_proto,
)
from ..lib.process import ManagedProcess, run_cli, stop_and_assert_clean
from ..lib.registry import register_test
from ..lib.tls_certs import generate_cert_bundle

HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
HEX32_SEARCH_RE = re.compile(r"\b[0-9a-f]{32}\b")


# ---------------------------------------------------------------------------
# FA1 — Dual-Edition Identity & Defaults (T1-FA1-01 .. T1-FA1-06)
# ---------------------------------------------------------------------------


@register_test(
    "T1-FA1-01",
    tier=1,
    feature="FA1",
    name="General Edition --version and -V identity",
)
def test_t1_fa1_01_general_version(cfg: E2EConfig) -> None:
    """Verify GENERAL_BIN --version and -V exit 0, match each other, and identify General Edition."""
    gen_bin = cfg.require_general()
    r_long = run_cli([gen_bin, "--version"], timeout=10.0)
    r_short = run_cli([gen_bin, "-V"], timeout=10.0)
    r_long.assert_no_panic()
    r_short.assert_no_panic()
    assert r_long.returncode == 0, f"--version exited {r_long.returncode}: {r_long.combined}"
    assert r_short.returncode == 0, f"-V exited {r_short.returncode}: {r_short.combined}"
    out_l = r_long.stdout.strip()
    out_s = r_short.stdout.strip()
    assert out_l, "GENERAL_BIN --version produced empty stdout"
    assert out_l == out_s, f"--version ({out_l!r}) != -V ({out_s!r})"
    low = out_l.lower()
    assert "general" in low, f"Expected 'general' in GENERAL_BIN --version output: {out_l!r}"
    assert "router" not in low, f"Unexpected 'router' in GENERAL_BIN --version output: {out_l!r}"


@register_test(
    "T1-FA1-02",
    tier=1,
    feature="FA1",
    name="Router Edition --version and -V identity",
)
def test_t1_fa1_02_router_version(cfg: E2EConfig) -> None:
    """Verify ROUTER_BIN --version and -V exit 0, identify Router Edition, and differ from General."""
    rtr_bin = cfg.require_router()
    gen_bin = cfg.require_general()
    r_long = run_cli([rtr_bin, "--version"], timeout=10.0)
    r_short = run_cli([rtr_bin, "-V"], timeout=10.0)
    r_gen = run_cli([gen_bin, "--version"], timeout=10.0)
    r_long.assert_no_panic()
    r_short.assert_no_panic()
    assert r_long.returncode == 0, f"ROUTER --version exited {r_long.returncode}: {r_long.combined}"
    assert r_short.returncode == 0, f"ROUTER -V exited {r_short.returncode}: {r_short.combined}"
    out_l = r_long.stdout.strip()
    out_s = r_short.stdout.strip()
    assert out_l, "ROUTER_BIN --version produced empty stdout"
    assert out_l == out_s, f"ROUTER --version ({out_l!r}) != -V ({out_s!r})"
    assert "router" in out_l.lower(), f"Expected 'router' in ROUTER_BIN --version: {out_l!r}"
    assert out_l != r_gen.stdout.strip(), "ROUTER_BIN and GENERAL_BIN reported identical --version"


@register_test(
    "T1-FA1-03",
    tier=1,
    feature="FA1",
    name="Both editions --help and -h document upstream + router CLI flags",
)
def test_t1_fa1_03_help_flags(cfg: E2EConfig) -> None:
    """Verify --help and -h exit 0 on both editions and list all upstream & router enhancement flags."""
    gen_bin = cfg.require_general()
    rtr_bin = cfg.require_router()
    required_flags = (
        "--addr", "--user", "--pass", "--gid", "--json", "--interval",
        "--disable-tupd", "--disable-ping", "--disable-extra",
        "--mtls", "--tls-dir", "--proxy", "--no-proxy",
        "--iface", "--exclude-iface", "--vnstat",
        "--insecure", "--ca-cert", "--sys-id-file", "--mem-limit", "--include-fs", "--version",
    )
    for label, binary in (("general", gen_bin), ("router", rtr_bin)):
        for flag in ("--help", "-h"):
            res = run_cli([binary, flag], timeout=10.0)
            res.assert_no_panic()
            assert res.returncode == 0, f"{label} {flag} exited {res.returncode}: {res.combined}"
            text = res.combined
            missing = [f for f in required_flags if f not in text]
            assert not missing, f"{label} {flag} missing documented flags: {missing}"


@register_test(
    "T1-FA1-04",
    tier=1,
    feature="FA1",
    name="Both editions --sys-info CLI table includes host metadata, sys_id, and edition",
)
def test_t1_fa1_04_sys_info_cli(cfg: E2EConfig) -> None:
    """Verify --sys-info exits 0 promptly with hostname, kernel, 32-hex sys_id, and edition label."""
    gen_bin = cfg.require_general()
    rtr_bin = cfg.require_router()
    hostname = socket.gethostname()
    kernel = os.uname().release

    for expected_ed, binary in (("general", gen_bin), ("router", rtr_bin)):
        with tempfile.TemporaryDirectory(prefix="ssr_t1_fa1_04_") as tmp:
            res = run_cli([binary, "--sys-info"], cwd=tmp, timeout=8.0)
            res.assert_no_panic()
            assert res.returncode == 0, f"{expected_ed} --sys-info exited {res.returncode}: {res.combined}"
            out = res.stdout
            assert hostname in out, f"{expected_ed} --sys-info missing hostname {hostname!r}:\n{out}"
            assert "linux" in out.lower(), f"{expected_ed} --sys-info missing 'linux':\n{out}"
            assert kernel in out, f"{expected_ed} --sys-info missing kernel {kernel!r}:\n{out}"
            assert HEX32_SEARCH_RE.search(out), f"{expected_ed} --sys-info missing 32-hex sys_id:\n{out}"
            assert expected_ed in out.lower(), (
                f"{expected_ed} --sys-info missing edition marker {expected_ed!r}:\n{out}"
            )


@register_test(
    "T1-FA1-05",
    tier=1,
    feature="FA1",
    name="Router vs General default filesystem allowlist and OpenWrt /overlay dedup contract",
)
def test_t1_fa1_05_edition_filesystems(cfg: E2EConfig) -> None:
    """Verify General excludes overlay by default (+include-fs adds it) while Router deduplicates /overlay+/."""
    gen_bin = cfg.require_general()
    rtr_bin = cfg.require_router()
    mounts = discover_host_mounts()
    has_overlay = any(m.fs_type == "overlay" for m in mounts)
    root_ov = next((m for m in mounts if m.mount_point == "/" and m.fs_type == "overlay"), None)
    backing_ov = next((m for m in mounts if m.mount_point == "/overlay"), None)

    def _capture_one(binary: str, extra_args: list[str]) -> dict:
        with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa1_05_") as tmp:
            args = [
                "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
                "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
                *extra_args,
            ]
            with ManagedProcess([binary, *args], cwd=tmp) as proc:
                reqs = srv.wait_for_requests(min_count=1, timeout=12.0)
                stop_and_assert_clean(proc)
            return require_valid_json(reqs[0], context="Schema error")

    gen_default = _capture_one(gen_bin, [])
    assert gen_default["si"] is False
    assert isinstance(gen_default["disks"], list)
    gen_fs_types = {d["file_system"] for d in gen_default["disks"]}

    rtr_default = _capture_one(rtr_bin, [])
    assert rtr_default["si"] is False
    assert isinstance(rtr_default["disks"], list)
    assert rtr_default["hdd_total"] > 0, f"Router Edition reported hdd_total=0: {rtr_default}"

    if has_overlay:
        assert "overlay" not in gen_fs_types, (
            f"GENERAL_BIN should exclude 'overlay' by default, got disks={gen_default['disks']}"
        )
        gen_plus_ov = _capture_one(gen_bin, ["--include-fs", "+overlay"])
        gen_plus_types = {d["file_system"] for d in gen_plus_ov["disks"]}
        assert "overlay" in gen_plus_types, (
            f"GENERAL_BIN --include-fs +overlay did not include overlay: {gen_plus_ov['disks']}"
        )

        # OpenWrt /overlay + / dedup opaque-box assertion: Router does not double-count backing storage
        if root_ov is not None and backing_ov is not None and root_ov.total_mib > 0:
            single_backing_mib = max(root_ov.total_mib, backing_ov.total_mib)
            assert rtr_default["hdd_total"] < int(1.75 * single_backing_mib), (
                f"Router Edition double-counted / and /overlay: hdd_total={rtr_default['hdd_total']} MiB "
                f"vs single backing {single_backing_mib} MiB"
            )

        rtr_only_ov = _capture_one(rtr_bin, ["--include-fs", "overlay"])
        rtr_ov_types = {d["file_system"] for d in rtr_only_ov["disks"]}
        assert "overlay" in rtr_ov_types and rtr_only_ov["hdd_total"] > 0, (
            f"ROUTER_BIN --include-fs overlay failed to include overlay: {rtr_only_ov}"
        )


@register_test(
    "T1-FA1-06",
    tier=1,
    feature="FA1",
    name="Default persistent sys_id creation in group mode for General and Router editions",
)
def test_t1_fa1_06_default_sys_id_persistence(cfg: E2EConfig) -> None:
    """Verify group mode auto-generates and persists 32-hex MD5 sys_id on both editions."""
    gen_bin = cfg.require_general()
    rtr_bin = cfg.require_router()

    # General Edition persists ./.server_status_sys_id in CWD
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa1_06_g_") as tmp:
        args = [
            "-a", srv.report_url, "--json", "-g", "g1", "-p", "pp",
            "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            reqs = srv.wait_for_requests(min_count=1, timeout=12.0)
            stop_and_assert_clean(proc)
        gen_name = require_valid_json(reqs[0])["name"]
        assert HEX32_RE.match(gen_name), f"Expected 32-hex sys_id for General, got {gen_name!r}"
        sid_file = os.path.join(tmp, ".server_status_sys_id")
        assert os.path.isfile(sid_file), f"General Edition did not write {sid_file}"
        with open(sid_file, "r", encoding="utf-8") as fh:
            assert fh.read().strip() == gen_name

    # Router Edition persists to /etc/stat_client_sys_id -> ./.server_status_sys_id -> /tmp/.server_status_sys_id
    tmp_fallback = "/tmp/.server_status_sys_id"
    with TemporarySysIdGuard():
        with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa1_06_r_") as tmp:
            args = [
                "-a", srv.report_url, "--json", "-g", "g1", "-p", "pp",
                "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
            ]
            with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
                reqs = srv.wait_for_requests(min_count=1, timeout=12.0)
                stop_and_assert_clean(proc)
            rtr_name = require_valid_json(reqs[0])["name"]
            assert HEX32_RE.match(rtr_name), f"Expected 32-hex sys_id for Router, got {rtr_name!r}"
            candidates = (
                "/etc/stat_client_sys_id",
                os.path.join(tmp, ".server_status_sys_id"),
                tmp_fallback,
            )
            matched = False
            for path in candidates:
                if os.path.isfile(path):
                    try:
                        with open(path, "r", encoding="utf-8") as fh:
                            if fh.read().strip() == rtr_name:
                                matched = True
                                break
                    except OSError:
                        pass
            assert matched, f"Router Edition did not persist sys_id {rtr_name!r} in any of {candidates}"


# ---------------------------------------------------------------------------
# FA2 — CLI Arguments & SSR_* Env Var Parsing / Precedence (T1-FA2-01 .. T1-FA2-06)
# ---------------------------------------------------------------------------


@register_test(
    "T1-FA2-01",
    tier=1,
    feature="FA2",
    name="CLI flag syntax parity: --k=v equals space-separated -k v / --k v",
)
def test_t1_fa2_01_flag_syntax_parity(cfg: E2EConfig) -> None:
    """Verify --k=v and space-separated short/long CLI flags produce identical auth & payloads."""
    gen_bin = cfg.require_general()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa2_01_") as tmp:
        args_eq = [
            f"--addr={srv.report_url}", "--user=u_eq", "--pass=p_eq",
            "--weight=42", "--type=vps", "--location=cn", "--online=1",
            "--interval=1", "--json", "--disable-ping", "--disable-extra",
        ]
        with ManagedProcess([gen_bin, *args_eq], cwd=tmp) as proc:
            r1 = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)

        srv.clear_requests()
        args_sp = [
            "-a", srv.report_url, "-u", "u_eq", "-p", "p_eq",
            "-w", "42", "-t", "vps", "--location", "cn", "-o", "1",
            "--interval", "1", "--json", "--disable-ping", "--disable-extra",
        ]
        with ManagedProcess([gen_bin, *args_sp], cwd=tmp) as proc:
            r2 = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)

        for label, req in (("--k=v", r1), ("-k v", r2)):
            js = require_valid_json(req, context=label)
            assert req.basic_user == "u_eq" and req.basic_pass == "p_eq", f"{label} bad auth"
            assert req.ssr_auth == "single", f"{label} expected ssr-auth single, got {req.ssr_auth!r}"
            assert js["name"] == "u_eq"
            assert js["weight"] == 42
            assert js["type"] == "vps"
            assert js["location"] == "cn"
            assert js["online4"] is True and js["online6"] is False


@register_test(
    "T1-FA2-02",
    tier=1,
    feature="FA2",
    name="Pure SSR_* environment variable configuration with zero CLI arguments",
)
def test_t1_fa2_02_pure_ssr_env_vars(cfg: E2EConfig) -> None:
    """Verify full configuration via SSR_* environment variables alone (zero CLI flags)."""
    gen_bin = cfg.require_general()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa2_02_") as tmp:
        env = dict(os.environ)
        env.update(
            {
                "SSR_ADDR": srv.report_url,
                "SSR_USER": "env_u",
                "SSR_PASS": "env_p",
                "SSR_INTERVAL": "1",
                "SSR_DISABLE_TUPD": "true",
                "SSR_DISABLE_PING": "true",
                "SSR_DISABLE_EXTRA": "true",
                "SSR_ONLINE": "1",
                "SSR_WEIGHT": "77",
                "SSR_TYPE": "kvm",
                "SSR_LOC": "jp",
                "SSR_DISABLE_NOTIFY": "true",
                "SSR_DEBUG": "true",
            }
        )
        with ManagedProcess([gen_bin], env=env, cwd=tmp) as proc:
            req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)

        pb = require_valid_proto(req)
        assert req.basic_user == "env_u" and req.basic_pass == "env_p"
        assert req.ssr_auth == "single"
        assert pb["name"] == "env_u"
        assert pb["weight"] == 77
        assert pb["type"] == "kvm"
        assert pb["location"] == "jp"
        assert pb["notify"] is False
        assert pb["tcp"] == 0 and pb["udp"] == 0 and pb["process"] == 0 and pb["thread"] == 0
        assert pb["online4"] is True and pb["online6"] is False
        assert 37 not in req.proto_tags, "Expected sys_info (tag 37) absent with SSR_DISABLE_EXTRA=true"


@register_test(
    "T1-FA2-03",
    tier=1,
    feature="FA2",
    name="CLI flags strictly override conflicting SSR_* environment variables",
)
def test_t1_fa2_03_cli_overrides_env(cfg: E2EConfig) -> None:
    """Verify every CLI value flag strictly overrides conflicting SSR_* env vars."""
    gen_bin = cfg.require_general()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa2_03_") as tmp:
        env = dict(os.environ)
        env.update(
            {
                "SSR_ADDR": "http://127.0.0.1:1/bad",
                "SSR_USER": "env_u",
                "SSR_PASS": "env_p",
                "SSR_GID": "env_g",
                "SSR_ALIAS": "env_a",
                "SSR_WEIGHT": "10",
                "SSR_TYPE": "env_t",
                "SSR_LOC": "us",
                "SSR_ONLINE": "2",
                "SSR_INTERVAL": "60",
            }
        )
        args = [
            "-a", srv.report_url, "-u", "cli_u", "-p", "cli_p",
            "-g", "cli_g", "--alias", "cli_a", "-w", "99", "-t", "cli_t",
            "--location", "sg", "-o", "1", "--interval", "1",
            "--json", "--disable-ping", "--disable-extra",
        ]
        with ManagedProcess([gen_bin, *args], env=env, cwd=tmp) as proc:
            reqs = srv.wait_for_requests(min_count=2, timeout=6.0)
            stop_and_assert_clean(proc)

        for idx, r in enumerate(reqs, 1):
            require_valid_json(r, context=f"report #{idx}")
        req = reqs[-1]
        assert req.basic_user == "cli_g" and req.basic_pass == "cli_p"
        assert req.ssr_auth == "group"
        js = require_valid_json(req)
        assert js["gid"] == "cli_g"
        assert js["name"] == "cli_u"
        assert js["alias"] == "cli_a"
        assert js["weight"] == 99
        assert js["type"] == "cli_t"
        assert js["location"] == "sg"
        assert js["online4"] is True and js["online6"] is False


@register_test(
    "T1-FA2-04",
    tier=1,
    feature="FA2",
    name="Repeatable, comma-delimited, and SSR_IFACE network interface flags",
)
def test_t1_fa2_04_iface_flag_forms(cfg: E2EConfig) -> None:
    """Verify comma-delimited -i, repeatable -i, and SSR_IFACE env var parsing."""
    gen_bin = cfg.require_general()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa2_04_") as tmp:
        # (a) Comma-delimited -i lo,nonexistent0
        args_a = [
            "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
            "-i", "lo,nonexistent0", "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args_a], cwd=tmp) as proc:
            reqs_a = srv.wait_for_requests(min_count=2, timeout=12.0)
            stop_and_assert_clean(proc)
        js_a = require_valid_json(reqs_a[-1], context="(a) comma -i")
        assert js_a["network_in"] > 0 and js_a["network_out"] > 0, f"(a) lo traffic expected >0: {js_a}"

        # (b) Repeatable -i lo -i nonexistent0
        srv.clear_requests()
        args_b = [
            "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
            "-i", "lo", "-i", "nonexistent0", "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args_b], cwd=tmp) as proc:
            reqs_b = srv.wait_for_requests(min_count=2, timeout=12.0)
            stop_and_assert_clean(proc)
        js_b = require_valid_json(reqs_b[-1], context="(b) repeatable -i")
        assert js_b["network_in"] > 0 and js_b["network_out"] > 0, f"(b) lo traffic expected >0: {js_b}"

        # (c) SSR_IFACE=nonexistent0 -> zero traffic
        srv.clear_requests()
        env_c = dict(os.environ)
        env_c["SSR_IFACE"] = "nonexistent0"
        args_c = [
            "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
            "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args_c], env=env_c, cwd=tmp) as proc:
            reqs_c = srv.wait_for_requests(min_count=2, timeout=12.0)
            stop_and_assert_clean(proc)
        js_c = require_valid_json(reqs_c[-1], context="(c) SSR_IFACE")
        assert js_c["network_in"] == 0 and js_c["network_out"] == 0
        assert js_c["network_rx"] == 0 and js_c["network_tx"] == 0


@register_test(
    "T1-FA2-05",
    tier=1,
    feature="FA2",
    name="Router enhancement flags: -k, --sys-id-file, --mem-limit, --include-fs",
)
def test_t1_fa2_05_router_enhancement_flags(cfg: E2EConfig) -> None:
    """Verify -k, --sys-id-file, --mem-limit, and --include-fs +tmpfs work cleanly together."""
    rtr_bin = cfg.require_router()
    openssl_bin = cfg.require_openssl()
    with generate_cert_bundle(openssl_bin=openssl_bin) as certs:
        srv_ctx = certs.make_server_ssl_context(untrusted=True)
        with MockHTTPReportServer(ssl_context=srv_ctx) as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa2_05_") as tmp:
            sid_path = os.path.join(tmp, "custom_sid")
            args = [
                "-a", srv.report_url, "--json", "-g", "g1", "-p", "pp",
                "-k", "--sys-id-file", sid_path, "--mem-limit", "16MiB",
                "--include-fs", "+tmpfs", "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
            ]
            with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
                req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
                stop_and_assert_clean(proc)

            js = require_valid_json(req)
            assert HEX32_RE.match(js["name"]), f"Expected 32-hex sys_id, got {js['name']!r}"
            assert os.path.isfile(sid_path), "--sys-id-file was not created"
            with open(sid_path, "r", encoding="utf-8") as fh:
                assert fh.read().strip() == js["name"]
            fs_types = {d["file_system"] for d in js["disks"]}
            assert "tmpfs" in fs_types, f"Expected tmpfs in disks with --include-fs +tmpfs, got {fs_types}"


@register_test(
    "T1-FA2-06",
    tier=1,
    feature="FA2",
    name="Remaining upstream flags & all 5 --ip-source providers accepted cleanly",
)
def test_t1_fa2_06_remaining_upstream_flags_and_ip_sources(cfg: E2EConfig) -> None:
    """Verify -6, --vnstat-mr, --ipv4/6-addr, --cu/ct/cm, --tls-dir, --no-proxy, and all 5 --ip-source values."""
    gen_bin = cfg.require_general()
    with MockTCPTarget() as tcp_v4, MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa2_06_") as tmp:
        args = [
            "--ip-source", "internetdata.io", "-6", "--vnstat-mr", "15",
            "--ipv4-addr", tcp_v4.addr, "--ipv6-addr", "[::1]:1",
            "--cu", tcp_v4.addr, "--ct", tcp_v4.addr, "--cm", tcp_v4.addr,
            "--tls-dir", tmp, "--no-proxy", "127.0.0.1",
            "-a", srv.report_url, "--json", "--interval", "1", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)
        require_valid_json(req)

        # Verify all 5 documented GeoIP sources parse without config error
        for provider in ("ip-api.com", "ipapi.co", "myip.la", "internetdata.io", "ip.sb"):
            srv.clear_requests()
            p_args = [
                "-a", srv.report_url, "--json", "--ip-source", provider,
                "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
            ]
            with ManagedProcess([gen_bin, *p_args], cwd=tmp) as proc:
                r = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
                stop_and_assert_clean(proc)
            require_valid_json(r, context=f"provider {provider}")
