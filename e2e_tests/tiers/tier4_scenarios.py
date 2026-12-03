"""Tier 4 Real-World Application Scenarios (T4-01 .. T4-08 = 8 realistic multi-component workloads)."""

from __future__ import annotations

import os
import re
import tempfile
import time

from ..lib.busybox_shim import BusyBoxShim, ReadOnlyDir
from ..lib.config import (
    E2EConfig,
    detect_ipv6_loopback,
    discover_non_loopback_ip,
    format_host_port,
)
from ..lib.elf_audit import (
    ELFCLASS32,
    ELFDATA2LSB,
    EM_MIPS,
    MULTI_ARCH_SPECS,
    ArchSpec,
    assert_elf_matches_arch,
    audit_mips_zero_cop1,
    audit_shell_script,
    parse_elf,
    verify_sha256sums,
)
from ..lib.json_schema import validate_server_stats_entry, validate_sys_info_json
from ..lib.mock_servers import (
    MockHTTPForwardProxy,
    MockHTTPSReverseProxy,
    PortReservation,
    alloc_closed_port,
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
UNDERFLOW_SENTINELS = (4294967294, 4294967295)


def _local_ping_args(host: str, port: int) -> list[str]:
    tgt = format_host_port(host, port)
    return ["--cu", tgt, "--ct", tgt, "--cm", tgt]


@register_test(
    "T4-01",
    tier=4,
    feature="Scenario",
    name="MT7620 Router Edition Raw Binary under qemu-mipsel: HTTP Protobuf & HTTP JSON",
)
def test_t4_01_mt7620_router_raw_qemu_http(cfg: E2EConfig) -> None:
    """Run ROUTER_MIPSLE_BIN under no-FPU qemu-mipsel for both HTTP Protobuf and HTTP JSON against real stat_server."""
    rtr_mips = cfg.require_router_mipsle()
    srv_bin = cfg.require_stat_server()
    qemu_cfg = probe_qemu_config(cfg.require_qemu())

    hosts = [
        {"name": "mt7620_raw_pb", "password": "p_pb", "alias": "MT7620-PB", "location": "", "type": "", "notify": True},
        {"name": "mt7620_raw_json", "password": "p_json", "alias": "MT7620-JSON", "location": "", "type": "", "notify": True},
    ]

    with StatServerFixture(srv_bin, hosts=hosts, grpc_tls=0) as srv, tempfile.TemporaryDirectory(prefix="ssr_t4_01_") as tmp:
        # Phase A: HTTP Protobuf (host idx 0 -> base weight 10000 + 17 = 10017)
        args_a = [
            "-a", srv.http_report_url, "-u", "mt7620_raw_pb", "-p", "p_pb",
            "--interval", "1", "-o", "1", "-t", "openwrt-mt7620", "--location", "CN", "-w", "17",
            *_local_ping_args("127.0.0.1", srv.http_port),
        ]
        with ManagedProcess(build_client_cmd(rtr_mips, args_a, qemu_cfg), cwd=tmp) as pa:
            pub_a = srv.wait_for_host(
                lambda s: s.get("name") == "mt7620_raw_pb" and s.get("online4") is True and s.get("latest_ts", 0) > 0,
                timeout=25.0,
                interval=0.35,
            )
            time.sleep(1.5)
            validate_server_stats_entry(pub_a, admin=False)
            assert pub_a["alias"] == "MT7620-PB" and pub_a["weight"] == 10017
            assert pub_a["type"] == "openwrt-mt7620" and pub_a["location"] == "CN"
            assert pub_a["si"] is False and pub_a["memory_total"] > 0 and pub_a["hdd_total"] > 0
            assert 0 < pub_a["memory_used"] <= pub_a["memory_total"]
            assert 0 < pub_a["process_count"] <= pub_a["thread_count"] < 1_000_000
            assert isinstance(pub_a["uptime"], str) and pub_a["uptime"] not in ("", "00:00:00")

            adm_a = srv.wait_for_host(
                lambda s: s.get("name") == "mt7620_raw_pb" and s.get("sys_info") is not None,
                timeout=12.0,
                admin=True,
            )
            validate_sys_info_json(adm_a["sys_info"])
            assert "mips" in adm_a["sys_info"]["os_arch"].lower(), adm_a["sys_info"]
            detail_a = srv.get_detail_html()
            assert "mt7620_raw_pb" in detail_a and ("overlay" in detail_a or "ext4" in detail_a)
            stop_and_assert_clean(pa, qemu=True)

        # Phase B: HTTP JSON (host idx 1 -> base weight 9999 + 23 = 10022)
        args_b = [
            "-a", srv.http_report_url, "--json", "-u", "mt7620_raw_json", "-p", "p_json",
            "--interval", "1", "-o", "1", "-t", "openwrt-json", "--location", "JP", "-w", "23",
            *_local_ping_args("127.0.0.1", srv.http_port),
        ]
        with ManagedProcess(build_client_cmd(rtr_mips, args_b, qemu_cfg), cwd=tmp) as pb:
            pub_b = srv.wait_for_host(
                lambda s: s.get("name") == "mt7620_raw_json" and s.get("online4") is True and s.get("latest_ts", 0) > 0,
                timeout=25.0,
                interval=0.35,
            )
            time.sleep(1.5)
            validate_server_stats_entry(pub_b, admin=False)
            assert pub_b["alias"] == "MT7620-JSON" and pub_b["weight"] == 10022
            assert pub_b["type"] == "openwrt-json" and pub_b["location"] == "JP"
            assert pub_b["si"] is False and pub_b["memory_total"] > 0 and pub_b["hdd_total"] > 0

            adm_b = srv.wait_for_host(
                lambda s: s.get("name") == "mt7620_raw_json" and s.get("sys_info") is not None,
                timeout=12.0,
                admin=True,
            )
            validate_sys_info_json(adm_b["sys_info"])
            assert "mips" in adm_b["sys_info"]["os_arch"].lower()
            detail_b = srv.get_detail_html()
            assert "mt7620_raw_json" in detail_b and ("overlay" in detail_b or "ext4" in detail_b)
            stop_and_assert_clean(pb, qemu=True)


@register_test(
    "T4-02",
    tier=4,
    feature="Scenario",
    name="MT7620 Router Edition UPX Binary under qemu-mipsel: decompression & live Group reporting",
)
def test_t4_02_mt7620_router_upx_qemu(cfg: E2EConfig) -> None:
    """Verify ROUTER_MIPSLE_UPX_BIN shrinks Raw, decompresses on no-FPU MIPS32r2, and reports live."""
    rtr_upx = cfg.require_router_mipsle_upx()
    rtr_raw = cfg.require_router_mipsle()
    srv_bin = cfg.require_stat_server()
    qemu_cfg = probe_qemu_config(cfg.require_qemu())

    assert os.path.getsize(rtr_upx) < os.path.getsize(rtr_raw)
    assert_elf_matches_arch(
        parse_elf(rtr_upx),
        ArchSpec("mipsle-upx", ELFCLASS32, ELFDATA2LSB, EM_MIPS, is_upx=True, is_mips32_softfloat=True),
        label="ROUTER_MIPSLE_UPX_BIN",
    )

    groups = [{"gid": "mt7620_upx_grp", "password": "g_upx", "location": "", "type": "", "notify": True}]
    with StatServerFixture(srv_bin, hosts_group=groups) as srv, tempfile.TemporaryDirectory(prefix="ssr_t4_02_") as tmp:
        # Smoke --version under QEMU
        rv = run_cli(build_client_cmd(rtr_upx, ["--version"], qemu_cfg), cwd=tmp, timeout=25.0)
        rv.assert_no_panic(qemu=True)
        assert rv.returncode == 0 and "router" in rv.stdout.lower()

        sid_path = os.path.join(tmp, "upx.sysid")
        args = [
            "-a", srv.http_report_url, "-g", "mt7620_upx_grp", "-p", "g_upx",
            "--alias", "MT7620-UPX-Router", "--sys-id-file", sid_path,
            "--interval", "1", "-o", "1",
            *_local_ping_args("127.0.0.1", srv.http_port),
        ]
        with ManagedProcess(build_client_cmd(rtr_upx, args, qemu_cfg), cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("gid") == "mt7620_upx_grp"
                and s.get("alias") == "MT7620-UPX-Router"
                and s.get("online4") is True,
                timeout=30.0,
                interval=0.4,
            )
            validate_server_stats_entry(pub, admin=False)
            assert HEX32_RE.match(pub["name"])
            assert pub["memory_total"] > 0 and pub["hdd_total"] > 0 and pub["si"] is False
            assert os.path.isfile(sid_path)
            with open(sid_path, "r", encoding="utf-8") as fh:
                assert fh.read().strip() == pub["name"]

            adm = srv.wait_for_host(
                lambda s: s.get("alias") == "MT7620-UPX-Router" and s.get("sys_info") is not None,
                timeout=12.0,
                admin=True,
            )
            validate_sys_info_json(adm["sys_info"])
            assert "mips" in adm["sys_info"]["os_arch"].lower()
            stop_and_assert_clean(proc, qemu=True)


@register_test(
    "T4-03",
    tier=4,
    feature="Scenario",
    name="MT7620 Router Edition under qemu-mipsel: grpc:// (h2c + peer-IP fallback) & grpcs:// --mtls",
)
def test_t4_03_mt7620_router_qemu_grpc_and_mtls(cfg: E2EConfig) -> None:
    """Verify ROUTER_MIPSLE_BIN speaks both plaintext h2c gRPC and mTLS grpcs:// under no-FPU QEMU."""
    rtr_mips = cfg.require_router_mipsle()
    srv_bin = cfg.require_stat_server()
    qemu_cfg = probe_qemu_config(cfg.require_qemu())
    openssl_bin = cfg.require_openssl()
    closed_v4 = alloc_closed_port("127.0.0.1")
    closed_v6 = alloc_closed_port("::1") if detect_ipv6_loopback() else 1

    # Phase A: plaintext h2c grpc:// (with closed probes verifying peer-IP online4 fallback!)
    hosts_a = [{"name": "mt7620_grpc_plain", "password": "gp1", "alias": "MT7620-gRPC", "location": "cn", "type": "router", "notify": True}]
    with StatServerFixture(srv_bin, hosts=hosts_a, grpc_tls=0) as srv_a, tempfile.TemporaryDirectory(prefix="ssr_t4_03_a_") as tmp_a:
        args_a = [
            "-a", srv_a.grpc_url, "-u", "mt7620_grpc_plain", "-p", "gp1", "--interval", "1",
            "--ipv4-addr", f"127.0.0.1:{closed_v4}", "--ipv6-addr", f"[::1]:{closed_v6}",
            *_local_ping_args("127.0.0.1", srv_a.http_port),
        ]
        with ManagedProcess(build_client_cmd(rtr_mips, args_a, qemu_cfg), cwd=tmp_a) as pa:
            pub_a = srv_a.wait_for_host(
                lambda s: s.get("name") == "mt7620_grpc_plain" and s.get("online4") is True and s.get("latest_ts", 0) > 0,
                timeout=25.0,
                interval=0.35,
            )
            validate_server_stats_entry(pub_a, admin=False)
            assert pub_a["memory_total"] > 0 and pub_a["hdd_total"] > 0
            adm_a = srv_a.wait_for_host(
                lambda s: s.get("name") == "mt7620_grpc_plain" and s.get("sys_info") is not None,
                timeout=12.0,
                admin=True,
            )
            validate_sys_info_json(adm_a["sys_info"])
            assert "mips" in adm_a["sys_info"]["os_arch"].lower()
            stop_and_assert_clean(pa, qemu=True)

    # Phase B: grpcs:// --mtls (grpc_tls=2, RSA-2048 ephemeral PKI)
    groups_b = [{"gid": "mt7620_mtls_grp", "password": "gm2", "location": "", "type": "", "notify": True}]
    with (
        generate_cert_bundle(openssl_bin=openssl_bin) as certs,
        StatServerFixture(srv_bin, hosts_group=groups_b, grpc_tls=2, cert_bundle=certs) as srv_b,
        tempfile.TemporaryDirectory(prefix="ssr_t4_03_b_") as tmp_b,
    ):
        args_b = [
            "-a", srv_b.grpc_url, "-g", "mt7620_mtls_grp", "-p", "gm2",
            "--alias", "MT7620-gRPC-mTLS", "--mtls", "--tls-dir", certs.tls_dir,
            "--sys-id-file", os.path.join(tmp_b, "sid"), "--interval", "1", "-o", "1",
            *_local_ping_args("127.0.0.1", srv_b.http_port),
        ]
        with ManagedProcess(build_client_cmd(rtr_mips, args_b, qemu_cfg), cwd=tmp_b) as pb:
            pub_b = srv_b.wait_for_host(
                lambda s: s.get("gid") == "mt7620_mtls_grp"
                and s.get("alias") == "MT7620-gRPC-mTLS"
                and s.get("online4") is True,
                timeout=30.0,
                interval=0.4,
            )
            validate_server_stats_entry(pub_b, admin=False)
            assert pub_b["memory_total"] > 0 and pub_b["hdd_total"] > 0
            adm_b = srv_b.wait_for_host(
                lambda s: s.get("alias") == "MT7620-gRPC-mTLS" and s.get("sys_info") is not None,
                timeout=12.0,
                admin=True,
            )
            validate_sys_info_json(adm_b["sys_info"])
            assert "mips" in adm_b["sys_info"]["os_arch"].lower()
            stop_and_assert_clean(pb, qemu=True)


@register_test(
    "T4-04",
    tier=4,
    feature="Scenario",
    name="General Edition multi-node VPS fleet (amd64 + QEMU mipsle, Single & Group, weight ordering)",
)
def test_t4_04_general_edition_multi_node_vps_fleet(cfg: E2EConfig) -> None:
    """Run 4 concurrent General Edition nodes (amd64 + QEMU mipsle, Single + Group) against one stat_server."""
    gen_amd64 = cfg.require_general()
    gen_mips = cfg.require_general_mipsle()
    srv_bin = cfg.require_stat_server()
    qemu_cfg = probe_qemu_config(cfg.require_qemu())

    hosts = [
        {"name": "vps_amd64_single", "password": "s1", "alias": "VPS-AMD64-Cfg", "location": "US", "type": "kvm", "notify": True},
        {"name": "vps_mips_single", "password": "s2", "alias": "VPS-MIPS-Cfg", "location": "UK", "type": "mips", "notify": True},
    ]
    groups = [{"gid": "vps_grp", "password": "g1", "location": "DE", "type": "vps", "notify": True}]

    with StatServerFixture(srv_bin, hosts=hosts, hosts_group=groups) as srv, tempfile.TemporaryDirectory(prefix="ssr_t4_04_") as tmp:
        ping_args = _local_ping_args("127.0.0.1", srv.http_port)
        c1 = [gen_amd64, "-a", srv.http_report_url, "-u", "vps_amd64_single", "-p", "s1", "--alias", "IgnoredInSingle", "-w", "42", "-t", "kvm-go", "--location", "SG", "--interval", "1", "-o", "1", *ping_args]
        c2 = build_client_cmd(gen_mips, ["-a", srv.http_report_url, "-u", "vps_mips_single", "-p", "s2", "-w", "11", "-t", "mips-kvm", "--location", "FR", "--interval", "1", "-o", "1", *ping_args], qemu_cfg)
        c3 = [gen_amd64, "-a", srv.http_report_url, "--json", "-g", "vps_grp", "-p", "g1", "-u", "vps_amd64_grp", "--alias", "VPS-AMD64-Group", "-w", "15", "-t", "docker-vps", "--location", "NL", "--interval", "1", "-o", "1", *ping_args]
        c4 = build_client_cmd(gen_mips, ["-a", srv.http_report_url, "-g", "vps_grp", "-p", "g1", "--alias", "VPS-MIPSLE-Group", "-w", "30", "-t", "mips-vps", "--location", "JP", "--sys-id-file", os.path.join(tmp, "gen_mips.sysid"), "--interval", "1", "-o", "1", *ping_args], qemu_cfg)

        with (
            ManagedProcess(c1, cwd=tmp) as p1,
            ManagedProcess(c2, cwd=tmp) as p2,
            ManagedProcess(c3, cwd=tmp) as p3,
            ManagedProcess(c4, cwd=tmp) as p4,
        ):
            def _all_four_online(srvs: list[dict]) -> bool:
                online = [s for s in srvs if s.get("online4") is True and s.get("latest_ts", 0) > 0]
                aliases = {s.get("alias") for s in online}
                return {"VPS-AMD64-Cfg", "VPS-MIPS-Cfg", "VPS-AMD64-Group", "VPS-MIPSLE-Group"}.issubset(aliases)

            srvs = srv.wait_for_servers(_all_four_online, timeout=30.0, interval=0.4, desc="all 4 VPS fleet nodes online")
            by_alias = {s["alias"]: s for s in srvs}

            s1 = by_alias["VPS-AMD64-Cfg"]
            assert s1["name"] == "vps_amd64_single" and s1["weight"] == 10042 and s1["type"] == "kvm-go" and s1["location"] == "SG"
            s2 = by_alias["VPS-MIPS-Cfg"]
            assert s2["name"] == "vps_mips_single" and s2["weight"] == 10010 and s2["type"] == "mips-kvm" and s2["location"] == "FR"
            s3 = by_alias["VPS-AMD64-Group"]
            assert s3["gid"] == "vps_grp" and s3["name"] == "vps_amd64_grp" and s3["weight"] == 9915 and s3["location"] == "NL"
            s4 = by_alias["VPS-MIPSLE-Group"]
            assert s4["gid"] == "vps_grp" and HEX32_RE.match(s4["name"]) and s4["weight"] == 9930 and s4["location"] == "JP"

            weights = [s["weight"] for s in srvs if s["alias"] in by_alias]
            assert weights == sorted(weights, reverse=True), f"Expected descending weight sort order, got {weights}"

            # Verify admin sys_info architecture parity (amd64 vs mips)
            adm_srvs = srv.wait_for_servers(
                lambda lst: sum(1 for x in lst if x.get("sys_info") is not None) >= 4,
                timeout=12.0,
                admin=True,
                desc="sys_info for all 4 fleet nodes",
            )
            adm_by_alias = {s["alias"]: s for s in adm_srvs}
            for al in ("VPS-AMD64-Cfg", "VPS-AMD64-Group"):
                si = adm_by_alias[al]["sys_info"]
                validate_sys_info_json(si)
                assert any(tok in si["os_arch"].lower() for tok in ("x86_64", "amd64")), si
            for al in ("VPS-MIPS-Cfg", "VPS-MIPSLE-Group"):
                si = adm_by_alias[al]["sys_info"]
                validate_sys_info_json(si)
                assert "mips" in si["os_arch"].lower(), si

            stop_and_assert_clean(p1)
            stop_and_assert_clean(p2, qemu=True)
            stop_and_assert_clean(p3)
            stop_and_assert_clean(p4, qemu=True)


@register_test(
    "T4-05",
    tier=4,
    feature="Scenario",
    name="BusyBox/OpenWrt constrained router simulation (stripped PATH, 0555 CWD, restart sys_id, QEMU)",
)
def test_t4_05_busybox_openwrt_constrained_router(cfg: E2EConfig) -> None:
    """Simulate a hostile OpenWrt/BusyBox router for both ROUTER_BIN (restart test) and ROUTER_MIPSLE_BIN (QEMU)."""
    rtr_bin = cfg.require_router()
    rtr_mips = cfg.require_router_mipsle()
    srv_bin = cfg.require_stat_server()
    # Resolve absolute QEMU path BEFORE stripping PATH inside BusyBoxShim!
    qemu_cfg = probe_qemu_config(cfg.require_qemu())

    groups = [{"gid": "openwrt_sim", "password": "owrt_pass", "location": "", "type": "", "notify": True}]
    with (
        BusyBoxShim() as bb,
        ReadOnlyDir(prefix="ssr_t4_05_ro_") as ro_cwd,
        tempfile.TemporaryDirectory(prefix="ssr_t4_05_persist_") as persist_dir,
        StatServerFixture(srv_bin, hosts_group=groups) as srv,
    ):
        bb_env = bb.env_with_stripped_path({"HOME": ro_cwd})
        ping_args = _local_ping_args("127.0.0.1", srv.http_port)

        # Phase 1: ROUTER_BIN Run 1 -> restart -> Run 2 with same --sys-id-file (zero duplicate node!)
        amd64_sid = os.path.join(persist_dir, "amd64.sysid")
        args_r1 = [
            "-a", srv.http_report_url, "-g", "openwrt_sim", "-p", "owrt_pass",
            "--alias", "OpenWrt-Run1", "--sys-id-file", amd64_sid, "--mem-limit", "8MiB",
            "--interval", "1", "-o", "1", *ping_args,
        ]
        with ManagedProcess([rtr_bin, *args_r1], env=bb_env, cwd=ro_cwd) as p1:
            e1 = srv.wait_for_host(
                lambda s: s.get("gid") == "openwrt_sim" and s.get("alias") == "OpenWrt-Run1" and s.get("online4") is True,
                timeout=15.0,
            )
            validate_server_stats_entry(e1, admin=False)
            sys_id_1 = e1["name"]
            assert HEX32_RE.match(sys_id_1)
            with open(amd64_sid, "r", encoding="utf-8") as fh:
                assert fh.read().strip() == sys_id_1
            for cf in ("tcp_count", "udp_count", "process_count", "thread_count"):
                assert e1[cf] not in UNDERFLOW_SENTINELS and e1[cf] < 1_000_000
            assert 0 < e1["process_count"] <= e1["thread_count"]
            assert e1["hdd_total"] > 0 and e1["hdd_used"] <= e1["hdd_total"]
            detail = srv.get_detail_html()
            assert "OpenWrt-Run1" in detail and ("overlay" in detail or "ext4" in detail)
            stop_and_assert_clean(p1)

        args_r2 = [
            "-a", srv.http_report_url, "-g", "openwrt_sim", "-p", "owrt_pass",
            "--alias", "OpenWrt-Run2", "--sys-id-file", amd64_sid, "--mem-limit", "8MiB",
            "--interval", "1", "-o", "1", *ping_args,
        ]
        with ManagedProcess([rtr_bin, *args_r2], env=bb_env, cwd=ro_cwd) as p2:
            e2 = srv.wait_for_host(
                lambda s: s.get("gid") == "openwrt_sim" and s.get("alias") == "OpenWrt-Run2" and s.get("online4") is True,
                timeout=15.0,
            )
            assert e2["name"] == sys_id_1, f"Restart created new sys_id: {sys_id_1!r} -> {e2['name']!r}"
            grp_nodes = [s for s in srv.get_public_stats().get("servers", []) if s.get("gid") == "openwrt_sim"]
            assert len(grp_nodes) == 1, f"Expected exactly 1 node after restart, got {len(grp_nodes)}"
            stop_and_assert_clean(p2)

        # Phase 2: ROUTER_MIPSLE_BIN under QEMU in same hostile BusyBox + RO CWD environment
        mips_sid = os.path.join(persist_dir, "mips.sysid")
        args_m = [
            "-a", srv.http_report_url, "-g", "openwrt_sim", "-p", "owrt_pass",
            "--alias", "OpenWrt-MT7620", "--sys-id-file", mips_sid, "--mem-limit", "8MiB",
            "--interval", "1", "-o", "1", *ping_args,
        ]
        with ManagedProcess(build_client_cmd(rtr_mips, args_m, qemu_cfg), env=bb_env, cwd=ro_cwd) as pm:
            em = srv.wait_for_host(
                lambda s: s.get("gid") == "openwrt_sim" and s.get("alias") == "OpenWrt-MT7620" and s.get("online4") is True,
                timeout=25.0,
                interval=0.35,
            )
            validate_server_stats_entry(em, admin=False)
            assert em["hdd_total"] > 0
            with open(mips_sid, "r", encoding="utf-8") as fh:
                assert fh.read().strip() == em["name"]
            adm_m = srv.wait_for_host(
                lambda s: s.get("alias") == "OpenWrt-MT7620" and s.get("sys_info") is not None,
                timeout=12.0,
                admin=True,
            )
            assert "mips" in adm_m["sys_info"]["os_arch"].lower()
            stop_and_assert_clean(pm, qemu=True)

        assert bb.calls_log_contents().strip() == "", (
            f"BusyBox stubs ps/df were unexpectedly invoked:\n{bb.calls_log_contents()}"
        )


@register_test(
    "T4-06",
    tier=4,
    feature="Scenario",
    name="Boot-Before-WAN delayed server startup & unresolvable Ping DNS recovery (HTTP & gRPC)",
)
def test_t4_06_boot_before_wan_delayed_recovery(cfg: E2EConfig) -> None:
    """Verify Router Edition starts before server & WAN DNS exist and auto-recovers on both HTTP and gRPC."""
    rtr_bin = cfg.require_router()
    srv_bin = cfg.require_stat_server()

    # Phase A: HTTP recovery
    with PortReservation("127.0.0.1") as hp_res, PortReservation("127.0.0.1") as gp_res, tempfile.TemporaryDirectory(prefix="ssr_t4_06_a_") as tmp_a:
        hp, gp = hp_res.port, gp_res.port
        args_a = [
            "-a", f"http://127.0.0.1:{hp}/report", "-u", "boot_http", "-p", "bp1",
            "--interval", "1", "-o", "1",
            "--cu", "nonexistent-e2e.invalid:80",
            "--ct", "nonexistent-e2e.invalid:80",
            "--cm", "nonexistent-e2e.invalid:80",
        ]
        with ManagedProcess([rtr_bin, *args_a], cwd=tmp_a) as pa:
            for _ in range(7):
                time.sleep(0.5)
                assert pa.is_running(), f"HTTP client crashed before server started:\n{pa.combined_output}"
            hp_res.release()
            gp_res.release()
            hosts_a = [{"name": "boot_http", "password": "bp1", "alias": "BootHTTP", "location": "cn", "type": "router", "notify": True}]
            with StatServerFixture(srv_bin, hosts=hosts_a, http_port=hp, grpc_port=gp) as srv_a:
                pub_a = srv_a.wait_for_host(
                    lambda s: s.get("name") == "boot_http" and s.get("online4") is True and s.get("latest_ts", 0) > 0,
                    timeout=20.0,
                )
                validate_server_stats_entry(pub_a, admin=False)
                adm_a = srv_a.wait_for_host(
                    lambda s: s.get("name") == "boot_http" and s.get("sys_info") is not None,
                    timeout=10.0,
                    admin=True,
                )
                validate_sys_info_json(adm_a["sys_info"])
                assert pa.is_running()
                stop_and_assert_clean(pa)

    # Phase B: gRPC recovery
    with PortReservation("127.0.0.1") as hp2_res, PortReservation("127.0.0.1") as gp2_res, tempfile.TemporaryDirectory(prefix="ssr_t4_06_b_") as tmp_b:
        hp2, gp2 = hp2_res.port, gp2_res.port
        args_b = [
            "-a", f"grpc://127.0.0.1:{gp2}", "-u", "boot_grpc", "-p", "bp2",
            "--interval", "1", "-o", "1",
            "--cu", "nonexistent-e2e.invalid:80",
            "--ct", "nonexistent-e2e.invalid:80",
            "--cm", "nonexistent-e2e.invalid:80",
        ]
        with ManagedProcess([rtr_bin, *args_b], cwd=tmp_b) as pb:
            for _ in range(7):
                time.sleep(0.5)
                assert pb.is_running(), f"gRPC client crashed before server started:\n{pb.combined_output}"
            hp2_res.release()
            gp2_res.release()
            hosts_b = [{"name": "boot_grpc", "password": "bp2", "alias": "BootGRPC", "location": "cn", "type": "router", "notify": True}]
            with StatServerFixture(srv_bin, hosts=hosts_b, grpc_tls=0, http_port=hp2, grpc_port=gp2) as srv_b:
                pub_b = srv_b.wait_for_host(
                    lambda s: s.get("name") == "boot_grpc" and s.get("online4") is True and s.get("latest_ts", 0) > 0,
                    timeout=20.0,
                )
                validate_server_stats_entry(pub_b, admin=False)
                adm_b = srv_b.wait_for_host(
                    lambda s: s.get("name") == "boot_grpc" and s.get("sys_info") is not None,
                    timeout=10.0,
                    admin=True,
                )
                validate_sys_info_json(adm_b["sys_info"])
                assert pb.is_running()
                stop_and_assert_clean(pb)


@register_test(
    "T4-07",
    tier=4,
    feature="Scenario",
    name="HTTPS TLS Reverse Proxy + HTTP Forward/CONNECT Proxy in front of real stat_server",
)
def test_t4_07_https_reverse_proxy_and_forward_proxy_chain(cfg: E2EConfig) -> None:
    """Verify full TLS reject/ca-cert/insecure + HTTP proxy + HTTPS CONNECT + --no-proxy against real stat_server."""
    rtr_bin = cfg.require_router()
    srv_bin = cfg.require_stat_server()
    openssl_bin = cfg.require_openssl()
    target_host = discover_non_loopback_ip() or "127.0.0.2"

    hosts = [
        {"name": "t407_reject", "password": "p1", "alias": "Reject", "location": "cn", "type": "router", "notify": True},
        {"name": "t407_cacert", "password": "p2", "alias": "CACert", "location": "cn", "type": "router", "notify": True},
        {"name": "t407_insecure", "password": "p3", "alias": "Insecure", "location": "cn", "type": "router", "notify": True},
        {"name": "t407_proxy", "password": "p4", "alias": "Proxy", "location": "cn", "type": "router", "notify": True},
        {"name": "t407_connect", "password": "p5", "alias": "Connect", "location": "cn", "type": "router", "notify": True},
        {"name": "t407_noproxy", "password": "p6", "alias": "NoProxy", "location": "cn", "type": "router", "notify": True},
    ]

    with (
        generate_cert_bundle(extra_ips=(target_host,), openssl_bin=openssl_bin) as certs,
        StatServerFixture(srv_bin, hosts=hosts, http_bind_host=target_host) as srv,
        MockHTTPSReverseProxy(target_host, srv.http_port, certs.make_server_ssl_context(), host=target_host) as tls_rev,
        MockHTTPForwardProxy(host="127.0.0.1") as http_px,
        tempfile.TemporaryDirectory(prefix="ssr_t4_07_") as tmp,
    ):
        ping_args = _local_ping_args(target_host, srv.http_port)

        # (a) Self-signed HTTPS rejected without --ca-cert or -k
        with ManagedProcess([rtr_bin, "-a", tls_rev.report_url, "-u", "t407_reject", "-p", "p1", "--interval", "1", "-o", "1", "--disable-extra", *ping_args], cwd=tmp) as pa:
            time.sleep(3.5)
            assert pa.is_running()
            assert tls_rev.forwarded_count == 0, "Untrusted HTTPS cert was not rejected!"
            h_rej = srv.find_host(name="t407_reject")
            assert h_rej is None or h_rej.get("latest_ts", 0) == 0
            stop_and_assert_clean(pa)

        # (b) Succeeds with --ca-cert
        with ManagedProcess([rtr_bin, "-a", tls_rev.report_url, "--ca-cert", certs.ca_cert, "-u", "t407_cacert", "-p", "p2", "--interval", "1", "-o", "1", "--disable-extra", *ping_args], cwd=tmp) as pb:
            srv.wait_for_host(lambda s: s.get("name") == "t407_cacert" and s.get("online4") is True, timeout=15.0)
            assert tls_rev.forwarded_count >= 1
            stop_and_assert_clean(pb)

        # (c) Succeeds with -k / --insecure
        c0 = tls_rev.forwarded_count
        with ManagedProcess([rtr_bin, "-a", tls_rev.report_url, "-k", "-u", "t407_insecure", "-p", "p3", "--interval", "1", "-o", "1", "--disable-extra", *ping_args], cwd=tmp) as pc:
            srv.wait_for_host(lambda s: s.get("name") == "t407_insecure" and s.get("online4") is True, timeout=15.0)
            assert tls_rev.forwarded_count > c0
            stop_and_assert_clean(pc)

        # (d1) --proxy carries plain HTTP traffic to non-loopback target_host
        p0 = http_px.total_requests
        h0 = http_px.forward_count
        with ManagedProcess([rtr_bin, "-a", srv.http_report_url, "--proxy", http_px.proxy_url, "-u", "t407_proxy", "-p", "p4", "--interval", "1", "-o", "1", "--disable-extra", *ping_args], cwd=tmp) as pd1:
            srv.wait_for_host(lambda s: s.get("name") == "t407_proxy" and s.get("online4") is True, timeout=15.0)
            stop_and_assert_clean(pd1)
        assert http_px.total_requests > p0, f"Expected HTTP proxy traffic for {target_host}"
        with http_px._lock:
            d1_reqs = list(http_px.http_requests[h0:])
        assert any(m == "POST" and p == srv.http_report_url for m, p, _ in d1_reqs), (
            f"Expected POST {srv.http_report_url} via HTTP proxy, got {d1_reqs!r}"
        )

        # (d2) --proxy carries HTTPS CONNECT tunnel to TLS reverse proxy
        conn0 = http_px.connect_count
        t0 = conn0
        with ManagedProcess([rtr_bin, "-a", tls_rev.report_url, "--ca-cert", certs.ca_cert, "--proxy", http_px.proxy_url, "-u", "t407_connect", "-p", "p5", "--interval", "1", "-o", "1", "--disable-extra", *ping_args], cwd=tmp) as pd2:
            srv.wait_for_host(lambda s: s.get("name") == "t407_connect" and s.get("online4") is True, timeout=15.0)
            stop_and_assert_clean(pd2)
        assert http_px.connect_count > conn0, "Expected HTTPS CONNECT tunnel through HTTP proxy"
        with http_px._lock:
            d2_tunnels = list(http_px.connect_tunnels[t0:])
        assert (target_host, tls_rev.port) in d2_tunnels, (
            f"Expected CONNECT tunnel to {(target_host, tls_rev.port)!r}, got {d2_tunnels!r}"
        )

        # (e) --no-proxy <target_host> bypasses proxy completely
        p1 = http_px.total_requests
        with ManagedProcess([rtr_bin, "-a", srv.http_report_url, "--proxy", http_px.proxy_url, "--no-proxy", target_host, "-u", "t407_noproxy", "-p", "p6", "--interval", "1", "-o", "1", "--disable-extra", *ping_args], cwd=tmp) as pe:
            srv.wait_for_host(lambda s: s.get("name") == "t407_noproxy" and s.get("online4") is True, timeout=15.0)
            stop_and_assert_clean(pe)
        assert http_px.total_requests == p1, (
            f"--no-proxy {target_host} did not bypass proxy (delta={http_px.total_requests - p1})"
        )


@register_test(
    "T4-08",
    tier=4,
    feature="Scenario",
    name="Full 20-Binary Multi-Arch Static ELF Matrix + Zero-COP1 Audit + Router Scripts & Checksums",
)
def test_t4_08_full_multi_arch_matrix_cop1_and_scripts(cfg: E2EConfig) -> None:
    """Comprehensive deliverable audit: 20 static ELFs, zero-COP1 MT7620 disasm, SHA256SUMS, and router scripts."""
    dist_dir = cfg.require_dist_dir()
    scripts_dir = cfg.require_scripts_dir()
    objdump_bin = cfg.require_objdump()
    sh_bin = cfg.require_sh()

    # 1. Audit all 20 binaries (2 editions x 10 arch specs)
    raw_sizes: dict[str, int] = {}
    upx_sizes: dict[str, int] = {}
    expected_files: list[str] = []
    for edition in ("router", "general"):
        for spec in MULTI_ARCH_SPECS:
            fname = f"stat_client-{edition}-{spec.suffix}"
            expected_files.append(fname)
            path = cfg.require_binary(os.path.join(dist_dir, fname), fname)
            info = parse_elf(path)
            assert_elf_matches_arch(info, spec, label=fname)
            if spec.suffix == "linux-mipsle-softfloat":
                raw_sizes[edition] = info.size_bytes
                # Full disassembly zero-COP1 check on both raw MT7620 binaries
                audit = audit_mips_zero_cop1(path, objdump_bin, min_instructions=1000)
                assert audit.total_instructions >= 1000 and len(audit.violations) == 0
            elif spec.suffix == "linux-mipsle-softfloat-upx":
                upx_sizes[edition] = info.size_bytes

        assert upx_sizes[edition] < raw_sizes[edition], (
            f"{edition}: UPX size ({upx_sizes[edition]}) not smaller than Raw ({raw_sizes[edition]})"
        )

    # 2. Verify SHA256SUMS.txt covers all 20 audited binaries
    assert len(expected_files) == 20
    verify_sha256sums(dist_dir, required_files=expected_files)

    # 3. Verify OpenWrt procd & Padavan startup scripts (+ optional helper scripts if present)
    audit_shell_script(
        os.path.join(scripts_dir, "openwrt", "stat_client.init"),
        sh_bin=sh_bin,
        require_posix_no_crlf=True,
        required_shebang_prefix="#!/bin/sh /etc/rc.common",
        required_markers=(
            "USE_PROCD=1",
            "start_service",
            "procd_open_instance",
            "procd_set_param",
            "procd_close_instance",
        ),
    )
    audit_shell_script(
        os.path.join(scripts_dir, "padavan", "start_stat_client.sh"),
        sh_bin=sh_bin,
        require_posix_no_crlf=True,
        required_shebang_prefix="#!/bin/sh",
        required_markers=("stat_client",),
    )

    for helper in ("check_mips_softfloat.sh", "benchmark_compare.sh"):
        helper_path = os.path.join(scripts_dir, helper)
        if os.path.isfile(helper_path):
            with open(helper_path, "r", encoding="utf-8") as fh:
                first_line = fh.readline()
            checker = "bash" if "bash" in first_line.lower() else sh_bin
            audit_shell_script(helper_path, sh_bin=checker, require_posix_no_crlf=False)
