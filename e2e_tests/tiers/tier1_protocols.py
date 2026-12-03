"""Tier 1 Feature Coverage tests for FA3 (HTTP Protobuf), FA4 (HTTP JSON), FA5 (gRPC), FA6 (Auth & sys_id)."""

from __future__ import annotations

import os
import re
import socket
import tempfile
import time

from ..lib.config import E2EConfig
from ..lib.json_schema import validate_server_stats_entry, validate_sys_info_json
from ..lib.mock_h2_grpc import MockH2GRPCServer
from ..lib.mock_servers import MockHTTPReportServer, require_valid_json, require_valid_proto
from ..lib.process import ManagedProcess, stop_and_assert_clean
from ..lib.registry import register_test
from ..lib.stat_server import StatServerFixture
from ..lib.tls_certs import generate_cert_bundle

HEX32_RE = re.compile(r"^[0-9a-f]{32}$")


# ---------------------------------------------------------------------------
# FA3 — HTTP Protobuf (application/octet-stream) Wire Protocol (T1-FA3-01 .. T1-FA3-06)
# ---------------------------------------------------------------------------


@register_test(
    "T1-FA3-01",
    tier=1,
    feature="FA3",
    name="HTTP Protobuf default transport headers, Basic Auth, uncompressed wire decode",
)
def test_t1_fa3_01_http_proto_default(cfg: E2EConfig) -> None:
    """Verify default HTTP reporting sends uncompressed application/octet-stream Proto3 StatRequest."""
    gen_bin = cfg.require_general()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa3_01_") as tmp:
        args = ["-a", srv.report_url, "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "-o", "1"]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)

        assert req.method == "POST" and req.path == "/report"
        assert req.content_type.lower().startswith("application/octet-stream"), req.content_type
        assert req.content_encoding.strip().lower() in ("", "identity"), req.content_encoding
        assert req.basic_user == "h1" and req.basic_pass == "p1"
        assert req.ssr_auth == "single"
        require_valid_proto(req)
        assert len(req.body) > 0


@register_test(
    "T1-FA3-02",
    tier=1,
    feature="FA3",
    name="HTTP Protobuf wire tag audit (tags 1..46 skipping tag 5) and nested messages",
)
def test_t1_fa3_02_http_proto_wire_tags(cfg: E2EConfig) -> None:
    """Verify all wire tags stay within 1..46 (strictly skipping tag 5) with populated SysInfo & Disks."""
    gen_bin = cfg.require_general()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa3_02_") as tmp:
        args = [
            "-a", srv.report_url, "-u", "h1", "-p", "p1",
            "-w", "55", "-t", "kvm", "--location", "cn", "-o", "3",
            "--include-fs", "+tmpfs", "--interval", "1", "--disable-ping",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)

        pb = require_valid_proto(req)
        assert 5 not in req.proto_tags, "Forbidden tag 5 found on wire!"
        assert all(1 <= t <= 46 for t in req.proto_tags), f"Illegal tags: {req.proto_tags}"
        assert pb["name"] == "h1"
        assert pb["weight"] == 55
        assert pb["type"] == "kvm"
        assert pb["location"] == "cn"
        assert pb["online4"] is True and pb["online6"] is True
        assert pb["si"] is False
        assert pb["uptime"] > 0 and pb["memory_total"] > 0
        assert pb["notify"] is True
        assert 37 in req.proto_tags and pb["sys_info"] is not None
        assert pb["sys_info"]["cpu_num"] >= 1
        assert pb["sys_info"]["host_name"] == socket.gethostname()
        assert 46 in req.proto_tags and len(pb["disks"]) >= 1
        assert any(d["total"] > 0 for d in pb["disks"])


@register_test(
    "T1-FA3-03",
    tier=1,
    feature="FA3",
    name="HTTP Protobuf group auth headers and group wire fields on Router Edition",
)
def test_t1_fa3_03_http_proto_group_router(cfg: E2EConfig) -> None:
    """Verify Router Edition sends group Basic Auth, ssr-auth: group, gid, alias, and 32-hex name."""
    rtr_bin = cfg.require_router()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa3_03_") as tmp:
        sid = os.path.join(tmp, "sid")
        args = [
            "-a", srv.report_url, "-g", "g1", "-p", "pp", "--alias", "router-pb",
            "--sys-id-file", sid, "--interval", "1", "--disable-ping", "-o", "1",
        ]
        with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
            req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)

        pb = require_valid_proto(req)
        assert req.basic_user == "g1" and req.basic_pass == "pp"
        assert req.ssr_auth == "group"
        assert pb["gid"] == "g1"
        assert pb["alias"] == "router-pb"
        assert HEX32_RE.match(pb["name"]), f"Expected 32-hex sys_id, got {pb['name']!r}"


@register_test(
    "T1-FA3-04",
    tier=1,
    feature="FA3",
    name="HTTP Protobuf single-host ingestion on real stat_server (/json + JWT /admin + /detail)",
)
def test_t1_fa3_04_http_proto_real_stat_server_single(cfg: E2EConfig) -> None:
    """Verify real stat_server ingests HTTP Protobuf single-host report across all 3 server endpoints."""
    gen_bin = cfg.require_general()
    srv_bin = cfg.require_stat_server()
    hosts = [{"name": "h1", "password": "p1", "alias": "single-h1", "location": "cn", "type": "kvm", "notify": True}]
    with StatServerFixture(srv_bin, hosts=hosts) as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa3_04_") as tmp:
        args = ["-a", srv.http_report_url, "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "-o", "1"]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("name") == "h1" and s.get("online4") is True and s.get("latest_ts", 0) > 0,
                timeout=15.0,
                desc="h1 online in /json/stats.json",
            )
            validate_server_stats_entry(pub, admin=False)
            assert pub["alias"] == "single-h1"
            assert pub["memory_total"] > 0
            assert isinstance(pub["uptime"], str) and len(pub["uptime"]) > 0
            assert abs(time.time() - pub["latest_ts"]) <= 30

            adm = srv.wait_for_host(
                lambda s: s.get("name") == "h1" and s.get("sys_info") is not None,
                timeout=10.0,
                admin=True,
                desc="h1 sys_info in /api/admin/stats.json",
            )
            validate_server_stats_entry(adm, admin=True)
            assert adm["sys_info"]["host_name"] == socket.gethostname()

            detail = srv.get_detail_html()
            assert "h1" in detail and adm["sys_info"]["host_name"] in detail
            stop_and_assert_clean(proc)


@register_test(
    "T1-FA3-05",
    tier=1,
    feature="FA3",
    name="HTTP Protobuf dynamic group registration on real stat_server (Router Edition)",
)
def test_t1_fa3_05_http_proto_real_stat_server_group(cfg: E2EConfig) -> None:
    """Verify Router Edition registers dynamically via HTTP Protobuf group mode on real stat_server."""
    rtr_bin = cfg.require_router()
    srv_bin = cfg.require_stat_server()
    groups = [{"gid": "g1", "password": "pp", "location": "", "type": "", "notify": True}]
    with StatServerFixture(srv_bin, hosts_group=groups) as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa3_05_") as tmp:
        args = [
            "-a", srv.http_report_url, "-g", "g1", "-p", "pp",
            "--alias", "mt7620-pb", "--location", "cn", "-t", "openwrt", "-w", "25",
            "--sys-id-file", os.path.join(tmp, "sid"), "--interval", "1", "--disable-ping", "-o", "1",
        ]
        with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("gid") == "g1" and s.get("alias") == "mt7620-pb" and s.get("online4") is True,
                timeout=15.0,
                desc="mt7620-pb group node in /json/stats.json",
            )
            validate_server_stats_entry(pub, admin=False)
            assert pub["location"] == "cn"
            assert pub["type"] == "openwrt"
            assert pub["weight"] == 9925, f"Expected base 9900 + 25 = 9925, got {pub['weight']}"
            adm = srv.wait_for_host(
                lambda s: s.get("alias") == "mt7620-pb" and s.get("sys_info") is not None,
                timeout=10.0,
                admin=True,
                desc="mt7620-pb sys_info in /api/admin/stats.json",
            )
            validate_server_stats_entry(adm, admin=True)
            detail = srv.get_detail_html()
            assert "mt7620-pb" in detail
            stop_and_assert_clean(proc)


@register_test(
    "T1-FA3-06",
    tier=1,
    feature="FA3",
    name="HTTP Protobuf multi-report cadence, monotonic uptime, and persistent sys_info",
)
def test_t1_fa3_06_http_proto_cadence(cfg: E2EConfig) -> None:
    """Verify 3 consecutive Protobuf reports decode cleanly with monotonic uptime and tag 37 on all 3."""
    gen_bin = cfg.require_general()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa3_06_") as tmp:
        args = ["-a", srv.report_url, "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "-o", "1"]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            reqs = srv.wait_for_requests(min_count=3, timeout=12.0)
            stop_and_assert_clean(proc)

        pbs = []
        for i in range(3):
            pbs.append(require_valid_proto(reqs[i], context=f"report #{i + 1}"))
            assert 37 in reqs[i].proto_tags, f"sys_info (tag 37) missing on report #{i + 1}"
        u0, u1, u2 = (pbs[i]["uptime"] for i in range(3))
        assert u0 <= u1 <= u2, f"Non-monotonic uptime across reports: {(u0, u1, u2)}"
        dt01 = reqs[1].timestamp - reqs[0].timestamp
        dt12 = reqs[2].timestamp - reqs[1].timestamp
        assert 0.4 <= dt01 <= 3.5 and 0.4 <= dt12 <= 3.5, f"Unexpected report intervals: {dt01:.2f}s, {dt12:.2f}s"


# ---------------------------------------------------------------------------
# FA4 — HTTP JSON (application/json) Strict Schema (T1-FA4-01 .. T1-FA4-06)
# ---------------------------------------------------------------------------


@register_test(
    "T1-FA4-01",
    tier=1,
    feature="FA4",
    name="HTTP JSON strict all-fields HostStat schema, si=false, and non-null disks array",
)
def test_t1_fa4_01_http_json_strict_hoststat(cfg: E2EConfig) -> None:
    """Verify --json emits uncompressed application/json with all required HostStat fields & exact types."""
    gen_bin = cfg.require_general()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa4_01_") as tmp:
        args = ["-a", srv.report_url, "--json", "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "-o", "1"]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)

        assert req.content_type.lower().startswith("application/json"), req.content_type
        assert req.content_encoding.strip().lower() in ("", "identity"), req.content_encoding
        assert req.basic_user == "h1" and req.basic_pass == "p1"
        assert req.ssr_auth == "single"
        js = require_valid_json(req)
        assert js["si"] is False
        assert isinstance(js["disks"], list)
        assert js["online4"] is True and js["online6"] is False


@register_test(
    "T1-FA4-02",
    tier=1,
    feature="FA4",
    name="HTTP JSON strict 11-field SysInfo and exact 'cpu_vender_id' spelling",
)
def test_t1_fa4_02_http_json_sysinfo_spelling(cfg: E2EConfig) -> None:
    """Verify sys_info JSON emits all 11 fields with exact 'cpu_vender_id' (rejecting 'cpu_vendor_id')."""
    gen_bin = cfg.require_general()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa4_02_") as tmp:
        args = ["-a", srv.report_url, "--json", "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "-o", "1"]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)

        si = require_valid_json(req).get("sys_info")
        assert isinstance(si, dict), f"Expected non-null sys_info dict, got {si!r}"
        validate_sys_info_json(si)
        assert "cpu_vender_id" in si and "cpu_vendor_id" not in si
        assert si["cpu_num"] >= 1
        assert si["host_name"] == socket.gethostname()


@register_test(
    "T1-FA4-03",
    tier=1,
    feature="FA4",
    name="HTTP JSON strict 6-field DiskInfo entries",
)
def test_t1_fa4_03_http_json_disks_schema(cfg: E2EConfig) -> None:
    """Verify disks[] is non-empty with --include-fs +tmpfs and every entry has all 6 strict fields."""
    gen_bin = cfg.require_general()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa4_03_") as tmp:
        args = [
            "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
            "--include-fs", "+tmpfs", "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)

        disks = require_valid_json(req)["disks"]
        assert isinstance(disks, list) and len(disks) >= 1, f"Expected >=1 disk entry, got {disks}"
        for d in disks:
            assert d["total"] >= d["used"], f"Disk used > total: {d}"


@register_test(
    "T1-FA4-04",
    tier=1,
    feature="FA4",
    name="HTTP JSON single-host ingestion on real stat_server (/json + JWT /admin + /detail)",
)
def test_t1_fa4_04_http_json_real_stat_server_single(cfg: E2EConfig) -> None:
    """Verify real stat_server accepts strict JSON single-host reports and exposes disks on /detail."""
    gen_bin = cfg.require_general()
    srv_bin = cfg.require_stat_server()
    with StatServerFixture(srv_bin) as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa4_04_") as tmp:
        args = [
            "-a", srv.http_report_url, "--json", "-u", "h1", "-p", "p1",
            "--include-fs", "+tmpfs", "--interval", "1", "--disable-ping", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("name") == "h1" and s.get("online4") is True and s.get("latest_ts", 0) > 0,
                timeout=15.0,
            )
            validate_server_stats_entry(pub, admin=False)
            assert pub["si"] is False and pub["memory_total"] > 0 and pub["uptime"] != ""
            adm = srv.wait_for_host(
                lambda s: s.get("name") == "h1" and s.get("sys_info") is not None,
                timeout=10.0,
                admin=True,
            )
            validate_server_stats_entry(adm, admin=True)
            detail = srv.get_detail_html()
            assert "h1" in detail and "tmpfs" in detail
            stop_and_assert_clean(proc)


@register_test(
    "T1-FA4-05",
    tier=1,
    feature="FA4",
    name="HTTP JSON dynamic group registration with metadata and --disable-notify on real stat_server",
)
def test_t1_fa4_05_http_json_real_stat_server_group(cfg: E2EConfig) -> None:
    """Verify Router Edition HTTP JSON group report with alias/location/type/weight/--disable-notify."""
    rtr_bin = cfg.require_router()
    srv_bin = cfg.require_stat_server()
    groups = [{"gid": "g1", "password": "pp", "location": "", "type": "", "notify": True}]
    with StatServerFixture(srv_bin, hosts_group=groups) as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa4_05_") as tmp:
        args = [
            "-a", srv.http_report_url, "--json", "-g", "g1", "-p", "pp",
            "--alias", "router-json", "--location", "us", "-t", "router", "-w", "33",
            "--disable-notify", "--sys-id-file", os.path.join(tmp, "sid"),
            "--interval", "1", "--disable-ping", "-o", "1",
        ]
        with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("gid") == "g1" and s.get("alias") == "router-json" and s.get("online4") is True,
                timeout=15.0,
            )
            validate_server_stats_entry(pub, admin=False)
            assert pub["location"] == "us"
            assert pub["type"] == "router"
            assert pub["notify"] is False
            assert pub["weight"] == 9933
            adm = srv.wait_for_host(
                lambda s: s.get("alias") == "router-json" and s.get("sys_info") is not None,
                timeout=10.0,
                admin=True,
            )
            validate_server_stats_entry(adm, admin=True)
            stop_and_assert_clean(proc)


@register_test(
    "T1-FA4-06",
    tier=1,
    feature="FA4",
    name="HTTP JSON --disable-extra omits sys_info/ip_info cleanly on mock and real stat_server",
)
def test_t1_fa4_06_http_json_disable_extra(cfg: E2EConfig) -> None:
    """Verify --json --disable-extra leaves sys_info/ip_info absent/null while real stat_server stays online."""
    gen_bin = cfg.require_general()
    srv_bin = cfg.require_stat_server()

    with MockHTTPReportServer() as mock_srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa4_06_m_") as tmp:
        args = [
            "-a", mock_srv.report_url, "--json", "-u", "h1", "-p", "p1",
            "--disable-extra", "--interval", "1", "--disable-ping", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            req = mock_srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)
        js = require_valid_json(req)
        assert js.get("sys_info") is None and js.get("ip_info") is None

    with StatServerFixture(srv_bin) as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa4_06_s_") as tmp:
        args = [
            "-a", srv.http_report_url, "--json", "-u", "h1", "-p", "p1",
            "--disable-extra", "--interval", "1", "--disable-ping", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("name") == "h1" and s.get("online4") is True and s.get("latest_ts", 0) > 0,
                timeout=15.0,
            )
            validate_server_stats_entry(pub, admin=False)
            adm = srv.find_host(name="h1", admin=True)
            assert adm is not None and adm.get("sys_info") is None and adm.get("ip_info") is None
            stop_and_assert_clean(proc)


# ---------------------------------------------------------------------------
# FA5 — gRPC Unary Protocol (T1-FA5-01 .. T1-FA5-06)
# ---------------------------------------------------------------------------


@register_test(
    "T1-FA5-01",
    tier=1,
    feature="FA5",
    name="gRPC plaintext h2c (grpc://) single-host on real stat_server",
)
def test_t1_fa5_01_grpc_plain_single(cfg: E2EConfig) -> None:
    """Verify General Edition reports over plaintext HTTP/2 gRPC to real stat_server."""
    gen_bin = cfg.require_general()
    srv_bin = cfg.require_stat_server()
    with StatServerFixture(srv_bin, grpc_tls=0) as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa5_01_") as tmp:
        args = ["-a", srv.grpc_url, "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "-o", "1"]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("name") == "h1" and s.get("online4") is True and s.get("latest_ts", 0) > 0,
                timeout=15.0,
            )
            validate_server_stats_entry(pub, admin=False)
            assert pub["memory_total"] > 0 and pub["uptime"] != ""
            adm = srv.wait_for_host(
                lambda s: s.get("name") == "h1" and s.get("sys_info") is not None,
                timeout=10.0,
                admin=True,
            )
            validate_server_stats_entry(adm, admin=True)
            assert "h1" in srv.get_detail_html()
            stop_and_assert_clean(proc)


@register_test(
    "T1-FA5-02",
    tier=1,
    feature="FA5",
    name="gRPC plaintext h2c (grpc://) dynamic group registration on real stat_server",
)
def test_t1_fa5_02_grpc_plain_group(cfg: E2EConfig) -> None:
    """Verify Router Edition registers dynamic group node via plaintext gRPC on real stat_server."""
    rtr_bin = cfg.require_router()
    srv_bin = cfg.require_stat_server()
    groups = [{"gid": "g1", "password": "pp", "location": "", "type": "", "notify": True}]
    with StatServerFixture(srv_bin, hosts_group=groups, grpc_tls=0) as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa5_02_") as tmp:
        args = [
            "-a", srv.grpc_url, "-g", "g1", "-p", "pp",
            "--alias", "router-grpc", "--location", "jp", "-t", "openwrt", "-w", "15",
            "--sys-id-file", os.path.join(tmp, "sid"), "--interval", "1", "--disable-ping", "-o", "1",
        ]
        with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("gid") == "g1" and s.get("alias") == "router-grpc" and s.get("online4") is True,
                timeout=15.0,
            )
            validate_server_stats_entry(pub, admin=False)
            assert pub["location"] == "jp" and pub["type"] == "openwrt" and pub["weight"] == 9915
            adm = srv.wait_for_host(
                lambda s: s.get("alias") == "router-grpc" and s.get("sys_info") is not None,
                timeout=10.0,
                admin=True,
            )
            validate_server_stats_entry(adm, admin=True)
            stop_and_assert_clean(proc)


@register_test(
    "T1-FA5-03",
    tier=1,
    feature="FA5",
    name="gRPC wire metadata audit: :path, content-type, te, authorization u@_@p, 5-byte LPM",
)
def test_t1_fa5_03_grpc_wire_metadata_audit(cfg: E2EConfig) -> None:
    """Verify exact HTTP/2 gRPC headers and uncompressed 5-byte LPM framing for single & group modes."""
    gen_bin = cfg.require_general()
    with MockH2GRPCServer() as h2srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa5_03_") as tmp:
        # (a) Single mode
        args_s = ["-a", h2srv.grpc_url, "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "-o", "1"]
        with ManagedProcess([gen_bin, *args_s], cwd=tmp) as proc:
            req_s = h2srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)

        assert req_s.method == "POST"
        assert req_s.path == "/server_status.ServerStatus/Report"
        assert req_s.content_type.lower().startswith("application/grpc"), req_s.content_type
        assert req_s.te.lower() == "trailers", req_s.te
        assert req_s.authorization == "h1@_@p1", req_s.authorization
        assert req_s.ssr_auth == "single", req_s.ssr_auth
        assert req_s.raw_frame[0] == 0, "Expected uncompressed gRPC LPM flag 0x00"
        assert req_s.validation_error is None, req_s.validation_error
        assert req_s.decoded_proto is not None
        assert 5 not in req_s.proto_tags and req_s.decoded_proto["name"] == "h1"

        # (b) Group mode
        h2srv.clear_requests()
        args_g = [
            "-a", h2srv.grpc_url, "-g", "g1", "-p", "pp", "--alias", "ga",
            "--interval", "1", "--disable-ping", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args_g], cwd=tmp) as proc:
            req_g = h2srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)

        assert req_g.authorization == "g1@_@pp", req_g.authorization
        assert req_g.ssr_auth == "group", req_g.ssr_auth
        assert req_g.validation_error is None, req_g.validation_error
        assert req_g.decoded_proto is not None
        assert req_g.decoded_proto["gid"] == "g1" and req_g.decoded_proto["alias"] == "ga"


@register_test(
    "T1-FA5-04",
    tier=1,
    feature="FA5",
    name="gRPC over TLS (grpcs://) verified with custom --ca-cert on real stat_server",
)
def test_t1_fa5_04_grpcs_tls_cacert(cfg: E2EConfig) -> None:
    """Verify grpcs:// with --ca-cert connects over TLS ALPN h2 to real stat_server (grpc_tls=1)."""
    gen_bin = cfg.require_general()
    srv_bin = cfg.require_stat_server()
    openssl_bin = cfg.require_openssl()
    with generate_cert_bundle(openssl_bin=openssl_bin) as certs:
        with StatServerFixture(srv_bin, grpc_tls=1, cert_bundle=certs) as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa5_04_") as tmp:
            url = f"grpcs://localhost:{srv.grpc_port}"
            args = [
                "-a", url, "--ca-cert", certs.ca_cert,
                "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "-o", "1",
            ]
            with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
                pub = srv.wait_for_host(
                    lambda s: s.get("name") == "h1" and s.get("online4") is True and s.get("latest_ts", 0) > 0,
                    timeout=15.0,
                )
                validate_server_stats_entry(pub, admin=False)
                adm = srv.wait_for_host(
                    lambda s: s.get("name") == "h1" and s.get("sys_info") is not None,
                    timeout=10.0,
                    admin=True,
                )
                validate_server_stats_entry(adm, admin=True)
                stop_and_assert_clean(proc)


@register_test(
    "T1-FA5-05",
    tier=1,
    feature="FA5",
    name="gRPC over mTLS (grpcs:// --mtls --tls-dir) on real stat_server (grpc_tls=2)",
)
def test_t1_fa5_05_grpcs_mtls(cfg: E2EConfig) -> None:
    """Verify Router Edition mutual TLS gRPC against real stat_server with grpc_tls=2."""
    rtr_bin = cfg.require_router()
    srv_bin = cfg.require_stat_server()
    openssl_bin = cfg.require_openssl()
    with generate_cert_bundle(openssl_bin=openssl_bin) as certs:
        with StatServerFixture(srv_bin, grpc_tls=2, cert_bundle=certs) as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa5_05_") as tmp:
            url = f"grpcs://localhost:{srv.grpc_port}"
            args = [
                "-a", url, "--mtls", "--tls-dir", certs.tls_dir,
                "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "-o", "1",
            ]
            with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
                pub = srv.wait_for_host(
                    lambda s: s.get("name") == "h1" and s.get("online4") is True and s.get("latest_ts", 0) > 0,
                    timeout=15.0,
                )
                validate_server_stats_entry(pub, admin=False)
                adm = srv.wait_for_host(
                    lambda s: s.get("name") == "h1" and s.get("sys_info") is not None,
                    timeout=10.0,
                    admin=True,
                )
                validate_server_stats_entry(adm, admin=True)
                stop_and_assert_clean(proc)


@register_test(
    "T1-FA5-06",
    tier=1,
    feature="FA5",
    name="gRPC over TLS with -k/--insecure flag on real stat_server (grpc_tls=1)",
)
def test_t1_fa5_06_grpcs_insecure(cfg: E2EConfig) -> None:
    """Verify -k / --insecure allows Router Edition to connect to self-signed grpcs:// stat_server."""
    rtr_bin = cfg.require_router()
    srv_bin = cfg.require_stat_server()
    openssl_bin = cfg.require_openssl()
    with generate_cert_bundle(openssl_bin=openssl_bin) as certs:
        with StatServerFixture(srv_bin, grpc_tls=1, cert_bundle=certs) as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa5_06_") as tmp:
            args = [
                "-a", srv.grpc_url, "-k",
                "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "-o", "1",
            ]
            with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
                pub = srv.wait_for_host(
                    lambda s: s.get("name") == "h1" and s.get("online4") is True and s.get("latest_ts", 0) > 0,
                    timeout=15.0,
                )
                validate_server_stats_entry(pub, admin=False)
                stop_and_assert_clean(proc)


# ---------------------------------------------------------------------------
# FA6 — Single-Host Auth, Dynamic Group Auth & Persistent sys_id (T1-FA6-01 .. T1-FA6-06)
# ---------------------------------------------------------------------------


@register_test(
    "T1-FA6-01",
    tier=1,
    feature="FA6",
    name="Single-host auth preserves config.toml alias override on real stat_server",
)
def test_t1_fa6_01_single_auth_server_alias(cfg: E2EConfig) -> None:
    """Verify single-host auth populates h1 with config.toml alias (gid=='') on real stat_server."""
    gen_bin = cfg.require_general()
    srv_bin = cfg.require_stat_server()
    hosts = [{"name": "h1", "password": "p1", "alias": "cfg-alias", "location": "cn", "type": "kvm", "notify": True}]
    with StatServerFixture(srv_bin, hosts=hosts) as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa6_01_") as tmp:
        args = [
            "-a", srv.http_report_url, "-u", "h1", "-p", "p1",
            "--alias", "ignored-single", "--interval", "1", "--disable-ping", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("name") == "h1" and s.get("online4") is True and s.get("latest_ts", 0) > 0,
                timeout=15.0,
            )
            assert pub["alias"] == "cfg-alias"
            assert pub.get("gid", "") == ""
            stop_and_assert_clean(proc)


@register_test(
    "T1-FA6-02",
    tier=1,
    feature="FA6",
    name="Dynamic group auth with default -u h1 auto-generates 32-hex MD5 sys_id",
)
def test_t1_fa6_02_group_auto_sys_id(cfg: E2EConfig) -> None:
    """Verify group mode without custom -u replaces default 'h1' with 32-hex MD5 sys_id on mock & server."""
    gen_bin = cfg.require_general()
    srv_bin = cfg.require_stat_server()

    with MockHTTPReportServer() as mock_srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa6_02_m_") as tmp:
        args = [
            "-a", mock_srv.report_url, "--json", "-g", "g1", "-p", "pp",
            "--alias", "edge-node", "--interval", "1", "--disable-ping", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            req = mock_srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)
        assert req.basic_user == "g1" and req.basic_pass == "pp" and req.ssr_auth == "group"
        js = require_valid_json(req)
        assert js["gid"] == "g1" and js["alias"] == "edge-node"
        assert js["name"] != "h1" and HEX32_RE.match(js["name"]), js["name"]

    with StatServerFixture(srv_bin) as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa6_02_s_") as tmp:
        args = [
            "-a", srv.http_report_url, "--json", "-g", "g1", "-p", "pp",
            "--alias", "edge-node", "--interval", "1", "--disable-ping", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("gid") == "g1" and s.get("alias") == "edge-node" and s.get("online4") is True,
                timeout=15.0,
            )
            assert HEX32_RE.match(pub["name"]), pub["name"]
            stop_and_assert_clean(proc)


@register_test(
    "T1-FA6-03",
    tier=1,
    feature="FA6",
    name="Dynamic group auth preserves explicit custom -u username",
)
def test_t1_fa6_03_group_custom_user(cfg: E2EConfig) -> None:
    """Verify group mode preserves explicit -u custom-router-01 instead of substituting sys_id."""
    rtr_bin = cfg.require_router()
    srv_bin = cfg.require_stat_server()

    with MockHTTPReportServer() as mock_srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa6_03_m_") as tmp:
        args = [
            "-a", mock_srv.report_url, "--json", "-g", "g1", "-p", "pp",
            "-u", "custom-router-01", "--alias", "custom-alias",
            "--interval", "1", "--disable-ping", "-o", "1",
        ]
        with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
            req = mock_srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)
        assert req.basic_user == "g1" and req.basic_pass == "pp" and req.ssr_auth == "group"
        js = require_valid_json(req)
        assert js["name"] == "custom-router-01"
        assert js["alias"] == "custom-alias"

    with StatServerFixture(srv_bin) as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa6_03_s_") as tmp:
        args = [
            "-a", srv.http_report_url, "--json", "-g", "g1", "-p", "pp",
            "-u", "custom-router-01", "--alias", "custom-alias",
            "--interval", "1", "--disable-ping", "-o", "1",
        ]
        with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("name") == "custom-router-01" and s.get("online4") is True,
                timeout=15.0,
            )
            assert pub["gid"] == "g1" and pub["alias"] == "custom-alias"
            stop_and_assert_clean(proc)


@register_test(
    "T1-FA6-04",
    tier=1,
    feature="FA6",
    name="--sys-id-file persists and reuses identical sys_id across restarts and different CWDs",
)
def test_t1_fa6_04_sys_id_file_reuse(cfg: E2EConfig) -> None:
    """Verify --sys-id-file writes sys_id on run #1 and reuses exact same sys_id on run #2 from another CWD."""
    rtr_bin = cfg.require_router()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa6_04_") as tmp:
        cwd_a = os.path.join(tmp, "cwd_a")
        cwd_b = os.path.join(tmp, "cwd_b")
        os.makedirs(cwd_a)
        os.makedirs(cwd_b)
        sid_path = os.path.join(tmp, "my_sys_id")

        base_args = [
            "-a", srv.report_url, "--json", "-g", "g1", "-p", "pp",
            "--sys-id-file", sid_path, "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([rtr_bin, *base_args], cwd=cwd_a) as proc1:
            r1 = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc1)
        name1 = require_valid_json(r1, context="run #1")["name"]
        assert HEX32_RE.match(name1)
        with open(sid_path, "r", encoding="utf-8") as fh:
            assert fh.read().strip() == name1

        srv.clear_requests()
        with ManagedProcess([rtr_bin, *base_args], cwd=cwd_b) as proc2:
            r2 = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc2)
        name2 = require_valid_json(r2, context="run #2")["name"]
        assert name2 == name1, f"sys_id changed across restart: {name1!r} -> {name2!r}"


@register_test(
    "T1-FA6-05",
    tier=1,
    feature="FA6",
    name="Pre-seeded --sys-id-file trims whitespace/newline and reports seeded identity",
)
def test_t1_fa6_05_preseeded_sys_id_file(cfg: E2EConfig) -> None:
    """Verify pre-seeded --sys-id-file content is trimmed and used verbatim as group host name."""
    gen_bin = cfg.require_general()
    seeded = "deadbeef0123456789abcdef01234567"
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa6_05_") as tmp:
        sid_path = os.path.join(tmp, "seeded_id")
        with open(sid_path, "w", encoding="utf-8") as fh:
            fh.write(seeded + "\n")
        args = [
            "-a", srv.report_url, "--json", "-g", "g1", "-p", "pp",
            "--sys-id-file", sid_path, "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)
        assert require_valid_json(req)["name"] == seeded
        with open(sid_path, "r", encoding="utf-8") as fh:
            assert fh.read().strip() == seeded


@register_test(
    "T1-FA6-06",
    tier=1,
    feature="FA6",
    name="Host metadata flags (-w, -t, --location, --disable-notify) verified on real stat_server",
)
def test_t1_fa6_06_metadata_flags_real_server(cfg: E2EConfig) -> None:
    """Verify -w weight addition, -t type, --location, and --disable-notify against real stat_server."""
    gen_bin = cfg.require_general()
    srv_bin = cfg.require_stat_server()
    groups = [{"gid": "g1", "password": "pp", "location": "", "type": "", "notify": True}]
    with StatServerFixture(srv_bin, hosts_group=groups) as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa6_06_") as tmp:
        args1 = [
            "-a", srv.http_report_url, "-g", "g1", "-p", "pp", "-u", "meta1",
            "-w", "88", "-t", "openwrt", "--location", "sg", "--disable-notify",
            "--interval", "1", "--disable-ping", "-o", "1",
        ]
        args2 = [
            "-a", srv.http_report_url, "-g", "g1", "-p", "pp", "-u", "meta2",
            "-w", "12", "-t", "kvm", "--location", "de",
            "--interval", "1", "--disable-ping", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args1], cwd=tmp) as p1, ManagedProcess([gen_bin, *args2], cwd=tmp) as p2:
            m1 = srv.wait_for_host(lambda s: s.get("name") == "meta1" and s.get("online4") is True, timeout=15.0)
            m2 = srv.wait_for_host(lambda s: s.get("name") == "meta2" and s.get("online4") is True, timeout=15.0)
            assert m1["weight"] == 9988 and m1["type"] == "openwrt" and m1["location"] == "sg" and m1["notify"] is False
            assert m2["weight"] == 9912 and m2["type"] == "kvm" and m2["location"] == "de" and m2["notify"] is True
            stop_and_assert_clean(p1)
            stop_and_assert_clean(p2)
