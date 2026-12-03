"""Tier 3 Cross-Feature Pairwise Covering Array (T3-01 .. T3-16 = 16 tests, 100% of 57 valid 2-way pairs).

Every case executes against a fresh isolated real upstream stat_server and validates BOTH
GET /json/stats.json AND JWT-authenticated GET /api/admin/stats.json (zero silent-200 blindness).
"""

from __future__ import annotations

import os
import re
import tempfile

from ..lib.config import (
    E2EConfig,
    detect_ipv6_loopback,
    discover_host_net_ifaces,
    discover_non_loopback_ip,
    format_host_port,
    pick_active_net_iface,
)
from ..lib.json_schema import validate_server_stats_entry, validate_sys_info_json
from ..lib.mock_servers import (
    MockHTTPForwardProxy,
    MockHTTPSReverseProxy,
    alloc_closed_port,
)
from ..lib.process import ManagedProcess, stop_and_assert_clean
from ..lib.registry import register_test
from ..lib.stat_server import StatServerFixture
from ..lib.tls_certs import generate_cert_bundle

HEX32_RE = re.compile(r"^[0-9a-f]{32}$")


def _local_ping_args(host: str, port: int) -> list[str]:
    target = format_host_port(host, port)
    return ["--cu", target, "--ct", target, "--cm", target]


@register_test(
    "T3-01",
    tier=3,
    feature="Pairwise",
    name="HTTP-Proto x Single x Router x Proxy (+ HTTP peer-IP online4 fallback)",
)
def test_t3_01_http_proto_single_router_proxy(cfg: E2EConfig) -> None:
    """Pairwise T3-01: Router Edition HTTP-Proto Single via HTTP Proxy on non-loopback IP."""
    rtr_bin = cfg.require_router()
    srv_bin = cfg.require_stat_server()
    target_host = discover_non_loopback_ip() or "127.0.0.2"
    closed_v4 = alloc_closed_port("127.0.0.1")
    closed_v6 = alloc_closed_port("::1") if detect_ipv6_loopback() else 1
    hosts = [{"name": "t3_01", "password": "p01", "alias": "T3-01", "location": "cn", "type": "router", "notify": True}]

    with (
        StatServerFixture(srv_bin, hosts=hosts, http_bind_host=target_host) as srv,
        MockHTTPForwardProxy(host="127.0.0.1") as px,
        tempfile.TemporaryDirectory(prefix="ssr_t3_01_") as tmp,
    ):
        args = [
            "-a", srv.http_report_url, "--proxy", px.proxy_url,
            "-u", "t3_01", "-p", "p01", "--interval", "1",
            "--ipv4-addr", f"127.0.0.1:{closed_v4}",
            "--ipv6-addr", f"[::1]:{closed_v6}",
            *_local_ping_args(target_host, srv.http_port),
        ]
        with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("name") == "t3_01" and s.get("online4") is True and s.get("latest_ts", 0) > 0,
                timeout=15.0,
            )
            validate_server_stats_entry(pub, admin=False)
            assert px.forward_count >= 1, "Expected HTTP Proxy to forward T3-01 traffic"
            assert pub["memory_total"] > 0 and pub["hdd_total"] > 0
            assert pub["si"] is False and pub["uptime"] != ""
            adm = srv.wait_for_host(
                lambda s: s.get("name") == "t3_01" and s.get("sys_info") is not None,
                timeout=10.0,
                admin=True,
            )
            validate_sys_info_json(adm["sys_info"])
            stop_and_assert_clean(proc)


@register_test(
    "T3-02",
    tier=3,
    feature="Pairwise",
    name="HTTP-Proto x Group x General x TLS (--ca-cert via HTTPS Reverse Proxy)",
)
def test_t3_02_http_proto_group_general_tls(cfg: E2EConfig) -> None:
    """Pairwise T3-02: General Edition HTTP-Proto Group through TLS reverse proxy with --ca-cert."""
    gen_bin = cfg.require_general()
    srv_bin = cfg.require_stat_server()
    openssl_bin = cfg.require_openssl()
    groups = [{"gid": "g02", "password": "gp02", "location": "", "type": "", "notify": True}]

    with (
        generate_cert_bundle(openssl_bin=openssl_bin) as certs,
        StatServerFixture(srv_bin, hosts_group=groups) as srv,
        MockHTTPSReverseProxy("127.0.0.1", srv.http_port, certs.make_server_ssl_context()) as rev,
        tempfile.TemporaryDirectory(prefix="ssr_t3_02_") as tmp,
    ):
        args = [
            "-a", rev.report_url, "--ca-cert", certs.ca_cert,
            "-g", "g02", "-p", "gp02", "--alias", "T3-02-TLS",
            "-w", "12", "-t", "kvm", "--location", "US", "-o", "1", "--interval", "1",
            *_local_ping_args("127.0.0.1", srv.http_port),
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("gid") == "g02" and s.get("alias") == "T3-02-TLS" and s.get("online4") is True,
                timeout=15.0,
            )
            validate_server_stats_entry(pub, admin=False)
            assert rev.forwarded_count >= 1
            assert HEX32_RE.match(pub["name"])
            assert pub["weight"] == 9912 and pub["type"] == "kvm" and pub["location"] == "US"
            adm = srv.wait_for_host(
                lambda s: s.get("alias") == "T3-02-TLS" and s.get("sys_info") is not None,
                timeout=10.0,
                admin=True,
            )
            validate_sys_info_json(adm["sys_info"])
            stop_and_assert_clean(proc)


@register_test(
    "T3-03",
    tier=3,
    feature="Pairwise",
    name="HTTP-Proto x Single x General x Disable (--disable-tupd/ping/extra)",
)
def test_t3_03_http_proto_single_general_disable(cfg: E2EConfig) -> None:
    """Pairwise T3-03: General Edition HTTP-Proto Single with all three --disable-* flags."""
    gen_bin = cfg.require_general()
    srv_bin = cfg.require_stat_server()
    hosts = [{"name": "t3_03", "password": "p03", "alias": "T3-03", "location": "cn", "type": "kvm", "notify": True}]

    with StatServerFixture(srv_bin, hosts=hosts) as srv, tempfile.TemporaryDirectory(prefix="ssr_t3_03_") as tmp:
        args = [
            "-a", srv.http_report_url, "-u", "t3_03", "-p", "p03",
            "--disable-tupd", "--disable-ping", "--disable-extra", "-o", "1", "--interval", "1",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("name") == "t3_03" and s.get("online4") is True and s.get("latest_ts", 0) > 0,
                timeout=15.0,
            )
            validate_server_stats_entry(pub, admin=False)
            assert pub["tcp_count"] == 0 and pub["udp_count"] == 0
            assert pub["process_count"] == 0 and pub["thread_count"] == 0
            assert pub["ping_10010"] == 0 and pub["ping_189"] == 0 and pub["ping_10086"] == 0
            assert pub["time_10010"] == 0 and pub["time_189"] == 0 and pub["time_10086"] == 0
            adm = srv.find_host(name="t3_03", admin=True)
            assert adm is not None and adm.get("sys_info") is None and adm.get("ip_info") is None
            stop_and_assert_clean(proc)


@register_test(
    "T3-04",
    tier=3,
    feature="Pairwise",
    name="HTTP-Proto x Group x Router x Env (pure SSR_* env vars, zero CLI args)",
)
def test_t3_04_http_proto_group_router_env(cfg: E2EConfig) -> None:
    """Pairwise T3-04: Router Edition HTTP-Proto Group configured exclusively via SSR_* env vars."""
    rtr_bin = cfg.require_router()
    srv_bin = cfg.require_stat_server()
    groups = [{"gid": "g04", "password": "gp04", "location": "", "type": "", "notify": True}]

    with StatServerFixture(srv_bin, hosts_group=groups) as srv, tempfile.TemporaryDirectory(prefix="ssr_t3_04_") as tmp:
        ping_tgt = f"127.0.0.1:{srv.http_port}"
        env = dict(os.environ)
        env.update(
            {
                "SSR_ADDR": srv.http_report_url,
                "SSR_GID": "g04",
                "SSR_PASS": "gp04",
                "SSR_ALIAS": "T3-04-Env",
                "SSR_WEIGHT": "25",
                "SSR_TYPE": "openwrt",
                "SSR_LOC": "CN",
                "SSR_ONLINE": "1",
                "SSR_INTERVAL": "1",
                "SSR_CU_ADDR": ping_tgt,
                "SSR_CT_ADDR": ping_tgt,
                "SSR_CM_ADDR": ping_tgt,
            }
        )
        with ManagedProcess([rtr_bin], env=env, cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("gid") == "g04" and s.get("alias") == "T3-04-Env" and s.get("online4") is True,
                timeout=15.0,
            )
            validate_server_stats_entry(pub, admin=False)
            assert HEX32_RE.match(pub["name"])
            assert pub["weight"] == 9925 and pub["type"] == "openwrt" and pub["location"] == "CN"
            assert pub["online6"] is False
            adm = srv.wait_for_host(
                lambda s: s.get("alias") == "T3-04-Env" and s.get("sys_info") is not None,
                timeout=10.0,
                admin=True,
            )
            validate_sys_info_json(adm["sys_info"])
            stop_and_assert_clean(proc)


@register_test(
    "T3-05",
    tier=3,
    feature="Pairwise",
    name="HTTP-Proto x Single x Router x Iface (-i nonexistent_if0 zeroes net counters)",
)
def test_t3_05_http_proto_single_router_iface(cfg: E2EConfig) -> None:
    """Pairwise T3-05: Router Edition HTTP-Proto Single with non-matching -i allowlist."""
    rtr_bin = cfg.require_router()
    srv_bin = cfg.require_stat_server()
    hosts = [{"name": "t3_05", "password": "p05", "alias": "T3-05", "location": "cn", "type": "router", "notify": True}]

    with StatServerFixture(srv_bin, hosts=hosts) as srv, tempfile.TemporaryDirectory(prefix="ssr_t3_05_") as tmp:
        args = [
            "-a", srv.http_report_url, "-u", "t3_05", "-p", "p05",
            "-i", "nonexistent_if0", "-o", "1", "--interval", "1",
            *_local_ping_args("127.0.0.1", srv.http_port),
        ]
        with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("name") == "t3_05" and s.get("online4") is True and s.get("latest_ts", 0) > 0,
                timeout=15.0,
            )
            validate_server_stats_entry(pub, admin=False)
            assert pub["network_in"] == 0 and pub["network_out"] == 0
            assert pub["network_rx"] == 0 and pub["network_tx"] == 0
            assert pub["memory_total"] > 0 and pub["hdd_total"] > 0 and pub["uptime"] != ""
            adm = srv.wait_for_host(
                lambda s: s.get("name") == "t3_05" and s.get("sys_info") is not None,
                timeout=10.0,
                admin=True,
            )
            validate_sys_info_json(adm["sys_info"])
            stop_and_assert_clean(proc)


@register_test(
    "T3-06",
    tier=3,
    feature="Pairwise",
    name="HTTP-JSON x Group x General x Proxy (+ non-matching --no-proxy)",
)
def test_t3_06_http_json_group_general_proxy(cfg: E2EConfig) -> None:
    """Pairwise T3-06: General Edition HTTP-JSON Group via HTTP Proxy on non-loopback IP."""
    gen_bin = cfg.require_general()
    srv_bin = cfg.require_stat_server()
    target_host = discover_non_loopback_ip() or "127.0.0.2"
    groups = [{"gid": "g06", "password": "gp06", "location": "", "type": "", "notify": True}]

    with (
        StatServerFixture(srv_bin, hosts_group=groups, http_bind_host=target_host) as srv,
        MockHTTPForwardProxy(host="127.0.0.1") as px,
        tempfile.TemporaryDirectory(prefix="ssr_t3_06_") as tmp,
    ):
        args = [
            "-a", srv.http_report_url, "--json",
            "--proxy", px.proxy_url, "--no-proxy", "example.com",
            "-g", "g06", "-p", "gp06", "--alias", "T3-06-JSON-Px",
            "-o", "1", "--interval", "1",
            *_local_ping_args(target_host, srv.http_port),
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("gid") == "g06" and s.get("alias") == "T3-06-JSON-Px" and s.get("online4") is True,
                timeout=15.0,
            )
            validate_server_stats_entry(pub, admin=False)
            assert px.forward_count >= 1
            assert pub["si"] is False and pub["memory_total"] > 0
            adm = srv.wait_for_host(
                lambda s: s.get("alias") == "T3-06-JSON-Px" and s.get("sys_info") is not None,
                timeout=10.0,
                admin=True,
            )
            validate_sys_info_json(adm["sys_info"])
            stop_and_assert_clean(proc)


@register_test(
    "T3-07",
    tier=3,
    feature="Pairwise",
    name="HTTP-JSON x Single x Router x TLS (-k/--insecure via HTTPS Reverse Proxy)",
)
def test_t3_07_http_json_single_router_tls_insecure(cfg: E2EConfig) -> None:
    """Pairwise T3-07: Router Edition HTTP-JSON Single with -k against untrusted HTTPS Reverse Proxy."""
    rtr_bin = cfg.require_router()
    srv_bin = cfg.require_stat_server()
    openssl_bin = cfg.require_openssl()
    hosts = [{"name": "t3_07", "password": "p07", "alias": "T3-07", "location": "cn", "type": "router", "notify": True}]

    with (
        generate_cert_bundle(openssl_bin=openssl_bin) as certs,
        StatServerFixture(srv_bin, hosts=hosts) as srv,
        MockHTTPSReverseProxy("127.0.0.1", srv.http_port, certs.make_server_ssl_context(untrusted=True)) as rev,
        tempfile.TemporaryDirectory(prefix="ssr_t3_07_") as tmp,
    ):
        args = [
            "-a", rev.report_url, "--json", "-k",
            "-u", "t3_07", "-p", "p07", "-o", "1", "--interval", "1",
            *_local_ping_args("127.0.0.1", srv.http_port),
        ]
        with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("name") == "t3_07" and s.get("online4") is True and s.get("latest_ts", 0) > 0,
                timeout=15.0,
            )
            validate_server_stats_entry(pub, admin=False)
            assert rev.forwarded_count >= 1
            assert pub["si"] is False and pub["hdd_total"] > 0
            adm = srv.wait_for_host(
                lambda s: s.get("name") == "t3_07" and s.get("sys_info") is not None,
                timeout=10.0,
                admin=True,
            )
            validate_sys_info_json(adm["sys_info"])
            stop_and_assert_clean(proc)


@register_test(
    "T3-08",
    tier=3,
    feature="Pairwise",
    name="HTTP-JSON x Group x Router x Disable (--disable-tupd/ping/extra)",
)
def test_t3_08_http_json_group_router_disable(cfg: E2EConfig) -> None:
    """Pairwise T3-08: Router Edition HTTP-JSON Group with all --disable-* flags enabled."""
    rtr_bin = cfg.require_router()
    srv_bin = cfg.require_stat_server()
    groups = [{"gid": "g08", "password": "gp08", "location": "", "type": "", "notify": True}]

    with StatServerFixture(srv_bin, hosts_group=groups) as srv, tempfile.TemporaryDirectory(prefix="ssr_t3_08_") as tmp:
        args = [
            "-a", srv.http_report_url, "--json",
            "-g", "g08", "-p", "gp08", "--alias", "T3-08-Dis",
            "--disable-tupd", "--disable-ping", "--disable-extra",
            "--sys-id-file", os.path.join(tmp, "sid"), "-o", "1", "--interval", "1",
        ]
        with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("gid") == "g08" and s.get("alias") == "T3-08-Dis" and s.get("online4") is True,
                timeout=15.0,
            )
            validate_server_stats_entry(pub, admin=False)
            assert pub["tcp_count"] == 0 and pub["udp_count"] == 0
            assert pub["process_count"] == 0 and pub["thread_count"] == 0
            assert pub["ping_10010"] == 0 and pub["ping_189"] == 0 and pub["ping_10086"] == 0
            assert pub["time_10010"] == 0 and pub["time_189"] == 0 and pub["time_10086"] == 0
            adm = srv.find_host(alias="T3-08-Dis", admin=True)
            assert adm is not None and adm.get("sys_info") is None and adm.get("ip_info") is None
            stop_and_assert_clean(proc)


@register_test(
    "T3-09",
    tier=3,
    feature="Pairwise",
    name="HTTP-JSON x Single x General x Env (SSR_* env vars + CLI --json only)",
)
def test_t3_09_http_json_single_general_env(cfg: E2EConfig) -> None:
    """Pairwise T3-09: General Edition HTTP-JSON Single with SSR_* env vars and CLI --json only."""
    gen_bin = cfg.require_general()
    srv_bin = cfg.require_stat_server()
    hosts = [{"name": "t3_09", "password": "p09", "alias": "T3-09", "location": "", "type": "", "notify": True}]

    with StatServerFixture(srv_bin, hosts=hosts) as srv, tempfile.TemporaryDirectory(prefix="ssr_t3_09_") as tmp:
        ping_tgt = f"127.0.0.1:{srv.http_port}"
        env = dict(os.environ)
        env.update(
            {
                "SSR_ADDR": srv.http_report_url,
                "SSR_USER": "t3_09",
                "SSR_PASS": "p09",
                "SSR_WEIGHT": "33",
                "SSR_TYPE": "vps",
                "SSR_LOC": "JP",
                "SSR_ONLINE": "3",
                "SSR_INTERVAL": "1",
                "SSR_CU_ADDR": ping_tgt,
                "SSR_CT_ADDR": ping_tgt,
                "SSR_CM_ADDR": ping_tgt,
            }
        )
        with ManagedProcess([gen_bin, "--json"], env=env, cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("name") == "t3_09" and s.get("online4") is True and s.get("latest_ts", 0) > 0,
                timeout=15.0,
            )
            validate_server_stats_entry(pub, admin=False)
            assert pub["weight"] == 10033 and pub["type"] == "vps" and pub["location"] == "JP"
            assert pub["online4"] is True and pub["online6"] is True and pub["si"] is False
            adm = srv.wait_for_host(
                lambda s: s.get("name") == "t3_09" and s.get("sys_info") is not None,
                timeout=10.0,
                admin=True,
            )
            validate_sys_info_json(adm["sys_info"])
            stop_and_assert_clean(proc)


@register_test(
    "T3-10",
    tier=3,
    feature="Pairwise",
    name="HTTP-JSON x Group x General x Iface (-i <active_iface> captures live traffic)",
)
def test_t3_10_http_json_group_general_iface(cfg: E2EConfig) -> None:
    """Pairwise T3-10: General Edition HTTP-JSON Group with -i targeting active host interface."""
    gen_bin = cfg.require_general()
    srv_bin = cfg.require_stat_server()
    active = pick_active_net_iface()
    iface_name = active[0] if active is not None else "lo"
    groups = [{"gid": "g10", "password": "gp10", "location": "", "type": "", "notify": True}]

    with StatServerFixture(srv_bin, hosts_group=groups) as srv, tempfile.TemporaryDirectory(prefix="ssr_t3_10_") as tmp:
        args = [
            "-a", srv.http_report_url, "--json",
            "-g", "g10", "-p", "gp10", "--alias", "T3-10-If",
            "-i", iface_name, "-o", "1", "--interval", "1",
            *_local_ping_args("127.0.0.1", srv.http_port),
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("gid") == "g10"
                and s.get("alias") == "T3-10-If"
                and (s.get("network_in", 0) + s.get("network_out", 0)) > 0,
                timeout=15.0,
            )
            validate_server_stats_entry(pub, admin=False)
            assert pub["si"] is False
            adm = srv.wait_for_host(
                lambda s: s.get("alias") == "T3-10-If" and s.get("sys_info") is not None,
                timeout=10.0,
                admin=True,
            )
            validate_sys_info_json(adm["sys_info"])
            stop_and_assert_clean(proc)


@register_test(
    "T3-11",
    tier=3,
    feature="Pairwise",
    name="gRPC x Single x General x Disable (+ gRPC peer-IP online4 fallback)",
)
def test_t3_11_grpc_single_general_disable(cfg: E2EConfig) -> None:
    """Pairwise T3-11: General Edition gRPC Single with --disable-tupd/--disable-extra and peer-IP fallback."""
    gen_bin = cfg.require_general()
    srv_bin = cfg.require_stat_server()
    closed_v4 = alloc_closed_port("127.0.0.1")
    closed_v6 = alloc_closed_port("::1") if detect_ipv6_loopback() else 1
    hosts = [{"name": "t3_11", "password": "p11", "alias": "T3-11", "location": "cn", "type": "kvm", "notify": True}]

    with StatServerFixture(srv_bin, hosts=hosts, grpc_tls=0) as srv, tempfile.TemporaryDirectory(prefix="ssr_t3_11_") as tmp:
        args = [
            "-a", srv.grpc_url, "-u", "t3_11", "-p", "p11",
            "--disable-tupd", "--disable-extra", "--interval", "1",
            "--ipv4-addr", f"127.0.0.1:{closed_v4}",
            "--ipv6-addr", f"[::1]:{closed_v6}",
            *_local_ping_args("127.0.0.1", srv.http_port),
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("name") == "t3_11" and s.get("online4") is True and s.get("latest_ts", 0) > 0,
                timeout=15.0,
            )
            validate_server_stats_entry(pub, admin=False)
            assert pub["tcp_count"] == 0 and pub["udp_count"] == 0
            assert pub["process_count"] == 0 and pub["thread_count"] == 0
            assert pub["memory_total"] > 0
            adm = srv.find_host(name="t3_11", admin=True)
            assert adm is not None and adm.get("sys_info") is None and adm.get("ip_info") is None
            stop_and_assert_clean(proc)


@register_test(
    "T3-12",
    tier=3,
    feature="Pairwise",
    name="gRPC x Group x Router x Env (pure SSR_* env vars, zero CLI args)",
)
def test_t3_12_grpc_group_router_env(cfg: E2EConfig) -> None:
    """Pairwise T3-12: Router Edition plaintext gRPC Group driven purely by SSR_* env vars."""
    rtr_bin = cfg.require_router()
    srv_bin = cfg.require_stat_server()
    groups = [{"gid": "g12", "password": "gp12", "location": "", "type": "", "notify": True}]

    with StatServerFixture(srv_bin, hosts_group=groups, grpc_tls=0) as srv, tempfile.TemporaryDirectory(prefix="ssr_t3_12_") as tmp:
        ping_tgt = f"127.0.0.1:{srv.http_port}"
        env = dict(os.environ)
        env.update(
            {
                "SSR_ADDR": srv.grpc_url,
                "SSR_GID": "g12",
                "SSR_PASS": "gp12",
                "SSR_ALIAS": "T3-12-gRPC",
                "SSR_WEIGHT": "19",
                "SSR_ONLINE": "1",
                "SSR_INTERVAL": "1",
                "SSR_CU_ADDR": ping_tgt,
                "SSR_CT_ADDR": ping_tgt,
                "SSR_CM_ADDR": ping_tgt,
            }
        )
        with ManagedProcess([rtr_bin], env=env, cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("gid") == "g12" and s.get("alias") == "T3-12-gRPC" and s.get("online4") is True,
                timeout=15.0,
            )
            validate_server_stats_entry(pub, admin=False)
            assert pub["weight"] == 9919 and pub["hdd_total"] > 0
            adm = srv.wait_for_host(
                lambda s: s.get("alias") == "T3-12-gRPC" and s.get("sys_info") is not None,
                timeout=10.0,
                admin=True,
            )
            validate_sys_info_json(adm["sys_info"])
            stop_and_assert_clean(proc)


@register_test(
    "T3-13",
    tier=3,
    feature="Pairwise",
    name="gRPC x Single x Router x Iface (-e excludes all host interfaces)",
)
def test_t3_13_grpc_single_router_iface_exclude(cfg: E2EConfig) -> None:
    """Pairwise T3-13: Router Edition gRPC Single excluding all host interfaces via -e."""
    rtr_bin = cfg.require_router()
    srv_bin = cfg.require_stat_server()
    all_ifaces_csv = ",".join(discover_host_net_ifaces().keys()) or "lo,eth0,enp0s3"
    hosts = [{"name": "t3_13", "password": "p13", "alias": "T3-13", "location": "cn", "type": "router", "notify": True}]

    with StatServerFixture(srv_bin, hosts=hosts, grpc_tls=0) as srv, tempfile.TemporaryDirectory(prefix="ssr_t3_13_") as tmp:
        args = [
            "-a", srv.grpc_url, "-u", "t3_13", "-p", "p13",
            "-e", all_ifaces_csv, "-o", "1", "--interval", "1",
            *_local_ping_args("127.0.0.1", srv.http_port),
        ]
        with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("name") == "t3_13" and s.get("online4") is True and s.get("latest_ts", 0) > 0,
                timeout=15.0,
            )
            validate_server_stats_entry(pub, admin=False)
            assert pub["network_in"] == 0 and pub["network_out"] == 0
            assert pub["network_rx"] == 0 and pub["network_tx"] == 0
            assert pub["memory_total"] > 0
            adm = srv.wait_for_host(
                lambda s: s.get("name") == "t3_13" and s.get("sys_info") is not None,
                timeout=10.0,
                admin=True,
            )
            validate_sys_info_json(adm["sys_info"])
            stop_and_assert_clean(proc)


@register_test(
    "T3-14",
    tier=3,
    feature="Pairwise",
    name="grpcs+mTLS x Group x General x TLS(mTLS)+Disable",
)
def test_t3_14_grpcs_mtls_group_general_disable(cfg: E2EConfig) -> None:
    """Pairwise T3-14: General Edition grpcs+mTLS Group with --disable-tupd and --disable-ping."""
    gen_bin = cfg.require_general()
    srv_bin = cfg.require_stat_server()
    openssl_bin = cfg.require_openssl()
    groups = [{"gid": "g14", "password": "gp14", "location": "", "type": "", "notify": True}]

    with (
        generate_cert_bundle(openssl_bin=openssl_bin) as certs,
        StatServerFixture(srv_bin, hosts_group=groups, grpc_tls=2, cert_bundle=certs) as srv,
        tempfile.TemporaryDirectory(prefix="ssr_t3_14_") as tmp,
    ):
        args = [
            "-a", srv.grpc_url, "--mtls", "--tls-dir", certs.tls_dir,
            "-g", "g14", "-p", "gp14", "--alias", "T3-14-mTLS",
            "--disable-tupd", "--disable-ping", "-o", "1", "--interval", "1",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("gid") == "g14" and s.get("alias") == "T3-14-mTLS" and s.get("online4") is True,
                timeout=15.0,
            )
            validate_server_stats_entry(pub, admin=False)
            assert pub["tcp_count"] == 0 and pub["udp_count"] == 0
            assert pub["process_count"] == 0 and pub["thread_count"] == 0
            assert pub["ping_10010"] == 0 and pub["ping_189"] == 0 and pub["ping_10086"] == 0
            assert pub["time_10010"] == 0 and pub["time_189"] == 0 and pub["time_10086"] == 0
            adm = srv.wait_for_host(
                lambda s: s.get("alias") == "T3-14-mTLS" and s.get("sys_info") is not None,
                timeout=10.0,
                admin=True,
            )
            validate_sys_info_json(adm["sys_info"])
            stop_and_assert_clean(proc)


@register_test(
    "T3-15",
    tier=3,
    feature="Pairwise",
    name="grpcs+mTLS x Single x Router x TLS(mTLS)+Env+Disable (pure SSR_* env vars)",
)
def test_t3_15_grpcs_mtls_single_router_env_disable(cfg: E2EConfig) -> None:
    """Pairwise T3-15: Router Edition grpcs+mTLS Single driven purely by SSR_* env vars."""
    rtr_bin = cfg.require_router()
    srv_bin = cfg.require_stat_server()
    openssl_bin = cfg.require_openssl()
    hosts = [{"name": "t3_15", "password": "p15", "alias": "T3-15", "location": "cn", "type": "router", "notify": True}]

    with (
        generate_cert_bundle(openssl_bin=openssl_bin) as certs,
        StatServerFixture(srv_bin, hosts=hosts, grpc_tls=2, cert_bundle=certs) as srv,
        tempfile.TemporaryDirectory(prefix="ssr_t3_15_") as tmp,
    ):
        ping_tgt = f"127.0.0.1:{srv.http_port}"
        env = dict(os.environ)
        env.update(
            {
                "SSR_ADDR": srv.grpc_url,
                "SSR_USER": "t3_15",
                "SSR_PASS": "p15",
                "SSR_MTLS": "true",
                "SSR_TLS_DIR": certs.tls_dir,
                "SSR_ONLINE": "1",
                "SSR_DISABLE_EXTRA": "true",
                "SSR_INTERVAL": "1",
                "SSR_CU_ADDR": ping_tgt,
                "SSR_CT_ADDR": ping_tgt,
                "SSR_CM_ADDR": ping_tgt,
            }
        )
        with ManagedProcess([rtr_bin], env=env, cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("name") == "t3_15" and s.get("online4") is True and s.get("latest_ts", 0) > 0,
                timeout=15.0,
            )
            validate_server_stats_entry(pub, admin=False)
            assert pub["memory_total"] > 0 and pub["hdd_total"] > 0
            adm = srv.find_host(name="t3_15", admin=True)
            assert adm is not None and adm.get("sys_info") is None and adm.get("ip_info") is None
            stop_and_assert_clean(proc)


@register_test(
    "T3-16",
    tier=3,
    feature="Pairwise",
    name="grpcs+mTLS x Group x Router x TLS(mTLS)+Iface (-i <active_iface>)",
)
def test_t3_16_grpcs_mtls_group_router_iface(cfg: E2EConfig) -> None:
    """Pairwise T3-16: Router Edition grpcs+mTLS Group with active interface allowlist."""
    rtr_bin = cfg.require_router()
    srv_bin = cfg.require_stat_server()
    openssl_bin = cfg.require_openssl()
    active = pick_active_net_iface()
    iface_name = active[0] if active is not None else "lo"
    groups = [{"gid": "g16", "password": "gp16", "location": "", "type": "", "notify": True}]

    with (
        generate_cert_bundle(openssl_bin=openssl_bin) as certs,
        StatServerFixture(srv_bin, hosts_group=groups, grpc_tls=2, cert_bundle=certs) as srv,
        tempfile.TemporaryDirectory(prefix="ssr_t3_16_") as tmp,
    ):
        args = [
            "-a", srv.grpc_url, "--mtls", "--tls-dir", certs.tls_dir,
            "-g", "g16", "-p", "gp16", "--alias", "T3-16-mTLS-If",
            "-i", iface_name, "--sys-id-file", os.path.join(tmp, "sid"),
            "-o", "1", "--interval", "1",
            *_local_ping_args("127.0.0.1", srv.http_port),
        ]
        with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
            pub = srv.wait_for_host(
                lambda s: s.get("gid") == "g16"
                and s.get("alias") == "T3-16-mTLS-If"
                and (s.get("network_in", 0) + s.get("network_out", 0)) > 0,
                timeout=15.0,
            )
            validate_server_stats_entry(pub, admin=False)
            assert pub["online4"] is True and pub["hdd_total"] > 0
            adm = srv.wait_for_host(
                lambda s: s.get("alias") == "T3-16-mTLS-If" and s.get("sys_info") is not None,
                timeout=10.0,
                admin=True,
            )
            validate_sys_info_json(adm["sys_info"])
            stop_and_assert_clean(proc)
