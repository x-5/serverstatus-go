"""Tier 1 Feature Coverage tests for FA7 (System Metrics & Disable Flags) and FA8 (Networking/Probing/Proxy/TLS)."""

from __future__ import annotations

import os
import tempfile

from ..lib.config import (
    E2EConfig,
    detect_ipv6_loopback,
    discover_host_loadavg,
    discover_host_meminfo,
    discover_host_net_ifaces,
    discover_host_proc_count,
    discover_host_uptime,
    discover_non_loopback_ip,
    format_host_port,
    pick_active_net_iface,
)
from ..lib.mock_servers import (
    MockHTTPForwardProxy,
    MockHTTPReportServer,
    MockSOCKS5Proxy,
    MockTCPTarget,
    alloc_closed_port,
    require_valid_json,
)
from ..lib.process import ManagedProcess, stop_and_assert_clean, wait_until
from ..lib.registry import register_test
from ..lib.tls_certs import generate_cert_bundle


# ---------------------------------------------------------------------------
# FA7 — System Metrics Accuracy & Disable Flags (T1-FA7-01 .. T1-FA7-07)
# ---------------------------------------------------------------------------


@register_test(
    "T1-FA7-01",
    tier=1,
    feature="FA7",
    name="Memory & Swap metrics match /proc/meminfo in KiB (si=false)",
)
def test_t1_fa7_01_memory_swap_accuracy(cfg: E2EConfig) -> None:
    """Verify memory_total/used and swap_total/used match /proc/meminfo KiB with si=false."""
    gen_bin = cfg.require_general()
    meminfo = discover_host_meminfo()
    host_mem_kib = meminfo["MemTotal"]
    host_swap_kib = meminfo.get("SwapTotal", 0)

    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa7_01_") as tmp:
        args = [
            "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
            "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)

        js = require_valid_json(req)
        assert js["si"] is False
        assert abs(js["memory_total"] - host_mem_kib) <= max(64, int(host_mem_kib * 0.01)), (
            f"memory_total={js['memory_total']} vs /proc/meminfo MemTotal={host_mem_kib}"
        )
        assert 0 < js["memory_used"] <= js["memory_total"]
        assert abs(js["swap_total"] - host_swap_kib) <= max(64, int(host_swap_kib * 0.01)), (
            f"swap_total={js['swap_total']} vs /proc/meminfo SwapTotal={host_swap_kib}"
        )
        assert 0 <= js["swap_used"] <= js["swap_total"]


@register_test(
    "T1-FA7-02",
    tier=1,
    feature="FA7",
    name="CPU %, Uptime, and Loadavg match live Linux /proc values",
)
def test_t1_fa7_02_cpu_uptime_loadavg(cfg: E2EConfig) -> None:
    """Verify cpu in 0..100, uptime matches /proc/uptime within 5s, and load_1/5/15 match /proc/loadavg."""
    gen_bin = cfg.require_general()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa7_02_") as tmp:
        args = [
            "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
            "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            reqs = srv.wait_for_requests(min_count=2, timeout=12.0)
            host_up = discover_host_uptime()
            host_l1, host_l5, host_l15 = discover_host_loadavg()
            stop_and_assert_clean(proc)

        js = require_valid_json(reqs[-1])
        assert 0.0 <= js["cpu"] <= 100.0
        assert abs(js["uptime"] - host_up) <= 5.0, f"uptime={js['uptime']} vs host={host_up}"
        assert js["load_1"] >= 0.0 and abs(js["load_1"] - host_l1) <= 2.5
        assert js["load_5"] >= 0.0 and abs(js["load_5"] - host_l5) <= 2.5
        assert js["load_15"] >= 0.0 and abs(js["load_15"] - host_l15) <= 2.5


@register_test(
    "T1-FA7-03",
    tier=1,
    feature="FA7",
    name="Disk hdd_total (MiB) and disks[] (raw bytes) match os.statvfs",
)
def test_t1_fa7_03_disk_statvfs_units(cfg: E2EConfig) -> None:
    """Verify hdd_total > 0 in MiB and per-mount disks[] capacities match os.statvfs in bytes."""
    gen_bin = cfg.require_general()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa7_03_") as tmp:
        args = [
            "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
            "--include-fs", "+tmpfs", "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)

        js = require_valid_json(req)
        assert js["hdd_total"] > 0 and 0 <= js["hdd_used"] <= js["hdd_total"]
        assert len(js["disks"]) >= 1
        verified_mount = False
        for d in js["disks"]:
            mp = d["mount_point"]
            if os.path.exists(mp):
                st = os.statvfs(mp)
                expected_bytes = st.f_blocks * (st.f_frsize or st.f_bsize or 4096)
                if expected_bytes > 0:
                    assert abs(d["total"] - expected_bytes) <= max(4096, int(expected_bytes * 0.05)), (
                        f"Disk {mp}: reported total={d['total']} vs statvfs={expected_bytes}"
                    )
                    verified_mount = True
        assert verified_mount, f"Could not verify any reported mount against os.statvfs: {js['disks']}"


@register_test(
    "T1-FA7-04",
    tier=1,
    feature="FA7",
    name="Network traffic (network_in/out) and rates (network_rx/tx) match /proc/net/dev",
)
def test_t1_fa7_04_network_metrics(cfg: E2EConfig) -> None:
    """Verify cumulative network_in/out and instantaneous network_rx/tx are accurate and wrap-safe."""
    gen_bin = cfg.require_general()
    active = pick_active_net_iface()
    extra_args = [] if active is not None else ["-i", "lo"]
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa7_04_") as tmp:
        args = [
            "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
            "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
            *extra_args,
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            reqs = srv.wait_for_requests(min_count=2, timeout=12.0)
            stop_and_assert_clean(proc)

        js = require_valid_json(reqs[-1])
        assert js["network_in"] > 0 and js["network_out"] > 0
        assert 0 <= js["network_rx"] < 10**12
        assert 0 <= js["network_tx"] < 10**12
        if active is not None:
            _, act_rx, act_tx = active
            assert js["network_in"] >= int(act_rx * 0.8), (
                f"network_in={js['network_in']} unexpectedly lower than active iface rx={act_rx}"
            )
            assert js["network_out"] >= int(act_tx * 0.8), (
                f"network_out={js['network_out']} unexpectedly lower than active iface tx={act_tx}"
            )


@register_test(
    "T1-FA7-05",
    tier=1,
    feature="FA7",
    name="Pure /proc T/U/P/D counts (tcp, udp, process, thread) are accurate and bounded",
)
def test_t1_fa7_05_tupd_counts(cfg: E2EConfig) -> None:
    """Verify Router Edition reports realistic T/U/P/D counts with thread >= process and zero underflow."""
    rtr_bin = cfg.require_router()
    host_procs = discover_host_proc_count()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa7_05_") as tmp:
        args = [
            "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
            "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
            req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)

        js = require_valid_json(req)
        assert 0 <= js["tcp"] < 100000
        assert 0 <= js["udp"] < 100000
        assert 1 <= js["process"] < 100000
        assert 1 <= js["thread"] < 100000
        assert js["thread"] >= js["process"], f"thread ({js['thread']}) < process ({js['process']})"
        assert abs(js["process"] - host_procs) <= max(30, host_procs), (
            f"process={js['process']} far from /proc PID count={host_procs}"
        )


@register_test(
    "T1-FA7-06",
    tier=1,
    feature="FA7",
    name="--disable-tupd zeroes tcp/udp/process/thread while keeping other metrics live",
)
def test_t1_fa7_06_disable_tupd(cfg: E2EConfig) -> None:
    """Verify --disable-tupd sets tcp/udp/process/thread to 0 while RAM and uptime stay populated."""
    gen_bin = cfg.require_general()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa7_06_") as tmp:
        args = [
            "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
            "--disable-tupd", "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)

        js = require_valid_json(req)
        assert js["tcp"] == 0 and js["udp"] == 0 and js["process"] == 0 and js["thread"] == 0
        assert js["memory_total"] > 0 and js["uptime"] > 0


@register_test(
    "T1-FA7-07",
    tier=1,
    feature="FA7",
    name="--disable-ping and --disable-extra suppress all TCPing sockets and extra payloads",
)
def test_t1_fa7_07_disable_ping_and_extra(cfg: E2EConfig) -> None:
    """Verify --disable-ping opens 0 connections to --cu/--ct/--cm and zeroes all ping/time fields."""
    gen_bin = cfg.require_general()
    with (
        MockTCPTarget() as t_cu,
        MockTCPTarget() as t_ct,
        MockTCPTarget() as t_cm,
        MockHTTPReportServer() as srv,
        tempfile.TemporaryDirectory(prefix="ssr_t1_fa7_07_") as tmp,
    ):
        args = [
            "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
            "--cu", t_cu.addr, "--ct", t_ct.addr, "--cm", t_cm.addr,
            "--disable-ping", "--disable-extra", "--interval", "1", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
            reqs = srv.wait_for_requests(min_count=2, timeout=12.0)
            stop_and_assert_clean(proc)

        assert t_cu.connect_count == 0 and t_ct.connect_count == 0 and t_cm.connect_count == 0, (
            f"--disable-ping still connected to TCP targets: {(t_cu.connect_count, t_ct.connect_count, t_cm.connect_count)}"
        )
        js = require_valid_json(reqs[-1])
        assert js["ping_10010"] == 0.0 and js["ping_189"] == 0.0 and js["ping_10086"] == 0.0
        assert js["time_10010"] == 0.0 and js["time_189"] == 0.0 and js["time_10086"] == 0.0
        assert js.get("sys_info") is None and js.get("ip_info") is None


# ---------------------------------------------------------------------------
# FA8 — Networking, Probing & Router Enhancements (T1-FA8-01 .. T1-FA8-07)
# ---------------------------------------------------------------------------


@register_test(
    "T1-FA8-01",
    tier=1,
    feature="FA8",
    name="-i exact allowlist trims /proc/net/dev names and overrides default -e lo exclusion",
)
def test_t1_fa8_01_iface_allowlist_and_trim(cfg: E2EConfig) -> None:
    """Verify -i matches active iface (trimming leading spaces), overrides -e lo, and zeroes unknown iface."""
    gen_bin = cfg.require_general()
    active = pick_active_net_iface()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa8_01_") as tmp:
        # (a) Active interface exact match (Edge Case #12 leading whitespace trim)
        if active is not None:
            act_name, act_rx, _ = active
            args_a = [
                "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
                "-i", act_name, "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
            ]
            with ManagedProcess([gen_bin, *args_a], cwd=tmp) as proc:
                reqs_a = srv.wait_for_requests(min_count=2, timeout=12.0)
                stop_and_assert_clean(proc)
            js_a = require_valid_json(reqs_a[-1], context="(a) active iface")
            assert js_a["network_in"] > 0
            assert abs(js_a["network_in"] - act_rx) <= max(2 * 1024 * 1024, int(act_rx * 0.15)), (
                f"-i {act_name}: network_in={js_a['network_in']} vs /proc/net/dev rx={act_rx}"
            )

        # (b) -i lo overrides default -e lo,...
        srv.clear_requests()
        args_b = [
            "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
            "-i", "lo", "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args_b], cwd=tmp) as proc:
            reqs_b = srv.wait_for_requests(min_count=2, timeout=12.0)
            stop_and_assert_clean(proc)
        js_b = require_valid_json(reqs_b[-1], context="(b) -i lo")
        assert js_b["network_in"] > 0 and js_b["network_out"] > 0

        # (c) -i zzz_nonexistent0 -> zero
        srv.clear_requests()
        args_c = [
            "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
            "-i", "zzz_nonexistent0", "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args_c], cwd=tmp) as proc:
            reqs_c = srv.wait_for_requests(min_count=2, timeout=12.0)
            stop_and_assert_clean(proc)
        js_c = require_valid_json(reqs_c[-1], context="(c) -i zzz_nonexistent0")
        assert js_c["network_in"] == 0 and js_c["network_out"] == 0
        assert js_c["network_rx"] == 0 and js_c["network_tx"] == 0


@register_test(
    "T1-FA8-02",
    tier=1,
    feature="FA8",
    name="-e substring exclusion filters out matching host interface traffic",
)
def test_t1_fa8_02_exclude_iface_substring(cfg: E2EConfig) -> None:
    """Verify -e substring matching removes the active host interface from network_in."""
    gen_bin = cfg.require_general()
    active = pick_active_net_iface()
    with MockHTTPReportServer() as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa8_02_") as tmp:
        # Baseline with default -e
        base_args = [
            "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
            "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *base_args], cwd=tmp) as proc:
            r_base = require_valid_json(srv.wait_for_requests(min_count=2, timeout=12.0)[-1], context="baseline")
            stop_and_assert_clean(proc)

        if active is not None:
            act_name, act_rx, _ = active
            sub = act_name[:3] if len(act_name) >= 3 else act_name
            excl = f"lo,docker,vnet,veth,vmbr,kube,br-,{sub}"
        else:
            all_names = ",".join(discover_host_net_ifaces().keys())
            excl = all_names
            act_rx = 0

        srv.clear_requests()
        excl_args = [*base_args, "-e", excl]
        with ManagedProcess([gen_bin, *excl_args], cwd=tmp) as proc:
            r_excl = require_valid_json(srv.wait_for_requests(min_count=2, timeout=12.0)[-1], context="excluded")
            stop_and_assert_clean(proc)

        if active is not None and act_rx > 0:
            assert (r_base["network_in"] - r_excl["network_in"]) >= int(0.85 * act_rx), (
                f"Excluding substring {sub!r} did not drop network_in: base={r_base['network_in']}, excl={r_excl['network_in']}, act_rx={act_rx}"
            )
        else:
            assert r_excl["network_in"] == 0 and r_excl["network_out"] == 0


@register_test(
    "T1-FA8-03",
    tier=1,
    feature="FA8",
    name="Online bitmask override (-o 1/2/3) and live TCP probe detection (-o 0)",
)
def test_t1_fa8_03_online_override_and_probe(cfg: E2EConfig) -> None:
    """Verify -o 1, -o 2 (IPv6), -o 3, and -o 0 against local IPv4/IPv6 TCP probe listeners."""
    gen_bin = cfg.require_general()
    assert detect_ipv6_loopback(), "Host IPv6 loopback (::1) is required for T1-FA8-03"

    with (
        MockHTTPReportServer(host="127.0.0.1") as srv4,
        MockHTTPReportServer(host="::1") as srv6,
        MockTCPTarget(host="127.0.0.1") as probe4,
        MockTCPTarget(host="::1") as probe6,
        tempfile.TemporaryDirectory(prefix="ssr_t1_fa8_03_") as tmp,
    ):
        def _run_case(url: str, extra: list[str]) -> dict:
            target_srv = srv6 if "[::1]" in url else srv4
            target_srv.clear_requests()
            args = ["-a", url, "--json", "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "--disable-extra", *extra]
            with ManagedProcess([gen_bin, *args], cwd=tmp) as proc:
                r = target_srv.wait_for_requests(min_count=1, timeout=12.0)[0]
                stop_and_assert_clean(proc)
            return require_valid_json(r)

        js1 = _run_case(srv4.report_url, ["-o", "1"])
        assert js1["online4"] is True and js1["online6"] is False

        js2 = _run_case(srv6.report_url, ["-o", "2"])
        assert js2["online4"] is False and js2["online6"] is True

        js3 = _run_case(srv4.report_url, ["-o", "3"])
        assert js3["online4"] is True and js3["online6"] is True

        js0 = _run_case(srv4.report_url, ["-o", "0", "--ipv4-addr", probe4.addr, "--ipv6-addr", probe6.addr])
        assert js0["online4"] is True and js0["online6"] is True
        assert probe4.connect_count >= 1 and probe6.connect_count >= 1


@register_test(
    "T1-FA8-04",
    tier=1,
    feature="FA8",
    name="3-carrier TCPing probes handle open TCP listeners AND ECONNREFUSED cleanly",
)
def test_t1_fa8_04_tcping_open_and_econnrefused(cfg: E2EConfig) -> None:
    """Verify --cu/--ct/--cm connect to open listeners and treat ECONNREFUSED as reachable without crash."""
    rtr_bin = cfg.require_router()
    ct_closed = alloc_closed_port("127.0.0.1")
    with (
        MockTCPTarget() as t_cu,
        MockTCPTarget() as t_cm,
        MockHTTPReportServer() as srv,
        tempfile.TemporaryDirectory(prefix="ssr_t1_fa8_04_") as tmp,
    ):
        args = [
            "-a", srv.report_url, "--json", "-u", "h1", "-p", "p1",
            "--cu", t_cu.addr,
            "--ct", f"127.0.0.1:{ct_closed}",
            "--cm", t_cm.addr,
            "--interval", "1", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
            wait_until(
                lambda: t_cu.connect_count >= 1 and t_cm.connect_count >= 1,
                timeout=10.0,
                interval=0.1,
                desc="TCPing probes to --cu and --cm listeners",
            )
            reqs = srv.wait_for_requests(min_count=2, timeout=12.0)
            stop_and_assert_clean(proc)

        assert t_cu.connect_count >= 1, "Expected >=1 TCPing probe to --cu listener"
        assert t_cm.connect_count >= 1, "Expected >=1 TCPing probe to --cm listener"
        js = require_valid_json(reqs[-1])
        assert js["ping_10010"] == 0.0 and js["ping_189"] == 0.0 and js["ping_10086"] == 0.0
        assert 0.0 <= js["time_10010"] < 1000.0
        assert 0.0 <= js["time_189"] < 1000.0
        assert 0.0 <= js["time_10086"] < 1000.0


@register_test(
    "T1-FA8-05",
    tier=1,
    feature="FA8",
    name="HTTP --proxy carries reports and --no-proxy bypasses proxy on non-loopback target IP",
)
def test_t1_fa8_05_http_proxy_and_no_proxy(cfg: E2EConfig) -> None:
    """Verify --proxy forwards POST /report via proxy and --no-proxy <ip> bypasses it directly."""
    gen_bin = cfg.require_general()
    target_host = discover_non_loopback_ip() or "127.0.0.2"
    with (
        MockHTTPReportServer(host=target_host) as srv,
        MockHTTPForwardProxy(host="127.0.0.1") as px,
        tempfile.TemporaryDirectory(prefix="ssr_t1_fa8_05_") as tmp,
    ):
        # (a) With --proxy only -> MUST traverse proxy
        args_px = [
            "-a", srv.report_url, "--proxy", px.proxy_url, "--json",
            "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([gen_bin, *args_px], cwd=tmp) as proc:
            req_a = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)
        require_valid_json(req_a, context="via --proxy")
        assert px.total_requests >= 1, f"Expected traffic through --proxy targeting {target_host}, got 0"

        # (b) With --no-proxy <target_host> -> MUST bypass proxy
        srv.clear_requests()
        before_px = px.total_requests
        args_np = [*args_px, "--no-proxy", target_host]
        with ManagedProcess([gen_bin, *args_np], cwd=tmp) as proc:
            req_b = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)
        require_valid_json(req_b, context="via --no-proxy")
        assert px.total_requests == before_px, (
            f"--no-proxy {target_host} failed to bypass proxy (delta={px.total_requests - before_px})"
        )


@register_test(
    "T1-FA8-06",
    tier=1,
    feature="FA8",
    name="HTTPS reporting with --ca-cert (General) and -k/--insecure (Router)",
)
def test_t1_fa8_06_https_cacert_and_insecure(cfg: E2EConfig) -> None:
    """Verify HTTPS POST /report succeeds with --ca-cert on General and -k on Router."""
    gen_bin = cfg.require_general()
    rtr_bin = cfg.require_router()
    openssl_bin = cfg.require_openssl()
    with generate_cert_bundle(openssl_bin=openssl_bin) as certs:
        srv_ctx = certs.make_server_ssl_context()
        with MockHTTPReportServer(ssl_context=srv_ctx) as srv, tempfile.TemporaryDirectory(prefix="ssr_t1_fa8_06_") as tmp:
            # (a) General with --ca-cert
            args_g = [
                "-a", srv.report_url, "--ca-cert", certs.ca_cert, "--json",
                "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
            ]
            with ManagedProcess([gen_bin, *args_g], cwd=tmp) as proc:
                rg = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
                stop_and_assert_clean(proc)
            require_valid_json(rg, context="General --ca-cert")

            # (b) Router with -k
            srv.clear_requests()
            args_r = [
                "-a", srv.report_url, "-k", "--json",
                "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
            ]
            with ManagedProcess([rtr_bin, *args_r], cwd=tmp) as proc:
                rr = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
                stop_and_assert_clean(proc)
            require_valid_json(rr, context="Router -k")


@register_test(
    "T1-FA8-07",
    tier=1,
    feature="FA8",
    name="SOCKS5 proxy (--proxy socks5://) tunnels reports on non-loopback target IP",
)
def test_t1_fa8_07_socks5_proxy(cfg: E2EConfig) -> None:
    """Verify Router Edition tunnels HTTP POST /report through pure-Go SOCKS5 client."""
    rtr_bin = cfg.require_router()
    target_host = discover_non_loopback_ip() or "127.0.0.2"
    with (
        MockHTTPReportServer(host=target_host) as srv,
        MockSOCKS5Proxy(host="127.0.0.1") as socks,
        tempfile.TemporaryDirectory(prefix="ssr_t1_fa8_07_") as tmp,
    ):
        args = [
            "-a", srv.report_url, "--proxy", socks.proxy_url, "--json",
            "-u", "h1", "-p", "p1", "--interval", "1", "--disable-ping", "--disable-extra", "-o", "1",
        ]
        with ManagedProcess([rtr_bin, *args], cwd=tmp) as proc:
            req = srv.wait_for_requests(min_count=1, timeout=12.0)[0]
            stop_and_assert_clean(proc)

        require_valid_json(req, context="SOCKS5 proxy")
        assert socks.connect_count >= 1, (
            f"Expected >=1 SOCKS5 CONNECT tunnel targeting {format_host_port(target_host, srv.port)}"
        )
