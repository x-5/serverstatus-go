"""Tier 1 Feature Coverage tests for FA9 (Multi-Arch Static ELFs, Zero-COP1, Router Scripts, Checksums)."""

from __future__ import annotations

import os

from ..lib.config import E2EConfig
from ..lib.elf_audit import (
    MULTI_ARCH_SPECS,
    assert_elf_matches_arch,
    audit_mips_zero_cop1,
    audit_shell_script,
    parse_elf,
    verify_sha256sums,
)
from ..lib.registry import register_test


@register_test(
    "T1-FA9-01",
    tier=1,
    feature="FA9",
    name="All 6 core deliverables exist, are executable ELFs, and UPX shrinks MT7620 binaries",
)
def test_t1_fa9_01_core_binaries_and_upx_compression(cfg: E2EConfig) -> None:
    """Verify all 6 core binaries exist as executable ELFs and UPX versions are smaller than Raw."""
    gen_amd64 = cfg.require_general()
    rtr_amd64 = cfg.require_router()
    rtr_raw = cfg.require_router_mipsle()
    rtr_upx = cfg.require_router_mipsle_upx()
    gen_raw = cfg.require_general_mipsle()
    gen_upx = cfg.require_general_mipsle_upx()

    for label, path in (
        ("GENERAL_BIN", gen_amd64),
        ("ROUTER_BIN", rtr_amd64),
        ("ROUTER_MIPSLE_BIN", rtr_raw),
        ("ROUTER_MIPSLE_UPX_BIN", rtr_upx),
        ("GENERAL_MIPSLE_BIN", gen_raw),
        ("GENERAL_MIPSLE_UPX_BIN", gen_upx),
    ):
        info = parse_elf(path)
        assert info.size_bytes > 0 and info.has_pt_load, f"{label}: invalid ELF"

    assert os.path.getsize(rtr_upx) < os.path.getsize(rtr_raw), (
        f"ROUTER UPX ({os.path.getsize(rtr_upx)}) not smaller than Raw ({os.path.getsize(rtr_raw)})"
    )
    assert os.path.getsize(gen_upx) < os.path.getsize(gen_raw), (
        f"GENERAL UPX ({os.path.getsize(gen_upx)}) not smaller than Raw ({os.path.getsize(gen_raw)})"
    )


@register_test(
    "T1-FA9-02",
    tier=1,
    feature="FA9",
    name="Full 20-binary multi-arch matrix is 100% statically linked (zero PT_INTERP / raw PT_DYNAMIC)",
)
def test_t1_fa9_02_multi_arch_static_linking(cfg: E2EConfig) -> None:
    """Verify every {router,general} x 10-arch binary in DIST_DIR has zero PT_INTERP (and zero PT_DYNAMIC on raw)."""
    dist_dir = cfg.require_dist_dir()
    for edition in ("router", "general"):
        for spec in MULTI_ARCH_SPECS:
            fname = f"stat_client-{edition}-{spec.suffix}"
            path = cfg.require_binary(os.path.join(dist_dir, fname), fname)
            info = parse_elf(path)
            assert info.has_pt_load, f"{fname}: missing PT_LOAD"
            assert not info.has_pt_interp, f"{fname}: dynamically linked (PT_INTERP present)"
            if not spec.is_upx:
                assert not info.has_pt_dynamic, f"{fname}: raw static binary contains PT_DYNAMIC"


@register_test(
    "T1-FA9-03",
    tier=1,
    feature="FA9",
    name="Full 20-binary multi-arch ELF headers match exact (class, endian, e_machine) specs",
)
def test_t1_fa9_03_multi_arch_elf_headers(cfg: E2EConfig) -> None:
    """Verify exact EI_CLASS, EI_DATA, e_machine, UPX marker, and MIPS32 soft-float e_flags across all 20 ELFs."""
    dist_dir = cfg.require_dist_dir()
    for edition in ("router", "general"):
        for spec in MULTI_ARCH_SPECS:
            fname = f"stat_client-{edition}-{spec.suffix}"
            path = cfg.require_binary(os.path.join(dist_dir, fname), fname)
            info = parse_elf(path)
            assert_elf_matches_arch(info, spec, label=fname)


@register_test(
    "T1-FA9-04",
    tier=1,
    feature="FA9",
    name="MT7620 Raw binaries contain ZERO MIPS COP1 hard-float instructions (objdump audit)",
)
def test_t1_fa9_04_mt7620_zero_cop1(cfg: E2EConfig) -> None:
    """Disassemble both Raw MT7620 binaries with OBJDUMP_BIN and assert 0 COP1 hard-float instructions."""
    rtr_raw = cfg.require_router_mipsle()
    gen_raw = cfg.require_general_mipsle()
    objdump_bin = cfg.require_objdump()

    for label, path in (("ROUTER_MIPSLE_BIN", rtr_raw), ("GENERAL_MIPSLE_BIN", gen_raw)):
        res = audit_mips_zero_cop1(path, objdump_bin, min_instructions=1000)
        assert res.total_instructions >= 1000 and len(res.violations) == 0, (
            f"{label} COP1 audit failed: {len(res.violations)} violations"
        )


@register_test(
    "T1-FA9-05",
    tier=1,
    feature="FA9",
    name="OpenWrt procd init script passes sh -n and contains required procd lifecycle markers",
)
def test_t1_fa9_05_openwrt_procd_script(cfg: E2EConfig) -> None:
    """Verify scripts/openwrt/stat_client.init syntax and OpenWrt procd service structure."""
    scripts_dir = cfg.require_scripts_dir()
    sh_bin = cfg.require_sh()
    init_path = os.path.join(scripts_dir, "openwrt", "stat_client.init")
    audit_shell_script(
        init_path,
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


@register_test(
    "T1-FA9-06",
    tier=1,
    feature="FA9",
    name="Padavan startup script (sh -n) and DIST_DIR/SHA256SUMS.txt checksum verification",
)
def test_t1_fa9_06_padavan_script_and_sha256sums(cfg: E2EConfig) -> None:
    """Verify scripts/padavan/start_stat_client.sh syntax and every SHA-256 entry in SHA256SUMS.txt."""
    scripts_dir = cfg.require_scripts_dir()
    dist_dir = cfg.require_dist_dir()
    sh_bin = cfg.require_sh()

    padavan_path = os.path.join(scripts_dir, "padavan", "start_stat_client.sh")
    audit_shell_script(
        padavan_path,
        sh_bin=sh_bin,
        require_posix_no_crlf=True,
        required_shebang_prefix="#!/bin/sh",
        required_markers=("stat_client",),
    )

    core_names = (
        os.path.basename(cfg.general_bin),
        os.path.basename(cfg.router_bin),
        os.path.basename(cfg.router_mipsle_bin),
        os.path.basename(cfg.router_mipsle_upx_bin),
        os.path.basename(cfg.general_mipsle_bin),
        os.path.basename(cfg.general_mipsle_upx_bin),
    )
    entries = verify_sha256sums(dist_dir, required_files=core_names)
    assert len(entries) >= len(core_names)
