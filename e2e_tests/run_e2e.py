#!/usr/bin/env python3
"""Opaque-box 4-Tier E2E Test Runner for stat_client_go.

Usage:
    python3 /home/antigravity/e2e_tests/run_e2e.py --tier <1|2|3|4|all> [options]

Zero silent skips: missing binaries or tools always record FAIL and exit non-zero.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections import Counter

# Ensure parent directory (/home/antigravity) is importable regardless of CWD
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from e2e_tests.lib.config import DEFAULT_PATHS, E2EConfig
from e2e_tests.lib.registry import (
    run_tests,
    select_tests,
    summarize_results,
    write_json_report,
)
import e2e_tests.tiers  # noqa: F401  (registers all 134 Tier 1-4 tests)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="run_e2e.py",
        description="Opaque-box 4-tier E2E test suite for stat_client_go (MT7620 Dual-Edition).",
    )
    p.add_argument(
        "--tier",
        choices=("1", "2", "3", "4", "5", "all"),
        default="all",
        help="Test tier to select (1, 2, 3, 4, 5, or all [Tiers 1-4]; default: all).",
    )
    p.add_argument(
        "--filter",
        dest="filter_pattern",
        default=None,
        help="Optional case-insensitive regex or substring filter on test_id/feature/name.",
    )
    p.add_argument(
        "--list",
        action="store_true",
        help="List matching tests with per-tier/per-feature summary and exit 0 without executing.",
    )
    p.add_argument(
        "--json-report",
        default=None,
        help="Write structured JSON execution report to this file path.",
    )
    p.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Verbose output including tracebacks on failure.",
    )
    p.add_argument(
        "--fail-fast",
        action="store_true",
        help="Stop execution immediately after the first failing test.",
    )

    # Path override flags (precedence: CLI flag > env var > PROJECT.md default)
    p.add_argument("--general-bin", default=None, help=f"Override GENERAL_BIN (default: {DEFAULT_PATHS['GENERAL_BIN']})")
    p.add_argument("--router-bin", default=None, help=f"Override ROUTER_BIN (default: {DEFAULT_PATHS['ROUTER_BIN']})")
    p.add_argument("--router-mipsle-bin", default=None, help=f"Override ROUTER_MIPSLE_BIN (default: {DEFAULT_PATHS['ROUTER_MIPSLE_BIN']})")
    p.add_argument("--router-mipsle-upx-bin", default=None, help=f"Override ROUTER_MIPSLE_UPX_BIN (default: {DEFAULT_PATHS['ROUTER_MIPSLE_UPX_BIN']})")
    p.add_argument("--general-mipsle-bin", default=None, help=f"Override GENERAL_MIPSLE_BIN (default: {DEFAULT_PATHS['GENERAL_MIPSLE_BIN']})")
    p.add_argument("--general-mipsle-upx-bin", default=None, help=f"Override GENERAL_MIPSLE_UPX_BIN (default: {DEFAULT_PATHS['GENERAL_MIPSLE_UPX_BIN']})")
    p.add_argument("--dist-dir", default=None, help=f"Override DIST_DIR (default: {DEFAULT_PATHS['DIST_DIR']})")
    p.add_argument("--scripts-dir", default=None, help=f"Override SCRIPTS_DIR (default: {DEFAULT_PATHS['SCRIPTS_DIR']})")
    p.add_argument("--stat-server-bin", default=None, help=f"Override STAT_SERVER_BIN (default: {DEFAULT_PATHS['STAT_SERVER_BIN']})")
    p.add_argument("--qemu-bin", default=None, help=f"Override QEMU_BIN (default: {DEFAULT_PATHS['QEMU_BIN']})")
    p.add_argument("--objdump-bin", default=None, help=f"Override OBJDUMP_BIN (default: {DEFAULT_PATHS['OBJDUMP_BIN']})")
    return p


def _print_list(tests) -> None:
    by_tier = Counter(tc.tier for tc in tests)
    by_tf = Counter((tc.tier, tc.feature) for tc in tests)
    for tc in tests:
        print(f"[T{tc.tier}] {tc.test_id:<11} ({tc.feature:<8}) {tc.name}")
    print("-" * 72)
    tier_parts = ", ".join(f"Tier {t}: {by_tier[t]}" for t in sorted(by_tier))
    print(f"Total listed: {len(tests)} ({tier_parts})")
    if by_tf:
        detail = ", ".join(f"T{t}/{f}={c}" for (t, f), c in sorted(by_tf.items()))
        print(f"Breakdown: {detail}")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = E2EConfig.from_env_and_args(args=args)
    if args.tier == "5":
        from e2e_tests.tiers.tier5_adversarial import select_tier5_tests

        tests = select_tier5_tests(filter_pattern=args.filter_pattern)
    else:
        tests = select_tests(tier=args.tier, filter_pattern=args.filter_pattern)

    if args.list:
        _print_list(tests)
        return 0

    if not tests:
        print(
            f"ERROR: No tests matched --tier {args.tier!r} --filter {args.filter_pattern!r}",
            file=sys.stderr,
        )
        return 2

    print(f"Running {len(tests)} E2E test(s) [tier={args.tier}, filter={args.filter_pattern or '*'}]")
    results = run_tests(tests, cfg, verbose=args.verbose, fail_fast=args.fail_fast)
    summary = summarize_results(results)

    if args.json_report:
        write_json_report(args.json_report, results, cfg)

    print("=" * 72)
    print(
        f"E2E SUMMARY: total={summary['total']} passed={summary['passed']} "
        f"failed={summary['failed']} skipped={summary['skipped']} "
        f"duration={summary['total_duration_s']:.2f}s"
    )
    for tk, stats in sorted(summary["by_tier"].items()):
        print(f"  {tk}: total={stats['total']} passed={stats['passed']} failed={stats['failed']}")

    return 0 if (summary["failed"] == 0 and summary["total"] > 0) else 1


if __name__ == "__main__":
    sys.exit(main())
