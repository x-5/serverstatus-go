"""Test registry, decorator, execution engine, and JSON report generator."""

from __future__ import annotations

import json
import os
import re
import sys
import time
import traceback
from dataclasses import dataclass
from typing import Callable, Optional, Sequence

from .config import E2EConfig


@dataclass(frozen=True)
class TestCase:
    """Single registered opaque-box E2E test case."""

    test_id: str
    tier: int
    feature: str
    name: str
    description: str
    fn: Callable[[E2EConfig], None]


@dataclass
class TestResult:
    """Outcome of executing a single TestCase (strict PASS or FAIL — never SKIP)."""

    test_id: str
    tier: int
    feature: str
    name: str
    status: str  # "PASS" | "FAIL"
    duration_s: float
    error: str = ""
    tb: str = ""


_REGISTRY: list[TestCase] = []
_SEEN_IDS: set[str] = set()


def register_test(
    test_id: str,
    tier: int,
    feature: str,
    name: str,
    description: str = "",
) -> Callable[[Callable[[E2EConfig], None]], Callable[[E2EConfig], None]]:
    """Register an E2E test function in the global ordered registry."""
    if tier not in (1, 2, 3, 4):
        raise ValueError(f"Invalid tier {tier!r} for {test_id}; expected 1..4")
    if test_id in _SEEN_IDS:
        raise ValueError(f"Duplicate test_id registered: {test_id!r}")

    def decorator(fn: Callable[[E2EConfig], None]) -> Callable[[E2EConfig], None]:
        _SEEN_IDS.add(test_id)
        doc_lines = (fn.__doc__ or "").strip().splitlines()
        desc = description or (doc_lines[0] if doc_lines else "")
        _REGISTRY.append(
            TestCase(
                test_id=test_id,
                tier=tier,
                feature=feature,
                name=name,
                description=desc,
                fn=fn,
            )
        )
        return fn

    return decorator


def all_registered_tests() -> list[TestCase]:
    """Return all registered tests in registration order."""
    return list(_REGISTRY)


def select_tests(
    tier: str = "all",
    filter_pattern: Optional[str] = None,
) -> list[TestCase]:
    """Filter registered tests by tier ('1'|'2'|'3'|'4'|'all') and optional regex/substring."""
    tier_norm = str(tier).strip().lower()
    if tier_norm == "all":
        selected = list(_REGISTRY)
    elif tier_norm in ("1", "2", "3", "4"):
        tier_num = int(tier_norm)
        selected = [tc for tc in _REGISTRY if tc.tier == tier_num]
    else:
        raise ValueError(f"Unsupported tier {tier!r}; expected 1, 2, 3, 4, or all")

    if filter_pattern:
        try:
            rx = re.compile(filter_pattern, re.IGNORECASE)
        except re.error:
            rx = re.compile(re.escape(filter_pattern), re.IGNORECASE)
        selected = [
            tc
            for tc in selected
            if rx.search(tc.test_id)
            or rx.search(tc.feature)
            or rx.search(tc.name)
            or rx.search(tc.description)
        ]
    return selected


def run_tests(
    tests: Sequence[TestCase],
    cfg: E2EConfig,
    *,
    verbose: bool = False,
    fail_fast: bool = False,
    stream=None,
) -> list[TestResult]:
    """Execute selected tests sequentially and return strict PASS/FAIL results."""
    out = sys.stdout if stream is None else stream
    results: list[TestResult] = []
    total = len(tests)
    for idx, tc in enumerate(tests, 1):
        if verbose:
            out.write(f"[{idx}/{total}] RUN  {tc.test_id} ({tc.feature}) — {tc.name}\n")
            out.flush()
        t0 = time.monotonic()
        try:
            tc.fn(cfg)
            dt = time.monotonic() - t0
            res = TestResult(
                test_id=tc.test_id,
                tier=tc.tier,
                feature=tc.feature,
                name=tc.name,
                status="PASS",
                duration_s=round(dt, 4),
            )
            out.write(f"[{idx}/{total}] PASS {tc.test_id} ({dt:.2f}s) — {tc.name}\n")
            out.flush()
        except BaseException as exc:
            if isinstance(exc, KeyboardInterrupt):
                raise
            dt = time.monotonic() - t0
            tb_str = traceback.format_exc()
            err_msg = f"{type(exc).__name__}: {exc}"
            res = TestResult(
                test_id=tc.test_id,
                tier=tc.tier,
                feature=tc.feature,
                name=tc.name,
                status="FAIL",
                duration_s=round(dt, 4),
                error=err_msg,
                tb=tb_str,
            )
            out.write(f"[{idx}/{total}] FAIL {tc.test_id} ({dt:.2f}s) — {tc.name}\n")
            out.write(f"    ERROR: {err_msg}\n")
            if verbose:
                for line in tb_str.rstrip().splitlines():
                    out.write(f"    | {line}\n")
            out.flush()
            results.append(res)
            if fail_fast:
                break
            continue
        results.append(res)
    return results


def summarize_results(results: Sequence[TestResult]) -> dict:
    """Compute aggregate PASS/FAIL counts by overall, tier, and feature."""
    passed = sum(1 for r in results if r.status == "PASS")
    failed = sum(1 for r in results if r.status != "PASS")
    by_tier: dict[str, dict[str, int]] = {}
    by_feature: dict[str, dict[str, int]] = {}
    for r in results:
        tk = f"tier{r.tier}"
        by_tier.setdefault(tk, {"total": 0, "passed": 0, "failed": 0})
        by_tier[tk]["total"] += 1
        by_tier[tk]["passed" if r.status == "PASS" else "failed"] += 1

        by_feature.setdefault(r.feature, {"total": 0, "passed": 0, "failed": 0})
        by_feature[r.feature]["total"] += 1
        by_feature[r.feature]["passed" if r.status == "PASS" else "failed"] += 1

    return {
        "total": len(results),
        "passed": passed,
        "failed": failed,
        "skipped": 0,
        "total_duration_s": round(sum(r.duration_s for r in results), 4),
        "by_tier": by_tier,
        "by_feature": by_feature,
    }


def write_json_report(
    report_path: str,
    results: Sequence[TestResult],
    cfg: E2EConfig,
) -> None:
    """Write structured JSON execution report."""
    parent = os.path.dirname(os.path.abspath(report_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    summary = summarize_results(results)
    payload = {
        "summary": summary,
        "config": {
            "general_bin": cfg.general_bin,
            "router_bin": cfg.router_bin,
            "router_mipsle_bin": cfg.router_mipsle_bin,
            "router_mipsle_upx_bin": cfg.router_mipsle_upx_bin,
            "general_mipsle_bin": cfg.general_mipsle_bin,
            "general_mipsle_upx_bin": cfg.general_mipsle_upx_bin,
            "dist_dir": cfg.dist_dir,
            "scripts_dir": cfg.scripts_dir,
            "stat_server_bin": cfg.stat_server_bin,
            "qemu_bin": cfg.qemu_bin,
            "objdump_bin": cfg.objdump_bin,
        },
        "tests": [
            {
                "test_id": r.test_id,
                "tier": r.tier,
                "feature": r.feature,
                "name": r.name,
                "status": r.status,
                "duration_s": r.duration_s,
                "error": r.error,
            }
            for r in results
        ],
    }
    with open(report_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
