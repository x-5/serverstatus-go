"""Registration entrypoint importing all Tier 1-4 E2E test modules in canonical order."""

from __future__ import annotations

import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

# Register tier modules only when imported via the canonical e2e_tests.tiers package
# (prevents duplicate-ID errors or relative-import failures during `unittest discover -s e2e_tests`).
if __name__ == "e2e_tests.tiers":
    from . import (  # noqa: F401
        tier1_artifacts,
        tier1_edition_cli,
        tier1_metrics_net,
        tier1_protocols,
        tier2_boundaries,
        tier3_pairwise,
        tier4_scenarios,
    )
