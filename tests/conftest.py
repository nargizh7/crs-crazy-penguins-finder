import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


import pytest


@pytest.fixture(autouse=True)
def _no_cost_margin_by_default(monkeypatch):
    """Allocator tests price against the whole key unless they test the margin."""
    monkeypatch.setenv("CRS_COST_MARGIN_USD", "0")
