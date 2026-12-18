"""Közös pytest fixture-ök a SRWE labor tesztekhez."""
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


@pytest.fixture(scope="session")
def root() -> Path:
    return ROOT


@pytest.fixture(scope="session")
def inventory() -> dict:
    return yaml.safe_load((ROOT / "inventory.yml").read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def baseline() -> dict:
    return yaml.safe_load((ROOT / "configs" / "baseline.yml").read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def mitigations() -> dict:
    return yaml.safe_load((ROOT / "configs" / "mitigations.yml").read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def reset() -> dict:
    return yaml.safe_load((ROOT / "configs" / "reset.yml").read_text(encoding="utf-8"))
