from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
OLD_DIR = EXAMPLES / "harbor-shop-1.4.0"
NEW_DIR = EXAMPLES / "harbor-shop-1.5.0"
FORMATS = ["bom.cdx.json", "bom.cdx.xml", "bom.spdx.json", "bom.spdx"]


@pytest.fixture
def old_path():
    return OLD_DIR / "bom.cdx.json"


@pytest.fixture
def new_path():
    return NEW_DIR / "bom.cdx.json"
