import os
import sys
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parents[1]
REPO = APP.parents[1]
sys.path.insert(0, str(APP))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["NEXORIS_CATALOG_DIR"] = str(REPO / "tools" / "catalog")


@pytest.fixture
def catalog():
    from nexoris_cc.catalog import load_catalog
    return load_catalog(REPO / "tools" / "catalog")


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    from nexoris_cc.db import Database
    d = Database(tmp_path / "test.db")
    yield d
    d.close()


@pytest.fixture
def helper():
    import importlib.util
    from importlib.machinery import SourceFileLoader
    loader = SourceFileLoader("nexoris_helper", str(APP / "helper" / "nexoris-helper"))
    spec = importlib.util.spec_from_loader("nexoris_helper", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module
