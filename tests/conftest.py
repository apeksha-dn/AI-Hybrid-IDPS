"""
Shared pytest fixtures.

Critically: sets IDPS_DB_PATH to a temp file BEFORE importing api.main, so the
test suite never touches the real project's database/idps.db.
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

_TEST_DB_DIR = tempfile.mkdtemp(prefix="idps_test_db_")
os.environ["IDPS_DB_PATH"] = str(Path(_TEST_DB_DIR) / "test_idps.db")

from fastapi.testclient import TestClient  # noqa: E402
from config.settings import get_config  # noqa: E402


@pytest.fixture(scope="session")
def config():
    return get_config()


@pytest.fixture(scope="session")
def client():
    """A single TestClient for the whole session (startup event runs once,
    loading whatever models are currently present in models/)."""
    from api.main import app
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="session")
def models_loaded_status(client):
    """Fetch /models once so individual detector tests can check whether a
    real trained model is present and skip themselves gracefully if not."""
    resp = client.get("/models")
    assert resp.status_code == 200
    return resp.json()["models"]
