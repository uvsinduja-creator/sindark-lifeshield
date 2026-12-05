"""
Shared pytest configuration for LifeShield.
1. Isolates all pytest runs to a temporary SQLite database so tests never
   pollute the production ./lifeshield.db shown in the dashboard.
2. Silences real Windows desktop toast popups during automated test runs.
"""

import gc
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest


@pytest.fixture(scope="session", autouse=True)
def _isolated_test_database():
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        test_db = Path(tmpdir) / "lifeshield_test.db"
        with patch("storage.database.get_db_path", return_value=test_db):
            yield
        gc.collect()


@pytest.fixture(autouse=True)
def _silence_desktop_toasts_during_tests():
    with patch("decision.policy.send_toast_notification", return_value=True):
        yield
