"""
Shared pytest configuration for LifeShield.
Prevents automated test runs from popping up real Windows desktop toast notifications.
"""

from unittest.mock import patch
import pytest


@pytest.fixture(autouse=True)
def _silence_desktop_toasts_during_tests():
    with patch("decision.policy.send_toast_notification", return_value=True):
        yield
