"""
Pytest test suite for Week 13: Local LLM Explanation Layer (Station 8 — Explain).
Tests llm.ollama_client.OllamaExplainer (live Ollama mock + offline fallback)
and FastAPI /incidents/{correlation_id}/explain endpoint + caching.
"""

import asyncio
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).parent.parent))

from agent.main import app
from correlation.engine import correlation_engine
from llm.ollama_client import OllamaExplainer
from storage import repository


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
async def client():
    """AsyncClient fixture entering app lifespan context manager."""
    correlation_engine.reset()
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
            yield ac


def test_ollama_explainer_live_mock():
    explainer = OllamaExplainer()
    incident = {
        "correlation_id": "corr-llm-1",
        "title": "Attack Chain: INITIAL_ACCESS -> DELIVERY (2 events)",
        "severity": "HIGH",
        "max_risk_score": 0.85,
        "event_count": 2,
        "stages": ["INITIAL_ACCESS", "DELIVERY"],
        "entities": {
            "domains": ["evil-phish.tk"],
            "files": ["invoice.pdf.exe"],
        },
    }
    risk = {"composite_score": 0.86, "recommended_action": "STRONG_WARNING"}

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "response": "A user visited evil-phish.tk and downloaded invoice.pdf.exe. Quarantine the file immediately."
    }

    with patch("requests.post", return_value=mock_resp) as mock_post:
        res = explainer.explain_incident(incident, risk=risk, persist=False)

    assert res["provider"] == "ollama"
    assert "evil-phish.tk" in res["explanation"]
    mock_post.assert_called_once()


def test_ollama_explainer_offline_fallback():
    explainer = OllamaExplainer()
    incident = {
        "correlation_id": "corr-llm-2",
        "title": "Attack Chain: INITIAL_ACCESS -> DELIVERY -> EXECUTION",
        "severity": "CRITICAL",
        "max_risk_score": 0.94,
        "event_count": 3,
        "stages": ["INITIAL_ACCESS", "DELIVERY", "EXECUTION"],
        "entities": {
            "domains": ["bad-c2.top"],
            "files": ["dropper.exe"],
            "processes": ["dropper.exe"],
        },
    }
    risk = {"composite_score": 0.94, "recommended_action": "BLOCK"}

    with patch("requests.post", side_effect=requests.ConnectionError("Connection refused")):
        res = explainer.explain_incident(incident, risk=risk, persist=False)

    assert res["provider"] == "local_template"
    assert "CRITICAL" in res["explanation"]
    assert "bad-c2.top" in res["explanation"]
    assert "quarantine" in res["explanation"].lower()


@pytest.mark.anyio
async def test_end_to_end_api_explain_incident(client: AsyncClient):
    """
    Posts a multi-step phishing + download chain, then calls
    POST /incidents/{cid}/explain and verifies explanation is generated,
    cached in SQLite, and returned on subsequent GET requests.
    """
    events = [
        {
            "event_type": "URL_VISIT",
            "source": "browser_extension",
            "user": "explain_user",
            "device": "WIN-EXP-01",
            "data": {"url": "http://verify-bank-login.tk/auth"},
        },
        {
            "event_type": "FILE_DOWNLOAD",
            "source": "file_collector",
            "user": "explain_user",
            "device": "WIN-EXP-01",
            "data": {
                "filename": "bank_statement.pdf.exe",
                "size_bytes": 13500,
                "entropy": 7.82,
                "is_double_extension": True,
                "referrer": "http://verify-bank-login.tk/auth",
            },
        },
    ]

    first_eid = None
    for p in events:
        r = await client.post("/events", json=p)
        assert r.status_code == 202
        if first_eid is None:
            first_eid = r.json()["event_id"]

    await asyncio.sleep(0.6)

    ev_resp = await client.get(f"/events/{first_eid}")
    cid = ev_resp.json()["correlation_id"]
    assert cid is not None

    mock_ollama_resp = MagicMock()
    mock_ollama_resp.status_code = 200
    mock_ollama_resp.json.return_value = {
        "response": "A user visited verify-bank-login.tk and downloaded bank_statement.pdf.exe."
    }

    with patch("requests.post", return_value=mock_ollama_resp):
        exp_resp = await client.post(f"/incidents/{cid}/explain")
    assert exp_resp.status_code == 200
    exp = exp_resp.json()
    assert exp["correlation_id"] == cid
    assert exp["provider"] == "ollama"
    assert len(exp["explanation"]) > 20

    # Cached retrieval should work without hitting Ollama again
    with patch("requests.post", side_effect=AssertionError("Should not call Ollama on cache hit")):
        cached_resp = await client.get(f"/incidents/{cid}/explain")
    assert cached_resp.status_code == 200
    assert cached_resp.json()["explanation"] == exp["explanation"]
