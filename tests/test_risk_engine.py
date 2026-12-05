"""
Pytest test suite for Week 11: Multi-Factor Risk Scoring Engine.
Tests risk.engine.RiskScoringEngine, temporal decay, SQLite persistence,
and end-to-end FastAPI /incidents/{correlation_id}/risk integration.
"""

import asyncio
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).parent.parent))

from agent.main import app
from correlation.engine import correlation_engine
from risk.engine import RiskScoringEngine
from storage.schema import EventSource, EventType, LifeShieldEvent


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


def test_benign_chain_low_risk():
    engine = RiskScoringEngine()
    now = datetime.now(timezone.utc)
    events = [
        LifeShieldEvent(
            timestamp=now,
            event_type=EventType.URL_VISIT,
            source=EventSource.BROWSER_EXTENSION,
            user="alice",
            data={"url": "https://docs.python.org", "risk_score": 0.05},
        ),
        LifeShieldEvent(
            timestamp=now + timedelta(seconds=2),
            event_type=EventType.DNS_QUERY,
            source=EventSource.NETWORK_COLLECTOR,
            user="alice",
            data={"domain": "docs.python.org"},
        ),
    ]
    res = engine.score_events(events, correlation_id="benign-1", now=now)
    assert res["composite_score"] <= 0.35
    assert res["severity"] in ("LOW", "MEDIUM")
    assert res["components"]["recency"] == pytest.approx(1.0, abs=0.01)


def test_multi_stage_attack_chain_high_risk():
    engine = RiskScoringEngine()
    now = datetime.now(timezone.utc)
    events = [
        LifeShieldEvent(
            timestamp=now,
            event_type=EventType.URL_VISIT,
            source=EventSource.BROWSER_EXTENSION,
            user="victim",
            data={"url": "http://paypal-login-verify.tk", "risk_score": 0.93},
        ),
        LifeShieldEvent(
            timestamp=now + timedelta(seconds=4),
            event_type=EventType.FILE_DOWNLOAD,
            source=EventSource.FILE_COLLECTOR,
            user="victim",
            data={"filename": "invoice.pdf.exe", "file_risk_score": 0.90},
        ),
        LifeShieldEvent(
            timestamp=now + timedelta(seconds=8),
            event_type=EventType.PROCESS_START,
            source=EventSource.WINDOWS_COLLECTOR,
            user="victim",
            process="invoice.pdf.exe",
            data={"pid": 5555, "name": "invoice.pdf.exe"},
        ),
        LifeShieldEvent(
            timestamp=now + timedelta(seconds=12),
            event_type=EventType.NETWORK_CONNECTION,
            source=EventSource.NETWORK_COLLECTOR,
            user="victim",
            process="invoice.pdf.exe",
            data={"remote_ip": "198.51.100.88", "remote_port": 443},
        ),
    ]
    res = engine.score_events(events, correlation_id="attack-1", now=now + timedelta(seconds=15))
    assert res["composite_score"] >= 0.80
    assert res["severity"] in ("HIGH", "CRITICAL")
    assert res["recommended_action"] in ("WARN", "STRONG_WARNING", "BLOCK")
    assert res["components"]["chain_depth"] >= 0.90
    assert len(res["breakdown"]["stages"]) == 4
    assert res["breakdown"]["ml_signal_count"] == 2


def test_temporal_decay_reduces_score():
    engine = RiskScoringEngine()
    t0 = datetime.now(timezone.utc) - timedelta(hours=1)
    events = [
        LifeShieldEvent(
            timestamp=t0,
            event_type=EventType.URL_VISIT,
            source=EventSource.BROWSER_EXTENSION,
            user="alice",
            data={"url": "http://bad.example.com", "risk_score": 0.70},
        ),
        LifeShieldEvent(
            timestamp=t0 + timedelta(seconds=5),
            event_type=EventType.FILE_CREATE,
            source=EventSource.FILE_COLLECTOR,
            user="alice",
            data={"filename": "bad.exe", "file_risk_score": 0.65},
        ),
    ]
    fresh = engine.score_events(events, now=t0 + timedelta(seconds=10))
    stale = engine.score_events(events, now=datetime.now(timezone.utc))

    assert fresh["components"]["recency"] > stale["components"]["recency"]
    assert fresh["composite_score"] > stale["composite_score"]


def test_brute_force_login_amplification():
    engine = RiskScoringEngine()
    now = datetime.now(timezone.utc)
    events = [
        LifeShieldEvent(
            timestamp=now + timedelta(seconds=i * 2),
            event_type=EventType.LOGIN_FAILURE,
            source=EventSource.WINDOWS_COLLECTOR,
            user="admin",
            data={"source_ip": "203.0.113.10"},
        )
        for i in range(5)
    ]
    res = engine.score_events(events, correlation_id="brute-1", now=now + timedelta(seconds=10))
    assert res["components"]["base_severity"] >= 0.90
    assert res["breakdown"]["login_failure_count"] == 5
    assert res["composite_score"] >= 0.40


@pytest.mark.anyio
async def test_end_to_end_api_risk_assessment(client: AsyncClient):
    """
    Posts a multi-step attack via POST /events and verifies the composite
    risk assessment is automatically saved and returned by /incidents/{cid}/risk.
    """
    payloads = [
        {
            "event_type": "URL_VISIT",
            "source": "browser_extension",
            "user": "risk_e2e_user",
            "device": "WIN-RISK-01",
            "data": {"url": "http://secure-update-account-verify.tk/login"},
        },
        {
            "event_type": "FILE_DOWNLOAD",
            "source": "file_collector",
            "user": "risk_e2e_user",
            "device": "WIN-RISK-01",
            "data": {
                "filename": "account_verify.pdf.exe",
                "path": "C:\\Users\\risk_e2e_user\\Downloads\\account_verify.pdf.exe",
                "size_bytes": 15000,
                "entropy": 7.9,
                "is_double_extension": True,
                "referrer": "http://secure-update-account-verify.tk/login",
            },
        },
        {
            "event_type": "PROCESS_START",
            "source": "windows_collector",
            "user": "risk_e2e_user",
            "device": "WIN-RISK-01",
            "process": "account_verify.pdf.exe",
            "data": {"pid": 9191, "name": "account_verify.pdf.exe"},
        },
    ]

    first_eid = None
    for p in payloads:
        r = await client.post("/events", json=p)
        assert r.status_code == 202
        if first_eid is None:
            first_eid = r.json()["event_id"]

    await asyncio.sleep(0.6)

    ev_resp = await client.get(f"/events/{first_eid}")
    assert ev_resp.status_code == 200
    cid = ev_resp.json()["correlation_id"]
    assert cid is not None

    risk_resp = await client.get(f"/incidents/{cid}/risk")
    assert risk_resp.status_code == 200
    risk = risk_resp.json()
    assert risk["correlation_id"] == cid
    assert risk["composite_score"] >= 0.75
    assert risk["severity"] in ("HIGH", "CRITICAL")
    assert risk["recommended_action"] in ("WARN", "STRONG_WARNING", "BLOCK")
    assert "ml_confidence" in risk["components"]

    # Also verify /incidents/{cid} includes risk_assessment
    inc_resp = await client.get(f"/incidents/{cid}")
    assert inc_resp.status_code == 200
    assert inc_resp.json()["risk_assessment"]["composite_score"] == risk["composite_score"]
