"""
Pytest test suite for Weeks 9-10: Attack Chain Correlation Engine.
Tests correlation.graph, correlation.engine, SQLite incident persistence,
and end-to-end FastAPI /events -> /incidents pipeline.
"""

import asyncio
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).parent.parent))

from agent.main import app
from correlation.engine import CorrelationEngine, correlation_engine
from correlation.graph import AttackGraph, extract_entities, get_event_stage
from storage import repository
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


def test_extract_entities_and_stages():
    url_ev = LifeShieldEvent(
        event_type=EventType.URL_VISIT,
        source=EventSource.BROWSER_EXTENSION,
        user="alice",
        device="WIN-ALICE",
        data={"url": "http://login-verify-paypal.tk/auth"},
    )
    ents = extract_entities(url_ev)
    assert "login-verify-paypal.tk" in ents["domains"]
    assert "http://login-verify-paypal.tk/auth" in ents["urls"]
    assert "alice" in ents["users"]
    assert get_event_stage(url_ev.event_type) == "INITIAL_ACCESS"

    file_ev = LifeShieldEvent(
        event_type=EventType.FILE_DOWNLOAD,
        source=EventSource.FILE_COLLECTOR,
        user="alice",
        data={
            "filename": "invoice.pdf.exe",
            "path": "C:\\Users\\alice\\Downloads\\invoice.pdf.exe",
            "sha256": "abc123deadbeef",
        },
    )
    f_ents = extract_entities(file_ev)
    assert "invoice.pdf.exe" in f_ents["files"]
    assert "abc123deadbeef" in f_ents["hashes"]
    assert get_event_stage(file_ev.event_type) == "DELIVERY"


def test_attack_graph_construction():
    graph = AttackGraph(correlation_id="corr-test-1")
    e1 = LifeShieldEvent(
        event_type=EventType.URL_VISIT,
        source=EventSource.BROWSER_EXTENSION,
        user="bob",
        data={"url": "http://bad-dropper.xyz/payload.exe", "risk_score": 0.91},
    )
    e2 = LifeShieldEvent(
        event_type=EventType.FILE_CREATE,
        source=EventSource.FILE_COLLECTOR,
        user="bob",
        data={"filename": "payload.exe", "risk_score": 0.85},
    )
    graph.add_event(e1)
    graph.add_event(e2)

    g_dict = graph.to_dict()
    assert g_dict["correlation_id"] == "corr-test-1"
    assert f"event:{e1.event_id}" in graph.nodes
    assert f"event:{e2.event_id}" in graph.nodes
    assert "domain:bad-dropper.xyz" in graph.nodes
    assert "file:payload.exe" in graph.nodes
    assert any(
        edge["source"] == f"event:{e1.event_id}"
        and edge["target"] == f"event:{e2.event_id}"
        and edge["relation"] == "FOLLOWED_BY"
        for edge in g_dict["edges"]
    )


def test_five_step_attack_chain_correlation():
    """
    Simulates a 5-step attack:
      URL_VISIT -> BROWSER_DOWNLOAD -> FILE_CREATE -> PROCESS_START -> NETWORK_CONNECTION
    Verifies all 5 events share ONE correlation_id.
    """
    engine = CorrelationEngine(window_seconds=300, min_chain_length_for_incident=2)
    base_time = datetime.now(timezone.utc)

    e1 = LifeShieldEvent(
        timestamp=base_time,
        event_type=EventType.URL_VISIT,
        source=EventSource.BROWSER_EXTENSION,
        user="victim1",
        device="WIN-01",
        data={"url": "http://evil-c2-portal.top/login", "risk_score": 0.92},
    )
    e2 = LifeShieldEvent(
        timestamp=base_time + timedelta(seconds=5),
        event_type=EventType.BROWSER_DOWNLOAD,
        source=EventSource.BROWSER_EXTENSION,
        user="victim1",
        device="WIN-01",
        data={"url": "http://evil-c2-portal.top/dropper.exe", "filename": "dropper.exe"},
    )
    e3 = LifeShieldEvent(
        timestamp=base_time + timedelta(seconds=8),
        event_type=EventType.FILE_CREATE,
        source=EventSource.FILE_COLLECTOR,
        user="victim1",
        device="WIN-01",
        data={"filename": "dropper.exe", "sha256": "deadbeef001122", "file_risk_score": 0.88},
    )
    e4 = LifeShieldEvent(
        timestamp=base_time + timedelta(seconds=12),
        event_type=EventType.PROCESS_START,
        source=EventSource.WINDOWS_COLLECTOR,
        user="victim1",
        device="WIN-01",
        process="dropper.exe",
        data={"pid": 4242, "name": "dropper.exe", "parent_name": "explorer.exe"},
    )
    e5 = LifeShieldEvent(
        timestamp=base_time + timedelta(seconds=15),
        event_type=EventType.NETWORK_CONNECTION,
        source=EventSource.NETWORK_COLLECTOR,
        user="victim1",
        device="WIN-01",
        process="dropper.exe",
        data={"remote_ip": "198.51.100.77", "remote_port": 443},
    )

    cids = [engine.process_event(ev, persist=False) for ev in (e1, e2, e3, e4, e5)]
    assert len(set(cids)) == 1
    cid = cids[0]
    chain = engine.chains[cid]
    assert chain.event_count == 5
    assert chain.stages == ["INITIAL_ACCESS", "DELIVERY", "EXECUTION", "COMMAND_AND_CONTROL"]
    assert chain.max_risk_score == 0.92


def test_unrelated_events_stay_separate():
    engine = CorrelationEngine(window_seconds=300)
    now = datetime.now(timezone.utc)

    ev_a = LifeShieldEvent(
        timestamp=now,
        event_type=EventType.URL_VISIT,
        source=EventSource.BROWSER_EXTENSION,
        user="alice",
        device="PC-A",
        data={"url": "https://github.com/trending"},
    )
    ev_b = LifeShieldEvent(
        timestamp=now + timedelta(seconds=2),
        event_type=EventType.URL_VISIT,
        source=EventSource.BROWSER_EXTENSION,
        user="bob",
        device="PC-B",
        data={"url": "https://wikipedia.org/wiki/Python"},
    )

    cid_a = engine.process_event(ev_a, persist=False)
    cid_b = engine.process_event(ev_b, persist=False)
    assert cid_a != cid_b


def test_time_window_expiration():
    engine = CorrelationEngine(window_seconds=60)
    t0 = datetime.now(timezone.utc) - timedelta(seconds=120)
    t1 = datetime.now(timezone.utc)

    ev1 = LifeShieldEvent(
        timestamp=t0,
        event_type=EventType.DNS_QUERY,
        source=EventSource.NETWORK_COLLECTOR,
        user="alice",
        data={"domain": "expired-domain.com"},
    )
    ev2 = LifeShieldEvent(
        timestamp=t1,
        event_type=EventType.DNS_QUERY,
        source=EventSource.NETWORK_COLLECTOR,
        user="alice",
        data={"domain": "expired-domain.com"},
    )

    cid1 = engine.process_event(ev1, persist=False)
    cid2 = engine.process_event(ev2, persist=False)
    assert cid1 != cid2


def test_login_brute_force_correlation():
    engine = CorrelationEngine(window_seconds=300)
    now = datetime.now(timezone.utc)

    cids = []
    for i in range(4):
        ev = LifeShieldEvent(
            timestamp=now + timedelta(seconds=i * 3),
            event_type=EventType.LOGIN_FAILURE,
            source=EventSource.WINDOWS_COLLECTOR,
            user="corp_admin",
            device="DC-01",
            data={"source_ip": "203.0.113.55", "attempts": i + 1},
        )
        cids.append(engine.process_event(ev, persist=False))

    assert len(set(cids)) == 1
    chain = engine.chains[cids[0]]
    assert chain.event_count == 4
    assert "CREDENTIAL_ACCESS" in chain.stages


@pytest.mark.anyio
async def test_end_to_end_api_correlated_incident(client: AsyncClient):
    """
    Posts a multi-step attack over FastAPI /events and verifies a single
    correlated incident is materialized and retrievable via /incidents.
    """
    events = [
        {
            "event_type": "URL_VISIT",
            "source": "browser_extension",
            "user": "e2e_victim",
            "device": "WIN-E2E",
            "data": {"url": "http://paypal-secure-verify.tk/login?id=999"},
        },
        {
            "event_type": "FILE_DOWNLOAD",
            "source": "file_collector",
            "user": "e2e_victim",
            "device": "WIN-E2E",
            "data": {
                "filename": "e2e_invoice.pdf.exe",
                "path": "C:\\Users\\e2e_victim\\Downloads\\e2e_invoice.pdf.exe",
                "size_bytes": 14000,
                "entropy": 7.85,
                "is_double_extension": True,
                "referrer": "http://paypal-secure-verify.tk/login?id=999",
            },
        },
        {
            "event_type": "PROCESS_START",
            "source": "windows_collector",
            "user": "e2e_victim",
            "device": "WIN-E2E",
            "process": "e2e_invoice.pdf.exe",
            "data": {"pid": 7788, "name": "e2e_invoice.pdf.exe"},
        },
    ]

    event_ids = []
    for payload in events:
        resp = await client.post("/events", json=payload)
        assert resp.status_code == 202
        event_ids.append(resp.json()["event_id"])

    await asyncio.sleep(0.6)

    # All 3 saved events should share the exact same correlation_id
    saved_cids = []
    for eid in event_ids:
        r = await client.get(f"/events/{eid}")
        assert r.status_code == 200
        saved_cids.append(r.json()["correlation_id"])

    assert all(c is not None for c in saved_cids)
    assert len(set(saved_cids)) == 1
    shared_cid = saved_cids[0]

    # Verify /incidents lists it and /incidents/{correlation_id} returns full detail
    inc_list = await client.get("/incidents")
    assert inc_list.status_code == 200
    assert any(inc["correlation_id"] == shared_cid for inc in inc_list.json())

    inc_detail = await client.get(f"/incidents/{shared_cid}")
    assert inc_detail.status_code == 200
    detail = inc_detail.json()
    assert detail["incident"]["event_count"] == 3
    assert detail["incident"]["severity"] in ("HIGH", "CRITICAL")
    assert len(detail["events"]) == 3
    assert detail["incident"]["graph"]["node_count"] >= 5
