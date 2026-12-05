"""
Pytest test suite for Week 12: Decision & Response Layer (Stations 6 & 7).
Tests decision.policy, decision.response.toast, decision.response.quarantine,
and end-to-end FastAPI /decisions and /quarantine integration.
"""

import asyncio
import sys
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

sys.path.insert(0, str(Path(__file__).parent.parent))

from agent.main import app
from correlation.engine import correlation_engine
from decision.policy import DecisionPolicyEngine
from decision.response.quarantine import quarantine_file, restore_file
from decision.response.toast import send_toast_notification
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


def test_policy_action_thresholds():
    engine = DecisionPolicyEngine()
    assert engine.classify_action(0.10) == ("LOW", "ALLOW")
    assert engine.classify_action(0.45) == ("MEDIUM", "MONITOR")
    assert engine.classify_action(0.75) == ("HIGH", "WARN")
    assert engine.classify_action(0.88) == ("CRITICAL", "STRONG_WARNING")
    assert engine.classify_action(0.98) == ("CRITICAL", "BLOCK")


def test_toast_notification_dispatch():
    mock_proc = MagicMock()
    mock_proc.returncode = 0
    with patch("os.name", "nt"), patch("subprocess.run", return_value=mock_proc) as mock_run:
        ok = send_toast_notification("Test Alert", "Suspicious payload blocked", severity="CRITICAL")
        assert ok is True
        mock_run.assert_called_once()


def test_quarantine_and_restore_lifecycle():
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        src_file = tmp / "downloads" / "evil_invoice.pdf.exe"
        src_file.parent.mkdir(parents=True, exist_ok=True)
        src_file.write_bytes(b"MZ_FAKE_MALWARE_BYTES")

        qdir = tmp / "quarantine"
        rec = quarantine_file(
            file_path=src_file,
            reason="High risk double-extension executable",
            correlation_id="corr-q-test",
            quarantine_dir=qdir,
        )
        assert rec is not None
        assert rec["status"] == "QUARANTINED"
        assert not src_file.exists()
        assert Path(rec["quarantine_path"]).is_file()
        assert Path(rec["quarantine_path"]).name.endswith(".quar")

        # Verify restore brings file back
        restored = restore_file(rec["quarantine_id"])
        assert restored is True
        assert src_file.is_file()
        assert not Path(rec["quarantine_path"]).exists()
        db_rec = repository.get_quarantine_record_by_id(rec["quarantine_id"])
        assert db_rec["status"] == "RESTORED"


def test_policy_evaluate_and_act_quarantines_and_notifies():
    engine = DecisionPolicyEngine()
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        suspect = tmp / "dropper.exe"
        suspect.write_bytes(b"MZ_DROPPER")

        with patch("decision.policy.send_toast_notification", return_value=True) as mock_toast, \
             patch("decision.response.quarantine._get_quarantine_dir", return_value=tmp / "q"):
            res = engine.evaluate_and_act(
                risk_score=0.97,
                reason="Critical phishing dropper",
                correlation_id="corr-policy-1",
                event_id="ev-policy-1",
                file_path=str(suspect),
                persist=False,
                dispatch_responses=True,
            )

        assert res["action"] == "BLOCK"
        assert res["notified"] is True
        assert res["quarantined"] is True
        assert not suspect.exists()
        mock_toast.assert_called_once()


@pytest.mark.anyio
async def test_end_to_end_api_decision_and_quarantine(client: AsyncClient):
    """
    Posts a critical FILE_DOWNLOAD event pointing to a real temp file,
    verifying the pipeline records a BLOCK/STRONG_WARNING decision,
    quarantines the file, and exposes it via /decisions and /quarantine.
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        evil_file = tmp / "Downloads" / "urgent_payment.pdf.exe"
        evil_file.parent.mkdir(parents=True, exist_ok=True)
        evil_file.write_bytes(b"MZ" + b"\x90" * 500)

        payload = {
            "event_type": "FILE_DOWNLOAD",
            "source": "file_collector",
            "user": "dec_e2e_user",
            "device": "WIN-DEC-01",
            "data": {
                "filename": "urgent_payment.pdf.exe",
                "path": str(evil_file),
                "size_bytes": 12000,
                "entropy": 7.92,
                "is_double_extension": True,
            },
        }

        with patch("decision.policy.send_toast_notification", return_value=True), \
             patch("decision.response.quarantine._get_quarantine_dir", return_value=tmp / "q"):
            resp = await client.post("/events", json=payload)
            assert resp.status_code == 202
            await asyncio.sleep(0.5)

        dec_resp = await client.get("/decisions")
        assert dec_resp.status_code == 200
        decisions = dec_resp.json()
        assert len(decisions) >= 1
        latest_dec = decisions[0]
        assert latest_dec["action"] in ("STRONG_WARNING", "BLOCK")
        assert latest_dec["quarantined"] is True
        assert not evil_file.exists()

        q_resp = await client.get("/quarantine")
        assert q_resp.status_code == 200
        q_records = q_resp.json()
        assert any(r["original_path"] == str(evil_file.resolve()) for r in q_records)
