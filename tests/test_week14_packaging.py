"""
Pytest test suite for Week 14: Packaging, Hardening & Benchmark Evaluation.
Tests service.LifeShieldRuntime, Windows Service class definition,
and scripts.benchmark.run_benchmark.
"""

import asyncio
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

import service
from scripts.benchmark import run_benchmark


def test_lifeshield_runtime_start_and_stop():
    """Verify LifeShieldRuntime starts uvicorn + collectors and stops cleanly."""
    mock_server = MagicMock()
    mock_server.run = MagicMock()

    with patch("service.uvicorn.Server", return_value=mock_server), \
         patch("service.make_login_collector_thread", return_value=MagicMock(name="t1", is_alive=lambda: False)), \
         patch("service.make_process_collector_thread", return_value=MagicMock(name="t2", is_alive=lambda: False)), \
         patch("service.make_file_watcher_thread", return_value=MagicMock(name="t3", is_alive=lambda: False)), \
         patch("service.make_dns_collector_thread", return_value=MagicMock(name="t4", is_alive=lambda: False)), \
         patch("service.make_network_collector_thread", return_value=MagicMock(name="t5", is_alive=lambda: False)):
        rt = service.LifeShieldRuntime(start_collectors=True)
        rt.start()
        assert len(rt.collector_threads) == 5
        assert rt.server is mock_server
        rt.stop(timeout=1.0)
        assert rt.stop_event.is_set() is True
        assert mock_server.should_exit is True


def test_win32_service_class_defined_on_windows():
    if service.HAS_WIN32_SERVICE:
        assert hasattr(service, "LifeShieldService")
        assert service.LifeShieldService._svc_name_ == "LifeShieldAgent"


def test_benchmark_pipeline_under_load():
    """Run a 50-event benchmark and verify all events are processed cleanly."""
    results = asyncio.run(run_benchmark(n_events=50))
    assert results["events_processed"] == 50
    assert results["stored_events"] == 50
    assert results["throughput_events_per_sec"] > 5.0
    assert results["latency_avg_ms"] < 500.0
