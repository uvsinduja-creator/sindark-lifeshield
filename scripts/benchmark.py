"""
scripts/benchmark.py
====================
Week 14 — Evaluation & Hardening: End-to-End Pipeline Benchmark.

Measures:
  * Event ingestion throughput (events/sec) across the 8-station pipeline
  * Per-request ingestion latency (avg, p50, p95, max ms)
  * Full pipeline drain time (EventBus -> ML -> Correlation -> Risk -> Decision -> SQLite)
  * Process memory footprint (RSS MB) and CPU time via psutil
"""

from __future__ import annotations

import asyncio
import gc
import statistics
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

import psutil
from httpx import ASGITransport, AsyncClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from agent.event_bus import event_bus
from agent.main import app
from correlation.engine import correlation_engine


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(len(sorted_vals) * pct))
    return sorted_vals[idx]


def _build_sample_events(n_events: int) -> list[dict]:
    templates = [
        {
            "event_type": "URL_VISIT",
            "source": "browser_extension",
            "user": "bench_user",
            "device": "BENCH-PC",
            "data": {"url": "https://en.wikipedia.org/wiki/Endpoint_security"},
        },
        {
            "event_type": "URL_VISIT",
            "source": "browser_extension",
            "user": "bench_user",
            "device": "BENCH-PC",
            "data": {"url": "http://secure-login-verify-paypal.tk/auth"},
        },
        {
            "event_type": "MESSAGE_ANALYSIS",
            "source": "manual",
            "user": "bench_user",
            "device": "BENCH-PC",
            "data": {"text": "Hey, let us meet at 3pm for coffee."},
        },
        {
            "event_type": "FILE_DOWNLOAD",
            "source": "file_collector",
            "user": "bench_user",
            "device": "BENCH-PC",
            "data": {
                "filename": "report.pdf",
                "size_bytes": 42000,
                "entropy": 4.2,
            },
        },
        {
            "event_type": "DNS_QUERY",
            "source": "network_collector",
            "user": "bench_user",
            "device": "BENCH-PC",
            "data": {"domain": "github.com", "record_type": "A", "resolved_data": ["140.82.121.4"]},
        },
    ]
    return [templates[i % len(templates)] for i in range(n_events)]


async def run_benchmark(n_events: int = 200) -> dict:
    """Execute end-to-end stress benchmark against an isolated temporary SQLite DB."""
    proc = psutil.Process()
    mem_before_mb = proc.memory_info().rss / (1024 * 1024)
    cpu_before = proc.cpu_times()

    correlation_engine.reset()
    payloads = _build_sample_events(n_events)
    latencies_ms: list[float] = []

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        tmp_db = Path(tmpdir) / "benchmark.db"
        with patch("storage.database.get_db_path", return_value=tmp_db), \
             patch("decision.policy.send_toast_notification", return_value=True):
            async with app.router.lifespan_context(app):
                async with AsyncClient(
                    transport=ASGITransport(app=app),
                    base_url="http://benchmark",
                ) as client:
                    t_start = time.perf_counter()
                    for payload in payloads:
                        t0 = time.perf_counter()
                        resp = await client.post("/events", json=payload)
                        assert resp.status_code == 202
                        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

                    # Wait for EventBus worker to drain all events through ML + Correlation + Risk
                    while event_bus.qsize > 0:
                        await asyncio.sleep(0.02)
                    await asyncio.sleep(0.1)

                    total_elapsed = time.perf_counter() - t_start
                    health = (await client.get("/health")).json()
        gc.collect()

    mem_after_mb = proc.memory_info().rss / (1024 * 1024)
    cpu_after = proc.cpu_times()
    cpu_used_s = (cpu_after.user - cpu_before.user) + (cpu_after.system - cpu_before.system)

    sorted_lat = sorted(latencies_ms)
    throughput = n_events / max(0.001, total_elapsed)

    return {
        "events_processed": n_events,
        "stored_events": health["stored_events"],
        "total_detections": health["total_detections"],
        "total_incidents": health["total_incidents"],
        "total_elapsed_seconds": round(total_elapsed, 3),
        "throughput_events_per_sec": round(throughput, 2),
        "latency_avg_ms": round(statistics.mean(sorted_lat), 3),
        "latency_p50_ms": round(_percentile(sorted_lat, 0.50), 3),
        "latency_p95_ms": round(_percentile(sorted_lat, 0.95), 3),
        "memory_before_mb": round(mem_before_mb, 2),
        "memory_after_mb": round(mem_after_mb, 2),
        "cpu_seconds": round(cpu_used_s, 3),
    }


def main() -> None:
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    results = asyncio.run(run_benchmark(n_events=n))
    print("\n=== LifeShield End-to-End Pipeline Benchmark ===")
    for k, v in results.items():
        print(f"  {k:28s}: {v}")
    print("================================================\n")


if __name__ == "__main__":
    main()
