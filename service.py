"""
service.py
==========
Week 14 — Packaging & Hardening: Windows Background Service Wrapper.

Runs the complete LifeShield Endpoint Security Agent:
  1. FastAPI + Uvicorn API & 8-Station Pipeline Worker
  2. Station 1 Telemetry Collectors (Windows Login, Process, Filesystem, DNS, Network)

Usage:
  Standalone foreground mode (no admin required):
      python service.py --standalone

  Windows Service mode (run as Administrator):
      python service.py install
      python service.py start
      python service.py stop
      python service.py remove
"""

from __future__ import annotations

import logging
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Optional

import uvicorn

ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from collectors.filesystem.file_watcher import make_file_watcher_thread
from collectors.network.dns_collector import (
    make_dns_collector_thread,
    make_network_collector_thread,
)
from collectors.windows.login_collector import make_login_collector_thread
from collectors.windows.process_collector import make_process_collector_thread
from configs.loader import get_config

logger = logging.getLogger("lifeshield.service")


class LifeShieldRuntime:
    """Manages the lifecycle of the FastAPI server and all collector threads."""

    def __init__(self, start_collectors: bool = True):
        self.cfg = get_config()
        self.start_collectors = start_collectors
        self.stop_event = threading.Event()
        self.server: Optional[uvicorn.Server] = None
        self.server_thread: Optional[threading.Thread] = None
        self.collector_threads: list[threading.Thread] = []

    def _start_api_server(self) -> None:
        host = self.cfg["agent"]["host"]
        port = int(self.cfg["agent"]["port"])
        config = uvicorn.Config(
            "agent.main:app",
            host=host,
            port=port,
            log_level=str(self.cfg.get("logging", {}).get("level", "info")).lower(),
            access_log=False,
        )
        self.server = uvicorn.Server(config)
        self.server_thread = threading.Thread(
            target=self.server.run,
            name="lifeshield-uvicorn",
            daemon=True,
        )
        self.server_thread.start()
        logger.info("LifeShield API server started on http://%s:%s", host, port)

    def _start_collectors(self) -> None:
        if not self.start_collectors:
            return
        self.collector_threads = [
            make_login_collector_thread(self.stop_event),
            make_process_collector_thread(self.stop_event),
            make_file_watcher_thread(self.stop_event),
            make_dns_collector_thread(self.stop_event),
            make_network_collector_thread(self.stop_event),
        ]
        for t in self.collector_threads:
            t.start()
            logger.info("Started collector thread: %s", t.name)

    def start(self) -> None:
        """Start the API server and telemetry collector threads."""
        self.stop_event.clear()
        self._start_api_server()
        self._start_collectors()

    def stop(self, timeout: float = 10.0) -> None:
        """Signal all threads and Uvicorn server to shut down gracefully."""
        logger.info("Stopping LifeShield Runtime...")
        self.stop_event.set()
        if self.server is not None:
            self.server.should_exit = True
        if self.server_thread is not None and self.server_thread.is_alive():
            self.server_thread.join(timeout=timeout)
        for t in self.collector_threads:
            if t.is_alive():
                t.join(timeout=3.0)
        logger.info("LifeShield Runtime stopped.")


def run_standalone(start_collectors: bool = True) -> None:
    """Run LifeShield in foreground standalone mode until Ctrl-C / SIGTERM."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    runtime = LifeShieldRuntime(start_collectors=start_collectors)

    def _handle_signal(signum, frame):
        logger.info("Received signal %s; shutting down...", signum)
        runtime.stop()

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    runtime.start()
    while not runtime.stop_event.is_set():
        time.sleep(0.5)


try:
    import servicemanager
    import win32event
    import win32service
    import win32serviceutil

    HAS_WIN32_SERVICE = True
except ImportError:
    HAS_WIN32_SERVICE = False


if HAS_WIN32_SERVICE:

    class LifeShieldService(win32serviceutil.ServiceFramework):
        _svc_name_ = "LifeShieldAgent"
        _svc_display_name_ = "LifeShield AI Endpoint Security Agent"
        _svc_description_ = (
            "Local-first, privacy-preserving AI endpoint telemetry, "
            "correlation, and threat protection service."
        )

        def __init__(self, args):
            super().__init__(args)
            self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
            self.runtime = LifeShieldRuntime(start_collectors=True)

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            self.runtime.stop()
            win32event.SetEvent(self.hWaitStop)

        def SvcDoRun(self):
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED,
                (self._svc_name_, ""),
            )
            self.runtime.start()
            win32event.WaitForSingleObject(self.hWaitStop, win32event.INFINITE)


if __name__ == "__main__":
    if "--standalone" in sys.argv:
        run_standalone(start_collectors="--no-collectors" not in sys.argv)
    elif HAS_WIN32_SERVICE:
        if len(sys.argv) == 1:
            servicemanager.Initialize()
            servicemanager.PrepareToHostSingle(LifeShieldService)
            servicemanager.StartServiceCtrlDispatcher()
        else:
            win32serviceutil.HandleCommandLine(LifeShieldService)
    else:
        print("win32serviceutil not available; starting in standalone mode.")
        run_standalone()
