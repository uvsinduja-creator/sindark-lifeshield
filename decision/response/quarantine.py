"""
decision/response/quarantine.py
================================
Station 7 — Act: Safe File Quarantine & Restoration.

Isolates malicious or high-risk downloaded files by moving them into
the configured quarantine directory with a `.quar` extension so they
cannot be accidentally executed, while logging metadata in SQLite for
auditing and optional restoration.
"""

from __future__ import annotations

import hashlib
import logging
import shutil
from pathlib import Path
from typing import Any, Optional
from uuid import uuid4

from configs.loader import get_config
from storage import repository

logger = logging.getLogger(__name__)


def _get_quarantine_dir(quarantine_dir: Optional[str | Path] = None) -> Path:
    if quarantine_dir is not None:
        qdir = Path(quarantine_dir)
    else:
        cfg = get_config()
        qdir = Path(cfg.get("decision", {}).get("quarantine_dir", "./quarantine"))
    qdir.mkdir(parents=True, exist_ok=True)
    return qdir


def _sha256_file(path: Path) -> Optional[str]:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while chunk := f.read(65536):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None


def quarantine_file(
    file_path: str | Path,
    reason: str,
    correlation_id: Optional[str] = None,
    quarantine_dir: Optional[str | Path] = None,
) -> Optional[dict[str, Any]]:
    """
    Safely move `file_path` into the quarantine directory with a `.quar` suffix.
    Returns the quarantine record dict, or None if the file does not exist / cannot be moved.
    """
    src = Path(file_path)
    if not src.is_file():
        logger.warning("Cannot quarantine missing file: %s", src)
        return None

    qdir = _get_quarantine_dir(quarantine_dir)
    qdir.mkdir(parents=True, exist_ok=True)
    qid = str(uuid4())
    sha256 = _sha256_file(src)
    dest = qdir / f"{qid}_{src.name}.quar"

    try:
        shutil.move(str(src), str(dest))
    except Exception as exc:
        logger.error("Failed to quarantine %s: %s", src, exc)
        return None

    repository.save_quarantine_record(
        quarantine_id=qid,
        original_path=str(src.resolve()),
        quarantine_path=str(dest.resolve()),
        sha256=sha256,
        reason=reason,
        correlation_id=correlation_id,
        status="QUARANTINED",
    )
    logger.warning("Quarantined file %s -> %s (id=%s)", src, dest, qid)

    return {
        "quarantine_id": qid,
        "original_path": str(src),
        "quarantine_path": str(dest),
        "sha256": sha256,
        "reason": reason,
        "correlation_id": correlation_id,
        "status": "QUARANTINED",
    }


def restore_file(quarantine_id: str) -> bool:
    """
    Restore a previously quarantined file back to its original path.
    Returns True on success, False if record or quarantined file is missing.
    """
    rec = repository.get_quarantine_record_by_id(quarantine_id)
    if not rec or rec.get("status") != "QUARANTINED":
        return False

    qpath = Path(rec["quarantine_path"])
    orig_path = Path(rec["original_path"])
    if not qpath.is_file():
        return False

    orig_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(qpath), str(orig_path))
    repository.update_quarantine_status(quarantine_id, "RESTORED")
    logger.info("Restored quarantined file %s -> %s", quarantine_id, orig_path)
    return True
