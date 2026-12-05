"""
Repository module for LifeShield storage layer.
Provides functions to save and retrieve events and threat detections from SQLite database.
"""
import sys
import json
from pathlib import Path
from typing import Optional, List, Dict, Any
from datetime import datetime, timezone
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).parent.parent))

from storage.database import get_connection, init_db
from storage.schema import LifeShieldEvent, EventType, EventSource


def save_event(event: LifeShieldEvent) -> None:
    """Saves a LifeShieldEvent object into SQLite database."""
    init_db()
    
    # Extract timestamp string
    ts = event.timestamp.isoformat() if isinstance(event.timestamp, datetime) else str(event.timestamp)

    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT OR REPLACE INTO events (
                event_id, correlation_id, timestamp, event_type, source,
                user, device, process, data, metadata
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.event_id,
                event.correlation_id,
                ts,
                str(event.event_type),
                str(event.source),
                event.user,
                event.device,
                event.process,
                json.dumps(event.data),
                json.dumps(event.metadata),
            ),
        )
        conn.commit()


def get_events(limit: int = 100) -> List[LifeShieldEvent]:
    """Retrieves recent events from SQLite database sorted by timestamp descending."""
    init_db()
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM events ORDER BY timestamp DESC LIMIT ?", (limit,)
        )
        rows = cursor.fetchall()

    events = []
    for row in rows:
        events.append(
            LifeShieldEvent(
                event_id=row["event_id"],
                correlation_id=row["correlation_id"],
                timestamp=row["timestamp"],
                event_type=row["event_type"],
                source=row["source"],
                user=row["user"],
                device=row["device"],
                process=row["process"],
                data=json.loads(row["data"]) if row["data"] else {},
                metadata=json.loads(row["metadata"]) if row["metadata"] else {},
            )
        )
    return events


def get_event_by_id(event_id: str) -> Optional[LifeShieldEvent]:
    """Retrieves a single event by event_id."""
    init_db()
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM events WHERE event_id = ?", (event_id,))
        row = cursor.fetchone()

    if not row:
        return None

    return LifeShieldEvent(
        event_id=row["event_id"],
        correlation_id=row["correlation_id"],
        timestamp=row["timestamp"],
        event_type=row["event_type"],
        source=row["source"],
        user=row["user"],
        device=row["device"],
        process=row["process"],
        data=json.loads(row["data"]) if row["data"] else {},
        metadata=json.loads(row["metadata"]) if row["metadata"] else {},
    )


# --- Detections Layer (Module 7 & 10) -----------------------------------

def save_detection(
    event_id: str,
    model_name: str,
    risk_score: float,
    severity: str,
    is_threat: bool,
    details: Dict[str, Any],
    detection_id: Optional[str] = None,
    timestamp: Optional[str] = None,
) -> str:
    """Saves an ML model detection record linked to an event."""
    init_db()
    det_id = detection_id or str(uuid4())
    ts = timestamp or datetime.now(timezone.utc).isoformat()

    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT OR REPLACE INTO detections (
                detection_id, event_id, model_name, risk_score,
                severity, is_threat, timestamp, details
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                det_id,
                event_id,
                model_name,
                float(risk_score),
                severity,
                1 if is_threat else 0,
                ts,
                json.dumps(details),
            ),
        )
        conn.commit()
    return det_id


def get_detections(limit: int = 100, threats_only: bool = False) -> List[Dict[str, Any]]:
    """Retrieves recent detections sorted by timestamp descending."""
    init_db()
    with get_connection() as conn:
        cursor = conn.cursor()
        if threats_only:
            cursor.execute(
                "SELECT * FROM detections WHERE is_threat = 1 ORDER BY timestamp DESC LIMIT ?", (limit,)
            )
        else:
            cursor.execute(
                "SELECT * FROM detections ORDER BY timestamp DESC LIMIT ?", (limit,)
            )
        rows = cursor.fetchall()

    detections = []
    for r in rows:
        detections.append({
            "detection_id": r["detection_id"],
            "event_id": r["event_id"],
            "model_name": r["model_name"],
            "risk_score": r["risk_score"],
            "severity": r["severity"],
            "is_threat": bool(r["is_threat"]),
            "timestamp": r["timestamp"],
            "details": json.loads(r["details"]) if r["details"] else {},
        })
    return detections


def get_detections_by_event_id(event_id: str) -> List[Dict[str, Any]]:
    """Retrieves all detections associated with an event."""
    init_db()
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM detections WHERE event_id = ? ORDER BY timestamp DESC",
            (event_id,),
        )
        rows = cursor.fetchall()

    return [{
        "detection_id": r["detection_id"],
        "event_id": r["event_id"],
        "model_name": r["model_name"],
        "risk_score": r["risk_score"],
        "severity": r["severity"],
        "is_threat": bool(r["is_threat"]),
        "timestamp": r["timestamp"],
        "details": json.loads(r["details"]) if r["details"] else {},
    } for r in rows]


def get_stats() -> Dict[str, Any]:
    """Returns database statistics including events and detections."""
    init_db()
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) as total FROM events")
        total = cursor.fetchone()["total"]

        cursor.execute("SELECT event_type, COUNT(*) as count FROM events GROUP BY event_type")
        by_type = {row["event_type"]: row["count"] for row in cursor.fetchall()}

        cursor.execute("SELECT source, COUNT(*) as count FROM events GROUP BY source")
        by_source = {row["source"]: row["count"] for row in cursor.fetchall()}

        cursor.execute("SELECT COUNT(*) as total FROM detections")
        total_detections = cursor.fetchone()["total"]

        cursor.execute("SELECT COUNT(*) as count FROM detections WHERE is_threat = 1")
        total_threats = cursor.fetchone()["count"]

        cursor.execute("SELECT COUNT(*) as total FROM incidents")
        total_incidents = cursor.fetchone()["total"]

    return {
        "total_events": total,
        "by_type": by_type,
        "by_source": by_source,
        "total_detections": total_detections,
        "total_threats": total_threats,
        "total_incidents": total_incidents,
    }


# --- Correlated Incidents Layer (Weeks 9-10) --------------------------------

def get_events_by_correlation_id(correlation_id: str) -> List[LifeShieldEvent]:
    """Retrieves all events sharing a correlation_id ordered chronologically."""
    init_db()
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM events WHERE correlation_id = ? ORDER BY timestamp ASC",
            (correlation_id,),
        )
        rows = cursor.fetchall()

    return [
        LifeShieldEvent(
            event_id=row["event_id"],
            correlation_id=row["correlation_id"],
            timestamp=row["timestamp"],
            event_type=row["event_type"],
            source=row["source"],
            user=row["user"],
            device=row["device"],
            process=row["process"],
            data=json.loads(row["data"]) if row["data"] else {},
            metadata=json.loads(row["metadata"]) if row["metadata"] else {},
        )
        for row in rows
    ]


def save_incident(
    correlation_id: str,
    title: str,
    severity: str,
    max_risk_score: float,
    event_count: int,
    event_types: List[str],
    entities: Dict[str, List[str]],
    stages: List[str],
    first_seen: str,
    last_seen: str,
    graph_json: Dict[str, Any],
    status: str = "OPEN",
) -> None:
    """Inserts or updates a correlated attack-chain incident."""
    init_db()
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT OR REPLACE INTO incidents (
                correlation_id, title, severity, max_risk_score, event_count,
                event_types, entities, stages, first_seen, last_seen, status, graph_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                correlation_id,
                title,
                severity,
                float(max_risk_score),
                int(event_count),
                json.dumps(event_types),
                json.dumps(entities),
                json.dumps(stages),
                first_seen,
                last_seen,
                status,
                json.dumps(graph_json),
            ),
        )
        conn.commit()


def _row_to_incident(r) -> Dict[str, Any]:
    return {
        "correlation_id": r["correlation_id"],
        "title": r["title"],
        "severity": r["severity"],
        "max_risk_score": r["max_risk_score"],
        "event_count": r["event_count"],
        "event_types": json.loads(r["event_types"]) if r["event_types"] else [],
        "entities": json.loads(r["entities"]) if r["entities"] else {},
        "stages": json.loads(r["stages"]) if r["stages"] else [],
        "first_seen": r["first_seen"],
        "last_seen": r["last_seen"],
        "status": r["status"],
        "graph": json.loads(r["graph_json"]) if r["graph_json"] else {},
    }


def get_incidents(limit: int = 100, min_severity: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieves recent correlated incidents sorted by last_seen descending."""
    init_db()
    with get_connection() as conn:
        cursor = conn.cursor()
        if min_severity:
            cursor.execute(
                "SELECT * FROM incidents WHERE severity = ? ORDER BY last_seen DESC LIMIT ?",
                (min_severity.upper(), limit),
            )
        else:
            cursor.execute(
                "SELECT * FROM incidents ORDER BY last_seen DESC LIMIT ?",
                (limit,),
            )
        rows = cursor.fetchall()

    return [_row_to_incident(r) for r in rows]


def get_incident_by_correlation_id(correlation_id: str) -> Optional[Dict[str, Any]]:
    """Retrieves a single correlated incident by correlation_id."""
    init_db()
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM incidents WHERE correlation_id = ?",
            (correlation_id,),
        )
        row = cursor.fetchone()

    return _row_to_incident(row) if row else None


# --- Risk Scoring Layer (Week 11) -------------------------------------------

def save_risk_assessment(
    correlation_id: str,
    composite_score: float,
    severity: str,
    recommended_action: str,
    ml_component: float,
    severity_component: float,
    chain_component: float,
    recency_component: float,
    breakdown: Dict[str, Any],
    evaluated_at: Optional[str] = None,
) -> None:
    """Saves or updates a composite risk assessment for a correlated incident."""
    init_db()
    ts = evaluated_at or datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT OR REPLACE INTO risk_assessments (
                correlation_id, composite_score, severity, recommended_action,
                ml_component, severity_component, chain_component, recency_component,
                breakdown_json, evaluated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                correlation_id,
                float(composite_score),
                severity,
                recommended_action,
                float(ml_component),
                float(severity_component),
                float(chain_component),
                float(recency_component),
                json.dumps(breakdown),
                ts,
            ),
        )
        conn.commit()


def get_risk_assessment(correlation_id: str) -> Optional[Dict[str, Any]]:
    """Retrieves the composite risk assessment for a correlation_id."""
    init_db()
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM risk_assessments WHERE correlation_id = ?",
            (correlation_id,),
        )
        row = cursor.fetchone()

    if not row:
        return None
    return {
        "correlation_id": row["correlation_id"],
        "composite_score": row["composite_score"],
        "severity": row["severity"],
        "recommended_action": row["recommended_action"],
        "components": {
            "ml_confidence": row["ml_component"],
            "base_severity": row["severity_component"],
            "chain_depth": row["chain_component"],
            "recency": row["recency_component"],
        },
        "breakdown": json.loads(row["breakdown_json"]) if row["breakdown_json"] else {},
        "evaluated_at": row["evaluated_at"],
    }


# --- Decision & Response Layer (Week 12) ------------------------------------

def save_decision(
    action: str,
    risk_score: float,
    severity: str,
    reason: str,
    correlation_id: Optional[str] = None,
    event_id: Optional[str] = None,
    notified: bool = False,
    quarantined: bool = False,
    details: Optional[Dict[str, Any]] = None,
    decision_id: Optional[str] = None,
) -> str:
    """Persists an enforcement decision (ALLOW/MONITOR/WARN/STRONG_WARNING/BLOCK)."""
    init_db()
    dec_id = decision_id or str(uuid4())
    ts = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT OR REPLACE INTO decisions (
                decision_id, correlation_id, event_id, risk_score, severity,
                action, notified, quarantined, reason, details_json, timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                dec_id,
                correlation_id,
                event_id,
                float(risk_score),
                severity,
                action,
                1 if notified else 0,
                1 if quarantined else 0,
                reason,
                json.dumps(details or {}),
                ts,
            ),
        )
        conn.commit()
    return dec_id


def get_decisions(limit: int = 100, action: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieves recent enforcement decisions."""
    init_db()
    with get_connection() as conn:
        cursor = conn.cursor()
        if action:
            cursor.execute(
                "SELECT * FROM decisions WHERE action = ? ORDER BY timestamp DESC LIMIT ?",
                (action.upper(), limit),
            )
        else:
            cursor.execute(
                "SELECT * FROM decisions ORDER BY timestamp DESC LIMIT ?",
                (limit,),
            )
        rows = cursor.fetchall()

    return [
        {
            "decision_id": r["decision_id"],
            "correlation_id": r["correlation_id"],
            "event_id": r["event_id"],
            "risk_score": r["risk_score"],
            "severity": r["severity"],
            "action": r["action"],
            "notified": bool(r["notified"]),
            "quarantined": bool(r["quarantined"]),
            "reason": r["reason"],
            "details": json.loads(r["details_json"]) if r["details_json"] else {},
            "timestamp": r["timestamp"],
        }
        for r in rows
    ]


def save_quarantine_record(
    quarantine_id: str,
    original_path: str,
    quarantine_path: str,
    reason: str,
    sha256: Optional[str] = None,
    correlation_id: Optional[str] = None,
    status: str = "QUARANTINED",
) -> None:
    """Persists a quarantined file record."""
    init_db()
    ts = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT OR REPLACE INTO quarantine (
                quarantine_id, original_path, quarantine_path, sha256,
                reason, correlation_id, status, quarantined_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                quarantine_id,
                original_path,
                quarantine_path,
                sha256,
                reason,
                correlation_id,
                status,
                ts,
            ),
        )
        conn.commit()


def get_quarantine_records(limit: int = 100, status: Optional[str] = None) -> List[Dict[str, Any]]:
    """Lists quarantined files."""
    init_db()
    with get_connection() as conn:
        cursor = conn.cursor()
        if status:
            cursor.execute(
                "SELECT * FROM quarantine WHERE status = ? ORDER BY quarantined_at DESC LIMIT ?",
                (status.upper(), limit),
            )
        else:
            cursor.execute(
                "SELECT * FROM quarantine ORDER BY quarantined_at DESC LIMIT ?",
                (limit,),
            )
        rows = cursor.fetchall()
    return [dict(r) for r in rows]


def get_quarantine_record_by_id(quarantine_id: str) -> Optional[Dict[str, Any]]:
    """Retrieves a single quarantine record."""
    init_db()
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM quarantine WHERE quarantine_id = ?", (quarantine_id,))
        row = cursor.fetchone()
    return dict(row) if row else None


def update_quarantine_status(quarantine_id: str, status: str) -> None:
    """Updates quarantine record status (e.g. RESTORED)."""
    init_db()
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE quarantine SET status = ? WHERE quarantine_id = ?",
            (status.upper(), quarantine_id),
        )
        conn.commit()


# --- Plain-English Explanations Layer (Week 13) -----------------------------

def save_explanation(
    correlation_id: str,
    explanation: str,
    provider: str,
    model: str,
    generated_at: Optional[str] = None,
) -> None:
    """Caches a plain-English incident explanation in SQLite."""
    init_db()
    ts = generated_at or datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT OR REPLACE INTO explanations (
                correlation_id, explanation, provider, model, generated_at
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (correlation_id, explanation, provider, model, ts),
        )
        conn.commit()


def get_explanation(correlation_id: str) -> Optional[Dict[str, Any]]:
    """Retrieves a cached plain-English explanation by correlation_id."""
    init_db()
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM explanations WHERE correlation_id = ?",
            (correlation_id,),
        )
        row = cursor.fetchone()
    return dict(row) if row else None
