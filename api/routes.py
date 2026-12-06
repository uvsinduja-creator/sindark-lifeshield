"""
FastAPI Routes module for LifeShield API.
Defines endpoints for posting events, fetching events, health check, stats, detections,
and direct inference for Station 3 ML models:
  - URL Phishing Classifier (Week 4)
  - Scam Message NLP (Week 5)
  - Static File Risk Scorer (Week 8)
  - Behavioral Anomaly Detector (Week 8)
"""
import sys
from pathlib import Path
from typing import Dict, Any, List, Optional
from fastapi import APIRouter, HTTPException, Query, status
from pydantic import BaseModel

sys.path.insert(0, str(Path(__file__).parent.parent))

from agent.normalizer import normalize_event
from agent.event_bus import event_bus
from storage import repository
from storage.schema import LifeShieldEvent
from ml.url_model.classifier import url_classifier
from ml.nlp_model.classifier import scam_classifier
from ml.file_model.scorer import file_scorer
from ml.behavior_model.anomaly import behavior_detector
from risk.engine import risk_engine
from decision.policy import policy_engine
from decision.response.quarantine import quarantine_file, restore_file
from llm.ollama_client import ollama_explainer

router = APIRouter()


class URLScoreRequest(BaseModel):
    url: str


class MessageScoreRequest(BaseModel):
    text: str


class FileScoreRequest(BaseModel):
    filename: str
    path: Optional[str] = None
    extension: Optional[str] = None
    size_bytes: Optional[int] = 0
    entropy: Optional[float] = 0.0
    is_double_extension: Optional[bool] = False
    is_hidden: Optional[bool] = False


class BehaviorScoreRequest(BaseModel):
    hour_of_day: Optional[int] = None
    is_off_hours: Optional[int] = None
    is_weekend: Optional[int] = None
    event_rate_per_min: Optional[float] = 0.0
    process_start_rate_per_min: Optional[float] = 0.0
    failed_login_count: Optional[int] = 0
    network_conn_rate_per_min: Optional[float] = 0.0
    dns_query_rate_per_min: Optional[float] = 0.0
    file_download_rate_per_min: Optional[float] = 0.0


class QuarantineRequest(BaseModel):
    file_path: str
    reason: str = "User-requested quarantine"
    correlation_id: Optional[str] = None


class AutoQuarantineToggleRequest(BaseModel):
    enabled: bool


@router.post("/events", status_code=status.HTTP_202_ACCEPTED)
async def post_event(raw_payload: Dict[str, Any]):
    """
    Receives raw event payload, validates/normalizes it,
    and enqueues it into the async EventBus queue.
    """
    try:
        event = normalize_event(raw_payload)
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )

    await event_bus.put(event)
    return {"status": "queued", "event_id": event.event_id}


@router.get("/events/{event_id}", response_model=LifeShieldEvent)
async def get_event(event_id: str):
    """Fetches a single event by event_id."""
    event = repository.get_event_by_id(event_id)
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")
    return event


@router.get("/events", response_model=List[LifeShieldEvent])
async def list_events(limit: int = Query(default=100, ge=1, le=1000)):
    """Retrieves recent stored events."""
    return repository.get_events(limit=limit)


@router.get("/detections")
async def list_detections(
    limit: int = Query(default=100, ge=1, le=1000),
    threats_only: bool = Query(default=False)
):
    """Retrieves security threat detections recorded by ML models."""
    return repository.get_detections(limit=limit, threats_only=threats_only)


@router.get("/detections/{event_id}")
async def get_event_detections(event_id: str):
    """Retrieves detections associated with a specific event."""
    return repository.get_detections_by_event_id(event_id)


@router.get("/incidents")
async def list_incidents(
    limit: int = Query(default=100, ge=1, le=1000),
    severity: Optional[str] = Query(default=None),
):
    """Retrieves correlated multi-event attack chain incidents."""
    return repository.get_incidents(limit=limit, min_severity=severity)


@router.get("/incidents/{correlation_id}")
async def get_incident_detail(correlation_id: str):
    """Retrieves a correlated incident along with its linked events, attack graph, and risk assessment."""
    incident = repository.get_incident_by_correlation_id(correlation_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    events = repository.get_events_by_correlation_id(correlation_id)
    risk = repository.get_risk_assessment(correlation_id)
    explanation = repository.get_explanation(correlation_id)
    return {
        "incident": incident,
        "events": events,
        "risk_assessment": risk,
        "explanation": explanation,
    }


@router.get("/incidents/{correlation_id}/explain")
@router.post("/incidents/{correlation_id}/explain")
async def explain_incident_endpoint(correlation_id: str, refresh: bool = Query(default=False)):
    """Returns or generates a plain-English explanation for a correlated incident."""
    if not refresh:
        cached = repository.get_explanation(correlation_id)
        if cached and cached.get("provider") == "ollama":
            return cached

    incident = repository.get_incident_by_correlation_id(correlation_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    risk = repository.get_risk_assessment(correlation_id)
    return ollama_explainer.explain_incident(incident, risk=risk, persist=True)


@router.get("/incidents/{correlation_id}/risk")
async def get_incident_risk(correlation_id: str):
    """Evaluates or retrieves the composite risk score for a correlated incident."""
    existing = repository.get_risk_assessment(correlation_id)
    if existing:
        return existing
    events = repository.get_events_by_correlation_id(correlation_id)
    if not events:
        raise HTTPException(status_code=404, detail="No events found for correlation_id")
    return risk_engine.score_events(events, correlation_id=correlation_id, persist=True)


@router.get("/decisions")
async def list_decisions(
    limit: int = Query(default=100, ge=1, le=1000),
    action: Optional[str] = Query(default=None),
):
    """Retrieves enforcement decisions recorded by the policy engine."""
    return repository.get_decisions(limit=limit, action=action)


@router.get("/decision/settings")
async def get_decision_settings():
    """Returns current decision & response settings (e.g. auto-quarantine toggle)."""
    return {
        "enable_auto_quarantine": policy_engine.enable_quarantine,
        "enable_toast_notifications": policy_engine.enable_toast,
    }


@router.post("/decision/auto-quarantine")
async def set_auto_quarantine(req: AutoQuarantineToggleRequest):
    """Enables or disables automatic file quarantine at runtime."""
    policy_engine.enable_quarantine = bool(req.enabled)
    return {
        "enable_auto_quarantine": policy_engine.enable_quarantine,
        "enable_toast_notifications": policy_engine.enable_toast,
    }


@router.get("/quarantine")
async def list_quarantined_files(
    limit: int = Query(default=100, ge=1, le=1000),
    status_filter: Optional[str] = Query(default=None, alias="status"),
):
    """Lists quarantined files."""
    return repository.get_quarantine_records(limit=limit, status=status_filter)


@router.post("/quarantine", status_code=status.HTTP_201_CREATED)
async def request_quarantine_file(req: QuarantineRequest):
    """Explicitly quarantines a file upon user request."""
    rec = quarantine_file(
        file_path=req.file_path,
        reason=req.reason,
        correlation_id=req.correlation_id,
    )
    if not rec:
        raise HTTPException(status_code=404, detail="File not found or could not be quarantined")
    return rec


@router.post("/quarantine/{quarantine_id}/restore")
async def restore_quarantined_file(quarantine_id: str):
    """Restores a quarantined file back to its original location."""
    if not restore_file(quarantine_id):
        raise HTTPException(status_code=404, detail="Quarantine record or file not found")
    return {"status": "restored", "quarantine_id": quarantine_id}


@router.post("/ml/url/score")
async def score_url_endpoint(req: URLScoreRequest):
    """Direct inference endpoint to evaluate and score any URL for phishing risk."""
    if not req.url:
        raise HTTPException(status_code=400, detail="URL cannot be empty")
    return url_classifier.classify(req.url)


@router.post("/ml/nlp/score")
async def score_message_endpoint(req: MessageScoreRequest):
    """Direct inference endpoint to evaluate and score any message text for scam/phishing risk."""
    if not req.text:
        raise HTTPException(status_code=400, detail="Message text cannot be empty")
    return scam_classifier.classify(req.text)


@router.post("/ml/file/score")
async def score_file_endpoint(req: FileScoreRequest):
    """Direct inference endpoint to evaluate and score static file metadata for delivery risk."""
    if not req.filename:
        raise HTTPException(status_code=400, detail="Filename cannot be empty")
    return file_scorer.score(req.model_dump())


@router.post("/ml/behavior/score")
async def score_behavior_endpoint(req: BehaviorScoreRequest):
    """Direct inference endpoint to evaluate telemetry window features for behavioral anomaly."""
    return behavior_detector.score(req.model_dump(exclude_unset=True))


@router.get("/health")
async def health_check():
    """Agent health check endpoint."""
    stats = repository.get_stats()
    return {
        "status": "healthy",
        "queue_size": event_bus.qsize,
        "stored_events": stats["total_events"],
        "total_detections": stats.get("total_detections", 0),
        "total_threats": stats.get("total_threats", 0),
        "total_incidents": stats.get("total_incidents", 0),
    }


@router.get("/stats")
async def get_stats():
    """Returns database statistics."""
    return repository.get_stats()
