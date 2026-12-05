"""
risk/engine.py
==============
Station 5 — Score: Multi-Factor Risk Scoring Engine.

Aggregates evidence from correlated attack chains into a normalized
composite risk score [0.00, 1.00] combining:
  1. ML confidence scores across Station 3 models
  2. Intrinsic base severity of observed event types
  3. Attack chain depth & kill-chain stage diversity
  4. Temporal recency decay (exponential half-life)

All weights, half-life, and decision thresholds are loaded from configs/base.yaml.
"""

from __future__ import annotations

import logging
import math
from datetime import datetime, timezone
from typing import Any, Optional

from configs.loader import get_config
from correlation.graph import extract_risk_score, get_event_stage
from storage import repository
from storage.schema import EventType, LifeShieldEvent

logger = logging.getLogger(__name__)

# Intrinsic base severity weights per EventType (0.00 - 1.00)
BASE_EVENT_SEVERITY: dict[str, float] = {
    EventType.URL_VISIT.value: 0.20,
    EventType.URL_REDIRECT.value: 0.30,
    EventType.MESSAGE_ANALYSIS.value: 0.25,
    EventType.BROWSER_DOWNLOAD.value: 0.45,
    EventType.FILE_DOWNLOAD.value: 0.50,
    EventType.FILE_CREATE.value: 0.40,
    EventType.PROCESS_START.value: 0.55,
    EventType.PROCESS_END.value: 0.15,
    EventType.DNS_QUERY.value: 0.30,
    EventType.NETWORK_CONNECTION.value: 0.50,
    EventType.LOGIN_FAILURE.value: 0.65,
    EventType.LOGIN_SUCCESS.value: 0.15,
    EventType.USER_FEEDBACK.value: 0.10,
}


def _parse_ts(ts: datetime | str) -> datetime:
    if isinstance(ts, datetime):
        return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return datetime.now(timezone.utc)


class RiskScoringEngine:
    """
    Computes composite risk assessments for correlated attack chains or
    ad-hoc event lists.
    """

    def __init__(self):
        cfg = get_config()
        risk_cfg = cfg.get("risk_scoring", {})
        weights = risk_cfg.get("weights", {})

        self.w_ml = float(weights.get("ml_confidence", 0.45))
        self.w_sev = float(weights.get("base_severity", 0.25))
        self.w_chain = float(weights.get("chain_depth", 0.20))
        self.w_recency = float(weights.get("recency", 0.10))

        self.half_life_seconds = float(risk_cfg.get("half_life_seconds", 600))
        self.max_stages = float(risk_cfg.get("max_stages_for_full_score", 4))
        self.thresholds = cfg.get("decision_thresholds", {
            "allow_max": 0.30,
            "monitor_max": 0.60,
            "warn_max": 0.80,
            "strong_warning_max": 0.95,
        })

    def _map_severity_and_action(self, score: float) -> tuple[str, str]:
        allow_max = self.thresholds.get("allow_max", 0.30)
        monitor_max = self.thresholds.get("monitor_max", 0.60)
        warn_max = self.thresholds.get("warn_max", 0.80)
        strong_max = self.thresholds.get("strong_warning_max", 0.95)

        if score <= allow_max:
            return "LOW", "ALLOW"
        if score <= monitor_max:
            return "MEDIUM", "MONITOR"
        if score <= warn_max:
            return "HIGH", "WARN"
        if score <= strong_max:
            return "CRITICAL", "STRONG_WARNING"
        return "CRITICAL", "BLOCK"

    def score_events(
        self,
        events: list[LifeShieldEvent],
        correlation_id: Optional[str] = None,
        now: Optional[datetime] = None,
        persist: bool = False,
    ) -> dict[str, Any]:
        """
        Evaluate composite risk score for a list of correlated events.
        """
        if not events:
            return {
                "correlation_id": correlation_id,
                "composite_score": 0.0,
                "severity": "LOW",
                "recommended_action": "ALLOW",
                "components": {
                    "ml_confidence": 0.0,
                    "base_severity": 0.0,
                    "chain_depth": 0.0,
                    "recency": 0.0,
                },
                "breakdown": {"event_count": 0, "stages": []},
            }

        ref_now = now or datetime.now(timezone.utc)

        ml_scores: list[float] = []
        base_severities: list[float] = []
        stages: list[str] = []
        timestamps: list[datetime] = []

        for ev in events:
            ev_type = ev.event_type.value if isinstance(ev.event_type, EventType) else str(ev.event_type)
            stage = get_event_stage(ev_type)
            if stage not in stages:
                stages.append(stage)

            base_severities.append(BASE_EVENT_SEVERITY.get(ev_type, 0.25))
            ml_val = extract_risk_score(ev)
            if ml_val > 0.0:
                ml_scores.append(ml_val)
            timestamps.append(_parse_ts(ev.timestamp))

        # 1. ML Confidence component: peak ML score + corroboration bonus for multiple signals
        if ml_scores:
            peak_ml = max(ml_scores)
            avg_ml = sum(ml_scores) / len(ml_scores)
            corroboration = min(0.15, 0.05 * max(0, len(ml_scores) - 1))
            ml_component = min(1.0, 0.75 * peak_ml + 0.25 * avg_ml + corroboration)
        else:
            ml_component = 0.0

        # 2. Base Event Severity component: peak + mean blend + brute-force amplification
        peak_sev = max(base_severities)
        mean_sev = sum(base_severities) / len(base_severities)
        login_failures = sum(
            1 for ev in events
            if (ev.event_type.value if isinstance(ev.event_type, EventType) else str(ev.event_type))
            == EventType.LOGIN_FAILURE.value
        )
        brute_bonus = min(0.30, 0.08 * max(0, login_failures - 1))
        severity_component = min(1.0, 0.65 * peak_sev + 0.35 * mean_sev + brute_bonus)

        # 3. Chain Depth & Stage Diversity component
        stage_ratio = min(1.0, len(stages) / max(1.0, self.max_stages))
        event_ratio = min(1.0, len(events) / 5.0)
        chain_component = min(1.0, 0.70 * stage_ratio + 0.30 * event_ratio)

        # 4. Temporal Recency Decay component (based on most recent event in chain)
        latest_ts = max(timestamps)
        age_seconds = max(0.0, (ref_now - latest_ts).total_seconds())
        recency_component = math.pow(0.5, age_seconds / max(1.0, self.half_life_seconds))

        # Weighted composite score
        raw_composite = (
            self.w_ml * ml_component
            + self.w_sev * severity_component
            + self.w_chain * chain_component
            + self.w_recency * recency_component
        )

        # High-confidence ML threat floor: if a single ML detector is very confident (>= 0.85)
        # and part of a multi-event chain, ensure composite reflects at least HIGH risk.
        if ml_scores and max(ml_scores) >= 0.85 and len(events) >= 2:
            raw_composite = max(raw_composite, 0.75)

        composite_score = round(min(1.0, max(0.0, raw_composite)), 4)
        severity, action = self._map_severity_and_action(composite_score)

        breakdown = {
            "event_count": len(events),
            "stages": stages,
            "ml_signal_count": len(ml_scores),
            "peak_ml_score": round(max(ml_scores), 4) if ml_scores else 0.0,
            "login_failure_count": login_failures,
            "age_seconds": round(age_seconds, 2),
        }

        if persist and correlation_id:
            repository.save_risk_assessment(
                correlation_id=correlation_id,
                composite_score=composite_score,
                severity=severity,
                recommended_action=action,
                ml_component=round(ml_component, 4),
                severity_component=round(severity_component, 4),
                chain_component=round(chain_component, 4),
                recency_component=round(recency_component, 4),
                breakdown=breakdown,
            )

        return {
            "correlation_id": correlation_id,
            "composite_score": composite_score,
            "severity": severity,
            "recommended_action": action,
            "components": {
                "ml_confidence": round(ml_component, 4),
                "base_severity": round(severity_component, 4),
                "chain_depth": round(chain_component, 4),
                "recency": round(recency_component, 4),
            },
            "breakdown": breakdown,
        }

    def score_incident(
        self,
        correlation_id: str,
        now: Optional[datetime] = None,
        persist: bool = True,
    ) -> dict[str, Any]:
        """Load events for a correlation_id from SQLite and evaluate composite risk."""
        events = repository.get_events_by_correlation_id(correlation_id)
        return self.score_events(
            events,
            correlation_id=correlation_id,
            now=now,
            persist=persist,
        )


# Global singleton instance
risk_engine = RiskScoringEngine()
