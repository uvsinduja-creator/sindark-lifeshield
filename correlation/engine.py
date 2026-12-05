"""
correlation/engine.py
=====================
Station 4 — Connect: Attack Chain Correlation Engine.

Links isolated telemetry events across time, entities (URL, domain, IP,
file, hash, process, user), and kill-chain stages into unified attack chains
sharing a single `correlation_id`, persisting materialized incidents to SQLite.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional
from uuid import uuid4

from configs.loader import get_config
from correlation.graph import (
    GENERIC_PROCESSES,
    STAGE_ORDER,
    AttackGraph,
    extract_entities,
    extract_risk_score,
    get_event_stage,
)
from storage import repository
from storage.schema import EventType, LifeShieldEvent

logger = logging.getLogger(__name__)


def _parse_ts(ts: datetime | str) -> datetime:
    if isinstance(ts, datetime):
        return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return datetime.now(timezone.utc)


def _score_to_severity(score: float, thresholds: dict[str, float]) -> str:
    if score <= thresholds.get("allow_max", 0.30):
        return "LOW"
    if score <= thresholds.get("monitor_max", 0.60):
        return "MEDIUM"
    if score <= thresholds.get("warn_max", 0.80):
        return "HIGH"
    return "CRITICAL"


@dataclass
class CorrelationChain:
    """In-memory state for a single active attack chain."""
    correlation_id: str
    first_seen: datetime
    last_seen: datetime
    graph: AttackGraph
    event_types: list[str] = field(default_factory=list)
    stages: list[str] = field(default_factory=list)
    max_risk_score: float = 0.0
    entities: dict[str, set[str]] = field(default_factory=lambda: {
        "urls": set(),
        "domains": set(),
        "ips": set(),
        "files": set(),
        "hashes": set(),
        "processes": set(),
        "users": set(),
    })
    devices: set[str] = field(default_factory=set)
    event_count: int = 0

    def add_event(
        self,
        event: LifeShieldEvent,
        ents: dict[str, set[str]],
        ts: datetime,
    ) -> None:
        ev_type = event.event_type.value if isinstance(event.event_type, EventType) else str(event.event_type)
        stage = get_event_stage(ev_type)
        risk = extract_risk_score(event)

        if ts < self.first_seen:
            self.first_seen = ts
        if ts > self.last_seen:
            self.last_seen = ts

        self.event_count += 1
        self.event_types.append(ev_type)
        if stage not in self.stages:
            self.stages.append(stage)
        if risk > self.max_risk_score:
            self.max_risk_score = risk

        for k, vals in ents.items():
            self.entities[k].update(vals)
        if event.device:
            self.devices.add(event.device.strip().lower())

        self.graph.add_event(event, entities=ents)


class CorrelationEngine:
    """
    Correlates incoming LifeShieldEvents into unified attack chains and
    materializes multi-event incidents into SQLite via storage.repository.
    """

    def __init__(
        self,
        window_seconds: Optional[int] = None,
        max_window_events: Optional[int] = None,
        min_chain_length_for_incident: Optional[int] = None,
    ):
        cfg = get_config()
        corr_cfg = cfg.get("correlation", {})
        self.thresholds = cfg.get("decision_thresholds", {
            "allow_max": 0.30,
            "monitor_max": 0.60,
            "warn_max": 0.80,
            "strong_warning_max": 0.95,
        })
        self.window_seconds = (
            window_seconds if window_seconds is not None
            else int(corr_cfg.get("window_seconds", 300))
        )
        self.max_window_events = (
            max_window_events if max_window_events is not None
            else int(corr_cfg.get("max_window_events", 1000))
        )
        self.min_chain_length = (
            min_chain_length_for_incident if min_chain_length_for_incident is not None
            else int(corr_cfg.get("min_chain_length_for_incident", 2))
        )
        # Active chains keyed by correlation_id
        self.chains: dict[str, CorrelationChain] = {}

    def reset(self) -> None:
        """Clear in-memory correlation state (useful in tests)."""
        self.chains.clear()

    def _evict_expired(self, now_ts: datetime) -> None:
        expired_ids = [
            cid for cid, chain in self.chains.items()
            if (now_ts - chain.last_seen).total_seconds() > self.window_seconds
        ]
        for cid in expired_ids:
            del self.chains[cid]

        # Enforce upper bound on tracked chains
        if len(self.chains) > self.max_window_events:
            ordered = sorted(self.chains.items(), key=lambda kv: kv[1].last_seen)
            for cid, _ in ordered[: len(self.chains) - self.max_window_events]:
                del self.chains[cid]

    def _score_chain_match(
        self,
        chain: CorrelationChain,
        event: LifeShieldEvent,
        ents: dict[str, set[str]],
        ts: datetime,
    ) -> int:
        """
        Compute affinity score between an incoming event and an active chain.
        Returns 0 if unrelated.
        """
        delta = abs((ts - chain.last_seen).total_seconds())
        if delta > self.window_seconds:
            return 0

        score = 0

        # 1. Strong entity overlaps
        if ents["hashes"] & chain.entities["hashes"]:
            score += 100
        if ents["files"] & chain.entities["files"]:
            score += 80
        if ents["urls"] & chain.entities["urls"]:
            score += 75
        if ents["domains"] & chain.entities["domains"]:
            score += 65
        if ents["ips"] & chain.entities["ips"]:
            score += 60

        non_generic_procs = ents["processes"] - GENERIC_PROCESSES
        chain_non_generic = chain.entities["processes"] - GENERIC_PROCESSES
        if non_generic_procs & chain_non_generic:
            score += 55
        # Also link a file name directly to a spawned process name (e.g. payload.exe)
        if ents["processes"] & chain.entities["files"] or ents["files"] & chain.entities["processes"]:
            score += 70

        if score > 0:
            return score

        # 2. Actor-scoped kill-chain progression or credential attack
        same_user = bool(ents["users"] & chain.entities["users"])
        same_device = bool(event.device and event.device.strip().lower() in chain.devices)
        if not (same_user or same_device):
            return 0

        ev_type = event.event_type.value if isinstance(event.event_type, EventType) else str(event.event_type)
        ev_stage = get_event_stage(ev_type)
        allow_max = self.thresholds.get("allow_max", 0.30)

        # Credential brute-force / post-failure login sequence
        if ev_type in (EventType.LOGIN_FAILURE.value, EventType.LOGIN_SUCCESS.value):
            if EventType.LOGIN_FAILURE.value in chain.event_types:
                return 40

        # Kill-chain progression for an already-flagged suspicious chain
        if chain.max_risk_score > allow_max:
            last_stage = chain.stages[-1] if chain.stages else "OTHER"
            if STAGE_ORDER.get(ev_stage, 5) > STAGE_ORDER.get(last_stage, 5):
                return 35

        return 0

    def _build_incident_title(self, chain: CorrelationChain) -> str:
        if (
            EventType.LOGIN_FAILURE.value in chain.event_types
            and len(chain.stages) == 1
            and chain.stages[0] == "CREDENTIAL_ACCESS"
        ):
            return f"Credential Brute-Force Sequence ({chain.event_count} events)"

        stage_seq = " -> ".join(chain.stages)
        return f"Attack Chain: {stage_seq} ({chain.event_count} events)"

    def process_event(self, event: LifeShieldEvent, persist: bool = True) -> str:
        """
        Correlate an incoming event, set `event.correlation_id`, update the
        attack graph, and persist/update the materialized incident if threshold is met.

        Returns the assigned `correlation_id`.
        """
        ts = _parse_ts(event.timestamp)
        self._evict_expired(ts)

        ents = extract_entities(event)

        # If caller explicitly provided a correlation_id that already exists, honor it
        best_cid: Optional[str] = None
        if event.correlation_id and event.correlation_id in self.chains:
            best_cid = event.correlation_id
        else:
            best_score = 0
            for cid, chain in self.chains.items():
                match_score = self._score_chain_match(chain, event, ents, ts)
                if match_score > best_score:
                    best_score = match_score
                    best_cid = cid

        if best_cid is None:
            best_cid = event.correlation_id or str(uuid4())
            self.chains[best_cid] = CorrelationChain(
                correlation_id=best_cid,
                first_seen=ts,
                last_seen=ts,
                graph=AttackGraph(correlation_id=best_cid),
            )

        chain = self.chains[best_cid]
        chain.add_event(event, ents, ts)
        event.correlation_id = best_cid

        # Materialize incident in SQLite once chain has >= min_chain_length events
        if persist and chain.event_count >= self.min_chain_length:
            # Escalate severity slightly when multi-stage attack chain is observed
            effective_score = chain.max_risk_score
            if len(chain.stages) >= 3 and effective_score > self.thresholds.get("allow_max", 0.30):
                effective_score = min(1.0, round(effective_score + 0.10, 4))
            elif (
                chain.event_types.count(EventType.LOGIN_FAILURE.value) >= 3
                and effective_score < 0.65
            ):
                effective_score = 0.65

            severity = _score_to_severity(effective_score, self.thresholds)
            title = self._build_incident_title(chain)
            serialized_entities = {k: sorted(v) for k, v in chain.entities.items() if v}

            repository.save_incident(
                correlation_id=best_cid,
                title=title,
                severity=severity,
                max_risk_score=effective_score,
                event_count=chain.event_count,
                event_types=list(chain.event_types),
                entities=serialized_entities,
                stages=list(chain.stages),
                first_seen=chain.first_seen.isoformat(),
                last_seen=chain.last_seen.isoformat(),
                graph_json=chain.graph.to_dict(),
                status="OPEN",
            )

        return best_cid


# Global singleton instance
correlation_engine = CorrelationEngine()
