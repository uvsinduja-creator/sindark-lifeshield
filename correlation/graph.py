"""
correlation/graph.py
====================
Entity-relationship attack graph representation for Station 4 (Connect).

Models an attack chain as a graph of:
  - Event nodes (with event_type, kill-chain stage, timestamp, risk_score)
  - Entity nodes (url, domain, ip, file, hash, process, user)
  - Causal / relationship edges linking events to entities and sequential stages.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from storage.schema import EventType, LifeShieldEvent

# Map canonical EventTypes to kill-chain stages
EVENT_STAGE_MAP: dict[str, str] = {
    EventType.URL_VISIT.value: "INITIAL_ACCESS",
    EventType.URL_REDIRECT.value: "INITIAL_ACCESS",
    EventType.MESSAGE_ANALYSIS.value: "INITIAL_ACCESS",
    EventType.BROWSER_DOWNLOAD.value: "DELIVERY",
    EventType.FILE_DOWNLOAD.value: "DELIVERY",
    EventType.FILE_CREATE.value: "DELIVERY",
    EventType.PROCESS_START.value: "EXECUTION",
    EventType.PROCESS_END.value: "EXECUTION",
    EventType.DNS_QUERY.value: "COMMAND_AND_CONTROL",
    EventType.NETWORK_CONNECTION.value: "COMMAND_AND_CONTROL",
    EventType.LOGIN_FAILURE.value: "CREDENTIAL_ACCESS",
    EventType.LOGIN_SUCCESS.value: "CREDENTIAL_ACCESS",
    EventType.USER_FEEDBACK.value: "OTHER",
}

# Ordered progression for causal kill-chain linking
STAGE_ORDER: dict[str, int] = {
    "INITIAL_ACCESS": 1,
    "CREDENTIAL_ACCESS": 1,
    "DELIVERY": 2,
    "EXECUTION": 3,
    "COMMAND_AND_CONTROL": 4,
    "OTHER": 5,
}

# Common benign processes that shouldn't link unrelated chains on their own
GENERIC_PROCESSES = {
    "chrome.exe", "msedge.exe", "firefox.exe", "explorer.exe",
    "svchost.exe", "system", "idle", "python.exe",
}


def get_event_stage(event_type: str | EventType) -> str:
    ev_val = event_type.value if isinstance(event_type, EventType) else str(event_type)
    return EVENT_STAGE_MAP.get(ev_val, "OTHER")


def _extract_domain(url_or_host: str) -> str:
    if not url_or_host:
        return ""
    val = url_or_host.strip().lower()
    if "://" in val:
        parsed = urlparse(val)
        return (parsed.hostname or "").lower()
    return val.split("/")[0].split(":")[0].lower()


def extract_entities(event: LifeShieldEvent) -> dict[str, set[str]]:
    """
    Extract normalized entity sets from a LifeShieldEvent for correlation
    and attack graph construction.
    """
    entities: dict[str, set[str]] = {
        "urls": set(),
        "domains": set(),
        "ips": set(),
        "files": set(),
        "hashes": set(),
        "processes": set(),
        "users": set(),
    }

    data = event.data or {}

    # URLs & domains
    for key in ("url", "to_url", "from_url", "referrer"):
        val = data.get(key)
        if val and isinstance(val, str):
            entities["urls"].add(val.strip().lower())
            dom = _extract_domain(val)
            if dom:
                entities["domains"].add(dom)

    for key in ("domain", "query", "hostname"):
        val = data.get(key)
        if val and isinstance(val, str):
            dom = _extract_domain(val)
            if dom:
                entities["domains"].add(dom)

    # IPs
    for key in ("remote_ip", "source_ip", "ip"):
        val = data.get(key)
        if val and isinstance(val, str) and val not in ("127.0.0.1", "::1", "-"):
            entities["ips"].add(val.strip())

    resolved = data.get("resolved_data")
    if isinstance(resolved, list):
        for item in resolved:
            if isinstance(item, str) and item not in ("127.0.0.1", "::1"):
                entities["ips"].add(item.strip())

    # Files & hashes
    for key in ("filename", "file_name"):
        val = data.get(key)
        if val and isinstance(val, str):
            entities["files"].add(Path(val).name.lower())

    for key in ("path", "file_path", "target_file", "exe"):
        val = data.get(key)
        if val and isinstance(val, str):
            entities["files"].add(Path(val).name.lower())
            entities["files"].add(val.strip().lower())

    for key in ("sha256", "md5", "file_hash"):
        val = data.get(key)
        if val and isinstance(val, str):
            entities["hashes"].add(val.strip().lower())

    # Processes
    for proc_val in (
        event.process,
        data.get("name"),
        data.get("process_name"),
        data.get("parent_name"),
    ):
        if proc_val and isinstance(proc_val, str):
            entities["processes"].add(Path(proc_val).name.lower())

    # Users
    for user_val in (event.user, data.get("target_user"), data.get("username")):
        if user_val and isinstance(user_val, str) and user_val.strip():
            entities["users"].add(user_val.strip().lower())

    return entities


def extract_risk_score(event: LifeShieldEvent) -> float:
    """Read highest ML risk score attached to event.data, if any."""
    data = event.data or {}
    scores = [
        float(data[k])
        for k in ("risk_score", "file_risk_score", "anomaly_score")
        if k in data and isinstance(data[k], (int, float))
    ]
    return max(scores) if scores else 0.0


@dataclass
class AttackGraph:
    """
    Entity-relationship graph representing a correlated attack chain.
    """
    correlation_id: str
    nodes: dict[str, dict[str, Any]] = field(default_factory=dict)
    edges: list[dict[str, Any]] = field(default_factory=list)
    _edge_keys: set[tuple[str, str, str]] = field(default_factory=set)
    event_ids: list[str] = field(default_factory=list)

    def add_node(self, node_id: str, node_type: str, label: str, **attrs: Any) -> None:
        if node_id not in self.nodes:
            self.nodes[node_id] = {
                "id": node_id,
                "type": node_type,
                "label": label,
                **attrs,
            }
        else:
            self.nodes[node_id].update(attrs)

    def add_edge(self, source: str, target: str, relation: str) -> None:
        key = (source, target, relation)
        if key not in self._edge_keys:
            self._edge_keys.add(key)
            self.edges.append({
                "source": source,
                "target": target,
                "relation": relation,
            })

    def add_event(self, event: LifeShieldEvent, entities: dict[str, set[str]] | None = None) -> None:
        """Add an event node, its entity nodes, and causal/entity edges."""
        ents = entities or extract_entities(event)
        ev_type = event.event_type.value if isinstance(event.event_type, EventType) else str(event.event_type)
        stage = get_event_stage(ev_type)
        ts = event.timestamp.isoformat() if isinstance(event.timestamp, datetime) else str(event.timestamp)
        risk = extract_risk_score(event)

        ev_node_id = f"event:{event.event_id}"
        self.add_node(
            ev_node_id,
            node_type="event",
            label=ev_type,
            event_id=event.event_id,
            event_type=ev_type,
            stage=stage,
            timestamp=ts,
            risk_score=risk,
            source=str(event.source),
        )

        # Link sequential event progression in this chain
        if self.event_ids:
            prev_ev_node = f"event:{self.event_ids[-1]}"
            if prev_ev_node != ev_node_id:
                self.add_edge(prev_ev_node, ev_node_id, "FOLLOWED_BY")

        if event.event_id not in self.event_ids:
            self.event_ids.append(event.event_id)

        # Add entity nodes and connect them to this event
        relation_map = {
            "urls": ("url", "INVOLVES_URL"),
            "domains": ("domain", "INVOLVES_DOMAIN"),
            "ips": ("ip", "CONNECTS_IP"),
            "files": ("file", "TOUCHES_FILE"),
            "hashes": ("hash", "HAS_HASH"),
            "processes": ("process", "RUNS_PROCESS"),
            "users": ("user", "ACTOR_USER"),
        }
        for key, (etype, rel) in relation_map.items():
            for val in sorted(ents.get(key, set())):
                ent_node_id = f"{etype}:{val}"
                self.add_node(ent_node_id, node_type=etype, label=val)
                self.add_edge(ev_node_id, ent_node_id, rel)

    def to_dict(self) -> dict[str, Any]:
        return {
            "correlation_id": self.correlation_id,
            "node_count": len(self.nodes),
            "edge_count": len(self.edges),
            "nodes": list(self.nodes.values()),
            "edges": list(self.edges),
        }
