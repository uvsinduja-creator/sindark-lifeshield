"""
llm/ollama_client.py
====================
Station 8 — Explain: Local Ollama LLM Plain-English Explainer.

Queries a local Ollama server (e.g. llama3 / mistral) with correlated
attack chain context to generate a 2-3 sentence plain-English summary
and recommended remediation for the user.

Falls back cleanly to a deterministic local template synthesizer when
Ollama is not running, ensuring offline/CI reliability.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Optional

import requests

from configs.loader import get_config
from storage import repository

logger = logging.getLogger(__name__)


class OllamaExplainer:
    """
    Generates plain-English incident explanations using local Ollama
    with an automatic deterministic fallback when Ollama is offline.
    """

    def __init__(self):
        cfg = get_config()
        llm_cfg = cfg.get("llm", {})
        self.enabled = bool(llm_cfg.get("enabled", True))
        self.ollama_url = str(llm_cfg.get("ollama_url", "http://127.0.0.1:11434")).rstrip("/")
        self.model = str(llm_cfg.get("model", "llama3"))
        self.timeout = float(llm_cfg.get("timeout_seconds", 15))

    def build_prompt(
        self,
        incident: dict[str, Any],
        risk: Optional[dict[str, Any]] = None,
    ) -> str:
        """Build a concise prompt summarizing the attack chain for the local LLM."""
        stages = " -> ".join(incident.get("stages", [])) or "UNKNOWN"
        entities = incident.get("entities", {})
        domains = ", ".join(entities.get("domains", [])[:5]) or "none"
        files = ", ".join(entities.get("files", [])[:5]) or "none"
        processes = ", ".join(entities.get("processes", [])[:5]) or "none"
        ips = ", ".join(entities.get("ips", [])[:5]) or "none"

        score = (risk or {}).get("composite_score", incident.get("max_risk_score", 0.0))
        action = (risk or {}).get("recommended_action", "MONITOR")

        return (
            "You are LifeShield, a local endpoint security assistant. "
            "Explain the following security incident in 2 to 3 clear, plain-English sentences "
            "for a non-technical user, stating what happened and what action they should take.\n\n"
            f"Title: {incident.get('title', 'Security Incident')}\n"
            f"Severity: {incident.get('severity', 'MEDIUM')} (Risk Score: {score:.2f}, Action: {action})\n"
            f"Kill-Chain Stages: {stages}\n"
            f"Event Count: {incident.get('event_count', 1)}\n"
            f"Domains: {domains}\n"
            f"Files: {files}\n"
            f"Processes: {processes}\n"
            f"Remote IPs: {ips}\n"
        )

    def _fallback_explanation(
        self,
        incident: dict[str, Any],
        risk: Optional[dict[str, Any]] = None,
    ) -> str:
        """Deterministic plain-English explanation when Ollama is unavailable."""
        stages = incident.get("stages", [])
        entities = incident.get("entities", {})
        severity = incident.get("severity", "MEDIUM")
        score = (risk or {}).get("composite_score", incident.get("max_risk_score", 0.0))
        action = (risk or {}).get("recommended_action", "MONITOR")
        ev_count = incident.get("event_count", 1)

        parts = []
        domains = entities.get("domains", [])
        files = entities.get("files", [])
        processes = entities.get("processes", [])
        ips = entities.get("ips", [])

        what = f"LifeShield detected a {severity}-severity security chain ({ev_count} linked events, risk score {score:.2f})"
        if stages:
            what += f" progressing across {' -> '.join(stages)}"
        what += "."
        parts.append(what)

        evidence_bits = []
        if domains:
            evidence_bits.append(f"domain(s) {', '.join(domains[:2])}")
        if files:
            evidence_bits.append(f"file(s) {', '.join(files[:2])}")
        if processes:
            evidence_bits.append(f"process(es) {', '.join(processes[:2])}")
        if ips:
            evidence_bits.append(f"IP(s) {', '.join(ips[:2])}")

        if evidence_bits:
            parts.append(f"Involved indicators include {'; '.join(evidence_bits)}.")

        if action in ("BLOCK", "STRONG_WARNING"):
            parts.append(
                "Recommended action: isolate or quarantine any suspicious downloaded files immediately, "
                "terminate untrusted processes, and avoid entering credentials on the flagged site."
            )
        elif action == "WARN":
            parts.append(
                "Recommended action: review the flagged activity carefully and do not open or run unverified files."
            )
        else:
            parts.append("Recommended action: continue monitoring; no immediate containment is required.")

        return " ".join(parts)

    def explain_incident(
        self,
        incident: dict[str, Any],
        risk: Optional[dict[str, Any]] = None,
        persist: bool = True,
    ) -> dict[str, Any]:
        """
        Generate a plain-English explanation for a correlated incident.
        Uses local Ollama when reachable, otherwise falls back to template synthesis.
        """
        cid = incident.get("correlation_id", "")
        prompt = self.build_prompt(incident, risk)

        explanation_text: Optional[str] = None
        provider = "local_template"
        model_used = "deterministic-fallback"

        if self.enabled:
            try:
                model_to_use = self.model
                resp = requests.post(
                    f"{self.ollama_url}/api/generate",
                    json={
                        "model": model_to_use,
                        "prompt": prompt,
                        "stream": False,
                    },
                    timeout=(1.5, self.timeout),
                )
                # If configured model name isn't pulled, auto-detect an installed Ollama model
                if resp.status_code == 404:
                    tags_resp = requests.get(f"{self.ollama_url}/api/tags", timeout=1.5)
                    if tags_resp.status_code == 200:
                        models = tags_resp.json().get("models", [])
                        if models:
                            model_to_use = models[0].get("name", model_to_use)
                            resp = requests.post(
                                f"{self.ollama_url}/api/generate",
                                json={
                                    "model": model_to_use,
                                    "prompt": prompt,
                                    "stream": False,
                                },
                                timeout=(1.5, self.timeout),
                            )
                if resp.status_code == 200:
                    body = resp.json()
                    text = (body.get("response") or "").strip()
                    if text:
                        explanation_text = text
                        provider = "ollama"
                        model_used = model_to_use
            except requests.RequestException as exc:
                logger.debug("Ollama not reachable at %s (%s); using local fallback.", self.ollama_url, exc)
            except Exception as exc:
                logger.debug("Ollama error (%s); using local fallback.", exc)

        if not explanation_text:
            explanation_text = self._fallback_explanation(incident, risk)

        generated_at = datetime.now(timezone.utc).isoformat()
        if persist and cid:
            repository.save_explanation(
                correlation_id=cid,
                explanation=explanation_text,
                provider=provider,
                model=model_used,
                generated_at=generated_at,
            )

        return {
            "correlation_id": cid,
            "explanation": explanation_text,
            "provider": provider,
            "model": model_used,
            "generated_at": generated_at,
        }


# Global singleton instance
ollama_explainer = OllamaExplainer()
