"""
decision/policy.py
==================
Station 6 — Decide: Policy Enforcement Engine.

Maps risk scores to enforcement actions (ALLOW, MONITOR, WARN,
STRONG_WARNING, BLOCK) using thresholds in configs/base.yaml,
dispatches Station 7 response actions (Windows toast notifications and
safe file quarantine), and records decisions in SQLite.
"""

from __future__ import annotations

import logging
from typing import Any, Optional

from configs.loader import get_config
from decision.response.quarantine import quarantine_file
from decision.response.toast import send_toast_notification
from storage import repository

logger = logging.getLogger(__name__)


class DecisionPolicyEngine:
    """
    Evaluates risk scores against policy thresholds and executes
    configured active response actions.
    """

    def __init__(self):
        cfg = get_config()
        self.thresholds = cfg.get("decision_thresholds", {
            "allow_max": 0.30,
            "monitor_max": 0.60,
            "warn_max": 0.80,
            "strong_warning_max": 0.95,
        })
        dec_cfg = cfg.get("decision", {})
        self.enable_toast = bool(dec_cfg.get("enable_toast_notifications", True))
        self.enable_quarantine = bool(dec_cfg.get("enable_auto_quarantine", True))
        self.notify_actions = set(dec_cfg.get("notify_on_actions", ["WARN", "STRONG_WARNING", "BLOCK"]))
        self.quarantine_actions = set(dec_cfg.get("quarantine_on_actions", ["STRONG_WARNING", "BLOCK"]))

    def classify_action(self, risk_score: float) -> tuple[str, str]:
        """Map a normalized risk score [0.00, 1.00] to (severity, action)."""
        allow_max = self.thresholds.get("allow_max", 0.30)
        monitor_max = self.thresholds.get("monitor_max", 0.60)
        warn_max = self.thresholds.get("warn_max", 0.80)
        strong_max = self.thresholds.get("strong_warning_max", 0.95)

        if risk_score <= allow_max:
            return "LOW", "ALLOW"
        if risk_score <= monitor_max:
            return "MEDIUM", "MONITOR"
        if risk_score <= warn_max:
            return "HIGH", "WARN"
        if risk_score <= strong_max:
            return "CRITICAL", "STRONG_WARNING"
        return "CRITICAL", "BLOCK"

    def evaluate_and_act(
        self,
        risk_score: float,
        reason: str,
        correlation_id: Optional[str] = None,
        event_id: Optional[str] = None,
        file_path: Optional[str] = None,
        persist: bool = True,
        dispatch_responses: bool = True,
    ) -> dict[str, Any]:
        """
        Determine enforcement action for a risk score, trigger toast/quarantine
        responses when policy requires, and log the decision.
        """
        severity, action = self.classify_action(risk_score)
        notified = False
        quarantined = False
        quarantine_record = None

        if dispatch_responses:
            if self.enable_toast and action in self.notify_actions:
                notified = send_toast_notification(
                    title=f"Threat Action: {action}",
                    message=reason,
                    severity=severity,
                )

            if self.enable_quarantine and action in self.quarantine_actions and file_path:
                quarantine_record = quarantine_file(
                    file_path=file_path,
                    reason=reason,
                    correlation_id=correlation_id,
                )
                quarantined = quarantine_record is not None

        details = {
            "file_path": file_path,
            "quarantine_record": quarantine_record,
        }

        decision_id = None
        if persist:
            decision_id = repository.save_decision(
                action=action,
                risk_score=risk_score,
                severity=severity,
                reason=reason,
                correlation_id=correlation_id,
                event_id=event_id,
                notified=notified,
                quarantined=quarantined,
                details=details,
            )

        return {
            "decision_id": decision_id,
            "correlation_id": correlation_id,
            "event_id": event_id,
            "risk_score": round(float(risk_score), 4),
            "severity": severity,
            "action": action,
            "notified": notified,
            "quarantined": quarantined,
            "quarantine_record": quarantine_record,
            "reason": reason,
        }


# Global singleton instance
policy_engine = DecisionPolicyEngine()
