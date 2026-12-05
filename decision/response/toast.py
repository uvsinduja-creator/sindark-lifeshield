"""
decision/response/toast.py
===========================
Station 7 — Act: Native Windows Desktop Toast Notifications.

Dispatches non-blocking desktop alerts for WARN / STRONG_WARNING / BLOCK
decisions using PowerShell Windows Toast XML (no external native build deps).
"""

from __future__ import annotations

import logging
import os
import subprocess
from typing import Optional

logger = logging.getLogger(__name__)


def _escape_ps(text: str) -> str:
    return text.replace("'", "''").replace('"', '`"')


def send_toast_notification(
    title: str,
    message: str,
    severity: str = "HIGH",
    timeout_seconds: int = 5,
) -> bool:
    """
    Display a native Windows desktop toast notification.
    Returns True if dispatched cleanly, False otherwise (never raises).
    """
    if os.name != "nt":
        logger.info("[Toast:%s] %s - %s", severity, title, message)
        return False

    safe_title = _escape_ps(f"[LifeShield {severity}] {title}")
    safe_msg = _escape_ps(message)

    ps_script = (
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null; "
        "$template = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent("
        "[Windows.UI.Notifications.ToastTemplateType]::ToastText02); "
        "$textNodes = $template.GetElementsByTagName('text'); "
        f"$textNodes.Item(0).AppendChild($template.CreateTextNode('{safe_title}')) > $null; "
        f"$textNodes.Item(1).AppendChild($template.CreateTextNode('{safe_msg}')) > $null; "
        "$toast = [Windows.UI.Notifications.ToastNotification]::new($template); "
        "$notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('LifeShield Security Agent'); "
        "$notifier.Show($toast);"
    )

    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        if proc.returncode == 0:
            logger.info("Windows toast notification sent: %s", title)
            return True
        logger.debug("Toast powershell exited with %s: %s", proc.returncode, proc.stderr[:200])
        return False
    except Exception as exc:
        logger.debug("Could not dispatch toast notification: %s", exc)
        return False
