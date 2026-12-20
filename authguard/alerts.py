"""Real-time security alert dispatcher (SQLite + SIEM JSONL + notification log)."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from typing import Any

from . import config

_log_lock = threading.Lock()


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def dispatch_alert_notification(alert: dict[str, Any]) -> None:
    """Persist structured alerts to SIEM-friendly JSONL and simulated email log."""
    config.LOGS_DIR.mkdir(parents=True, exist_ok=True)
    record = {
        "timestamp": alert.get("created_at") or utc_now_iso(),
        "id": alert.get("id"),
        "severity": alert.get("severity"),
        "alert_type": alert.get("alert_type"),
        "username": alert.get("username_attempted"),
        "ip_address": alert.get("ip_address"),
        "message": alert.get("message"),
        "user_agent": alert.get("user_agent"),
    }
    with _log_lock:
        try:
            with config.ALERTS_LOG_PATH.open("a", encoding="utf-8") as fp:
                fp.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError:
            pass

        if alert.get("severity") in {"MEDIUM", "HIGH", "CRITICAL"}:
            try:
                with config.NOTIFICATIONS_LOG_PATH.open("a", encoding="utf-8") as fp:
                    fp.write(
                        f"[{record['timestamp']}] [ALERT:{record['severity']}] "
                        f"type={record['alert_type']} target={record['username'] or 'system'} "
                        f"ip={record['ip_address']} | {record['message']}\n"
                    )
            except OSError:
                pass
