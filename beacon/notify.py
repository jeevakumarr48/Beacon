"""Slack notifications via incoming webhook. No-op when no webhook is configured."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from .models import DriftEvent

log = logging.getLogger(__name__)

_EMOJI = {"critical": ":rotating_light:", "high": ":warning:", "medium": ":large_orange_diamond:",
          "low": ":information_source:", "informational": ":white_circle:"}


def drift_message(e: DriftEvent, dashboard_url: str) -> dict[str, Any]:
    head = f"{_EMOJI.get(e.severity.value, '')} *{e.severity.value.upper()}* drift on `{e.resource_type}/{e.resource_name}` ({e.namespace}, {e.cluster})"
    lines = [
        head,
        e.explanation,
        f"*Risk:* {e.risk_score}/100 · {', '.join(r.value for r in e.risk_types)} · *Decision:* {e.decision.value}",
    ]
    if e.incident_id:
        lines.append(f"*Incident:* {e.incident_id} ({e.related_alert})")
    if e.remediation_pr:
        lines.append(f"*Remediation PR:* {e.remediation_pr}")
    lines.append(f"<{dashboard_url}/#/drift/{e.event_id}|Open in Beacon> · owner: {e.owner or 'unknown'}")
    return {"text": "\n".join(lines)}


class SlackNotifier:
    def __init__(self, webhook: str | None, dashboard_url: str):
        self.webhook, self.dashboard_url = webhook, dashboard_url
        self.sent: list[dict[str, Any]] = []  # kept for tests and the dashboard

    def should_notify(self, e: DriftEvent) -> bool:
        return e.severity.value in ("critical", "high") or e.incident_id is not None \
            or e.decision.value in ("require_approval", "block_and_pr", "emergency_change_allowed", "notify")

    def drift(self, e: DriftEvent) -> bool:
        if not self.should_notify(e):
            return False
        return self.send(drift_message(e, self.dashboard_url))

    def send(self, msg: dict[str, Any]) -> bool:
        self.sent.append(msg)
        if not self.webhook:
            return False
        try:
            r = httpx.post(self.webhook, json=msg, timeout=10)
            return r.status_code < 300
        except httpx.HTTPError as exc:
            log.warning("slack notify failed: %s", exc)
            return False
