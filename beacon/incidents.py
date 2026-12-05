"""Incident correlation: ingest Alertmanager/Prometheus alerts and link drift to incidents."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from .catalog import ServiceCatalog
from .models import Alert, DriftEvent, Incident, TimelineEntry, utcnow


def _parse_time(value: Any) -> datetime | None:
    if not value or str(value).startswith("0001-"):
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def parse_alertmanager(payload: dict[str, Any]) -> list[Alert]:
    """Parse an Alertmanager webhook (version 4) payload."""
    common = payload.get("commonLabels", {})
    alerts = []
    for a in payload.get("alerts", []):
        labels = {**common, **(a.get("labels") or {})}
        ann = a.get("annotations") or {}
        alerts.append(Alert(
            alertname=labels.get("alertname", "unknown"),
            status=a.get("status", payload.get("status", "firing")),
            service=labels.get("service") or labels.get("app") or labels.get("deployment"),
            namespace=labels.get("namespace"),
            severity=labels.get("severity", "warning"),
            summary=ann.get("summary") or ann.get("description", ""),
            starts_at=_parse_time(a.get("startsAt")) or utcnow(),
            ends_at=_parse_time(a.get("endsAt")),
            fingerprint=a.get("fingerprint") or f"{labels.get('alertname')}/{labels.get('service')}/{labels.get('namespace')}",
            labels=labels,
        ))
    return alerts


class IncidentCorrelator:
    """Keeps active incidents (one per firing alert) and correlates drift with them."""

    def __init__(self, store, catalog: ServiceCatalog, recent_window: timedelta = timedelta(minutes=30)):
        self.store = store
        self.catalog = catalog
        self.recent_window = recent_window

    def ingest(self, alert: Alert) -> Incident | None:
        inc = self.store.find_incident_by_alert(alert.fingerprint)
        if alert.status == "firing":
            if inc and inc.status == "active":
                return inc
            inc = Incident(alert=alert.alertname, service=alert.service, namespace=alert.namespace,
                           started_at=alert.starts_at, severity=alert.severity)
            inc.timeline.append(TimelineEntry(at=alert.starts_at, text=f"Alert fired: {alert.alertname}. {alert.summary}".strip()))
            self.store.save_incident(inc, alert_fingerprint=alert.fingerprint)
            return inc
        if inc and inc.status == "active":
            inc.status = "resolved"
            inc.resolved_at = alert.ends_at or utcnow()
            inc.timeline.append(TimelineEntry(at=inc.resolved_at, text=f"Alert resolved: {alert.alertname}"))
            self.store.save_incident(inc, alert_fingerprint=alert.fingerprint)
        return inc

    def correlate(self, event: DriftEvent) -> tuple[str, Incident | None]:
        """Return (classification, incident).

        emergency_change       active incident on the same service
        possible_emergency     active incident on a dependency or dependent
        expected_gitops        change made by the GitOps controller
        unauthorized_change    no incident explains it
        """
        if event.source == "gitops_sync":
            return "expected_gitops", None
        active = [i for i in self.store.list_incidents() if i.status == "active"]
        same = [i for i in active if i.service and i.service == event.affected_service
                and (i.namespace in (None, event.namespace))]
        if same:
            return "emergency_change", max(same, key=lambda i: i.started_at)
        related = [i for i in active if self.catalog.related(i.service, event.affected_service)]
        if related:
            return "possible_emergency", max(related, key=lambda i: i.started_at)
        label = {"console": "out_of_band_change", "cicd_outside_gitops": "unmanaged_deployment_change"}.get(event.source)
        return label or "unauthorized_change", None

    def link(self, incident: Incident, event: DriftEvent, note: str) -> None:
        if event.event_id not in incident.related_drift_events:
            incident.related_drift_events.append(event.event_id)
        incident.timeline.append(TimelineEntry(at=event.timestamp, text=note, ref=event.event_id))
        self.store.save_incident(incident)
