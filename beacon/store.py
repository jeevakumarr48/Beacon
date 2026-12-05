"""SQLite persistence. Entities are stored as JSON documents; the audit log is append-only
and hash-chained, with triggers that reject UPDATE and DELETE."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from collections.abc import Iterable
from typing import Any

from .models import Approval, AuditEvent, DriftEvent, Incident, Remediation

SCHEMA = """
CREATE TABLE IF NOT EXISTS drift_events (
    id TEXT PRIMARY KEY, ts TEXT, namespace TEXT, kind TEXT, name TEXT, drift_type TEXT,
    status TEXT, severity TEXT, fingerprint TEXT, doc TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_drift_resource ON drift_events(kind, namespace, name, status);
CREATE TABLE IF NOT EXISTS incidents (id TEXT PRIMARY KEY, alert_fp TEXT, status TEXT, doc TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS approvals (id TEXT PRIMARY KEY, drift_id TEXT, status TEXT, doc TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS remediations (id TEXT PRIMARY KEY, drift_id TEXT, status TEXT, doc TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
    subject TEXT NOT NULL, details TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
"""

_SECRET_HINTS = ("password", "token", "secret", "apikey", "api_key", "private_key", "credential")


def redact(value: Any) -> Any:
    """Redact values under secret-looking keys before they reach the audit log or UI."""
    if isinstance(value, dict):
        return {k: ("***REDACTED***" if any(h in str(k).lower() for h in _SECRET_HINTS) else redact(v))
                for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


def _hash(prev: str, at: str, actor: str, action: str, subject: str, details: str) -> str:
    return hashlib.sha256("\x1f".join([prev, at, actor, action, subject, details]).encode()).hexdigest()


class Store:
    def __init__(self, path: str = ":memory:"):
        self._lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL") if path != ":memory:" else None
        self.db.executescript(SCHEMA)

    # -- drift events ----------------------------------------------------------------
    def save_drift(self, e: DriftEvent) -> None:
        with self._lock:
            self.db.execute(
                "INSERT OR REPLACE INTO drift_events VALUES (?,?,?,?,?,?,?,?,?,?)",
                (e.event_id, e.timestamp.isoformat(), e.namespace, e.resource_type, e.resource_name, e.drift_type,
                 e.status.value, e.severity.value, e.fingerprint, e.model_dump_json()),
            )

    def get_drift(self, event_id: str) -> DriftEvent | None:
        row = self.db.execute("SELECT doc FROM drift_events WHERE id=?", (event_id,)).fetchone()
        return DriftEvent.model_validate_json(row[0]) if row else None

    def list_drift(self, status: str | None = None, limit: int = 200) -> list[DriftEvent]:
        q, args = "SELECT doc FROM drift_events", []
        if status:
            q += " WHERE status=?"
            args.append(status)
        q += " ORDER BY ts DESC LIMIT ?"
        args.append(limit)
        return [DriftEvent.model_validate_json(r[0]) for r in self.db.execute(q, args)]

    def open_drift_for(self, kind: str, namespace: str, name: str) -> list[DriftEvent]:
        rows = self.db.execute(
            "SELECT doc FROM drift_events WHERE kind=? AND namespace=? AND name=? "
            "AND status NOT IN ('verified','resolved','ignored','rejected') ORDER BY ts",
            (kind, namespace, name),
        )
        return [DriftEvent.model_validate_json(r[0]) for r in rows]

    # -- incidents -------------------------------------------------------------------
    def save_incident(self, inc: Incident, alert_fingerprint: str | None = None) -> None:
        with self._lock:
            if alert_fingerprint is None:
                row = self.db.execute("SELECT alert_fp FROM incidents WHERE id=?", (inc.incident_id,)).fetchone()
                alert_fingerprint = row[0] if row else None
            self.db.execute("INSERT OR REPLACE INTO incidents VALUES (?,?,?,?)",
                            (inc.incident_id, alert_fingerprint, inc.status, inc.model_dump_json()))

    def get_incident(self, incident_id: str) -> Incident | None:
        row = self.db.execute("SELECT doc FROM incidents WHERE id=?", (incident_id,)).fetchone()
        return Incident.model_validate_json(row[0]) if row else None

    def find_incident_by_alert(self, fp: str) -> Incident | None:
        row = self.db.execute("SELECT doc FROM incidents WHERE alert_fp=? ORDER BY rowid DESC LIMIT 1", (fp,)).fetchone()
        return Incident.model_validate_json(row[0]) if row else None

    def list_incidents(self) -> list[Incident]:
        return sorted((Incident.model_validate_json(r[0]) for r in self.db.execute("SELECT doc FROM incidents")),
                      key=lambda i: i.started_at, reverse=True)

    # -- approvals / remediations ----------------------------------------------------
    def save_approval(self, a: Approval) -> None:
        with self._lock:
            self.db.execute("INSERT OR REPLACE INTO approvals VALUES (?,?,?,?)",
                            (a.approval_id, a.drift_event_id, a.status, a.model_dump_json()))

    def get_approval(self, approval_id: str) -> Approval | None:
        row = self.db.execute("SELECT doc FROM approvals WHERE id=?", (approval_id,)).fetchone()
        return Approval.model_validate_json(row[0]) if row else None

    def approval_for(self, drift_id: str) -> Approval | None:
        row = self.db.execute("SELECT doc FROM approvals WHERE drift_id=? ORDER BY rowid DESC LIMIT 1", (drift_id,)).fetchone()
        return Approval.model_validate_json(row[0]) if row else None

    def list_approvals(self, status: str | None = None) -> list[Approval]:
        q = "SELECT doc FROM approvals" + (" WHERE status=?" if status else "") + " ORDER BY rowid DESC"
        return [Approval.model_validate_json(r[0]) for r in self.db.execute(q, (status,) if status else ())]

    def save_remediation(self, r: Remediation) -> None:
        with self._lock:
            self.db.execute("INSERT OR REPLACE INTO remediations VALUES (?,?,?,?)",
                            (r.remediation_id, r.drift_event_id, r.status, r.model_dump_json()))

    def remediation_for(self, drift_id: str) -> Remediation | None:
        row = self.db.execute("SELECT doc FROM remediations WHERE drift_id=? ORDER BY rowid DESC LIMIT 1", (drift_id,)).fetchone()
        return Remediation.model_validate_json(row[0]) if row else None

    def list_remediations(self) -> list[Remediation]:
        return [Remediation.model_validate_json(r[0]) for r in self.db.execute("SELECT doc FROM remediations ORDER BY rowid DESC")]

    # -- audit -----------------------------------------------------------------------
    def audit(self, actor: str, action: str, subject: str, details: dict[str, Any] | None = None) -> AuditEvent:
        ev = AuditEvent(actor=actor, action=action, subject=subject, details=redact(details or {}))
        payload = json.dumps(ev.details, sort_keys=True, default=str)
        at = ev.at.isoformat()
        with self._lock:
            row = self.db.execute("SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
            prev = row[0] if row else "genesis"
            h = _hash(prev, at, actor, action, subject, payload)
            cur = self.db.execute(
                "INSERT INTO audit_log (at, actor, action, subject, details, prev_hash, hash) VALUES (?,?,?,?,?,?,?)",
                (at, actor, action, subject, payload, prev, h),
            )
        ev.seq, ev.prev_hash, ev.hash = cur.lastrowid, prev, h
        return ev

    def audit_events(self, subject: str | None = None, limit: int = 500) -> list[AuditEvent]:
        q = "SELECT seq, at, actor, action, subject, details, prev_hash, hash FROM audit_log"
        args: list[Any] = []
        if subject:
            q += " WHERE subject=?"
            args.append(subject)
        q += " ORDER BY seq DESC LIMIT ?"
        args.append(limit)
        return [AuditEvent(seq=r[0], at=r[1], actor=r[2], action=r[3], subject=r[4], details=json.loads(r[5]),
                           prev_hash=r[6], hash=r[7]) for r in self.db.execute(q, args)]

    def verify_audit_chain(self) -> tuple[bool, int | None]:
        """Recompute every hash. Returns (ok, first_bad_seq)."""
        prev = "genesis"
        rows: Iterable = self.db.execute(
            "SELECT seq, at, actor, action, subject, details, prev_hash, hash FROM audit_log ORDER BY seq")
        for seq, at, actor, action, subject, details, prev_hash, h in rows:
            if prev_hash != prev or _hash(prev, at, actor, action, subject, details) != h:
                return False, seq
            prev = h
        return True, None
