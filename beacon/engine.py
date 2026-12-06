"""The Beacon pipeline: detect -> assess -> correlate -> decide -> remediate -> verify, with audit."""

from __future__ import annotations

import logging
import subprocess
import threading
import time
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

import yaml

from . import metrics as m
from .argocd import ArgoCDClient, NoopArgoCD
from .catalog import ServiceCatalog
from .config import RuleSet, Settings
from .decision import decide
from .desired_state import WATCHED_KINDS, DesiredSnapshot, ResourceKey, key_of, load_snapshot
from .detector import DriftDetector
from .gitops import GitHubClient, OutboxPRClient, new_remediation, plan_changes, pr_labels, pr_title, render_pr_body
from .incidents import IncidentCorrelator
from .models import Alert, Approval, Decision, DriftEvent, DriftStatus, Remediation, Severity, utcnow
from .notify import SlackNotifier
from .ownership import OwnershipModel
from .risk import RiskContext, assess
from .store import Store

log = logging.getLogger(__name__)

APPROVAL_DECISIONS = {Decision.REQUIRE_APPROVAL, Decision.EMERGENCY_FOLLOWUP, Decision.BLOCK_AND_PR}
CLOSED = {DriftStatus.VERIFIED, DriftStatus.RESOLVED, DriftStatus.IGNORED, DriftStatus.REJECTED}
LiveReader = Callable[[ResourceKey], "dict[str, Any] | None"]


class Beacon:
    def __init__(self, settings: Settings, rules: RuleSet | None = None, store: Store | None = None,
                 pr_client: Any = None, argocd: Any = None, notifier: SlackNotifier | None = None,
                 live_reader: LiveReader | None = None):
        self.settings = settings
        self.rules = rules or RuleSet.load(settings.config_dir)
        self.store = store or Store(settings.db_path)
        self.ownership = OwnershipModel(self.rules.ownership)
        self.catalog = ServiceCatalog(self.rules.services)
        self.detector = DriftDetector(self.ownership, self.rules.policy, settings.cluster)
        self.correlator = IncidentCorrelator(self.store, self.catalog)
        self.notifier = notifier or SlackNotifier(settings.slack_webhook, settings.dashboard_url)
        if pr_client is None:
            pr_client = (GitHubClient(settings.github_token, settings.github_repo, settings.github_base)
                         if settings.github_token and settings.github_repo and not (settings.dry_run or settings.pr_outbox)
                         else OutboxPRClient(settings.outbox_dir or Path(settings.git_repo_root) / ".beacon-outbox"))
        self.pr = pr_client
        if argocd is None:
            argocd = (ArgoCDClient(settings.argocd_url, settings.argocd_token, settings.argocd_verify_tls)
                      if settings.argocd_url and settings.argocd_token and not settings.dry_run else NoopArgoCD())
        self.argocd = argocd
        self.live_reader = live_reader
        self.live: dict[ResourceKey, dict[str, Any]] = {}
        self._lock = threading.RLock()
        self.snapshot: DesiredSnapshot = DesiredSnapshot(source_path="")
        self._seen_head: str | None = None
        self.reload_desired(pull=False)
        self._seen_head = self.git_head()

    # -- desired state ---------------------------------------------------------------
    @property
    def environment(self) -> tuple[str, int]:
        return self.catalog.environment(self.settings.cluster)

    def reload_desired(self, pull: bool = False) -> DesiredSnapshot:
        root = Path(self.settings.git_repo_root)
        if pull and (root / ".git").exists():
            if self.settings.git_sync:
                base = self.settings.github_base
                res = subprocess.run(["git", "-C", str(root), "fetch", "-q", "origin", base], capture_output=True, text=True, timeout=120)
                if res.returncode == 0:
                    subprocess.run(["git", "-C", str(root), "checkout", "-q", "--detach", "FETCH_HEAD"],
                                   capture_output=True, timeout=60)
                else:
                    log.warning("git fetch %s failed: %s", base, res.stderr.strip())
            else:
                subprocess.run(["git", "-C", str(root), "pull", "--ff-only", "-q"], capture_output=True, timeout=60)
        default_ns = self.settings.namespaces[0] if self.settings.namespaces else "default"
        snap = load_snapshot(Path(self.settings.gitops_path), root, default_ns)
        snap.objects = {k: v for k, v in snap.objects.items() if k[0] in WATCHED_KINDS or k[0] == "HorizontalPodAutoscaler"}
        with self._lock:
            self.snapshot = snap
        self.store.audit("beacon", "desired_state.loaded", snap.source_path,
                         {"objects": len(snap.objects), "commit": snap.git.commit})
        return snap

    def git_head(self) -> str | None:
        res = subprocess.run(["git", "-C", str(self.settings.git_repo_root), "rev-parse", "HEAD"],
                             capture_output=True, text=True, timeout=30)
        return res.stdout.strip() if res.returncode == 0 else None

    def refresh_if_git_changed(self) -> bool:
        """Re-read Git when the checkout moved (git-sync pulled a new commit) and re-check live state."""
        head = self.git_head()
        if head is None or head == self._seen_head:
            return False
        self._seen_head = head
        self.reload_desired(pull=False)
        with self._lock:
            self.recheck()
        return True

    def desired_keys(self, kind: str, namespace: str) -> list[ResourceKey]:
        return [k for k in self.snapshot.objects if k[0] == kind and k[1] == namespace]

    # -- detection -------------------------------------------------------------------
    def handle_live(self, key: ResourceKey, obj: dict[str, Any] | None, watch_type: str = "MODIFIED") -> list[DriftEvent]:
        """Entry point for every watch event (obj=None means the resource is gone)."""
        m.WATCH_EVENTS.labels(key[0], watch_type).inc()
        with self._lock:
            if obj is None:
                self.live.pop(key, None)
            else:
                self.live[key] = obj
            desired = self.snapshot.get(key)
            findings = self.detector.compare(key, desired, obj, self.snapshot)
            open_events = self.store.open_drift_for(*key)
            found_types = {f.drift_type for f in findings}

            # Drift that disappeared: live went back to Git (by hand, or via our remediation).
            for ev in open_events:
                if ev.drift_type not in found_types:
                    self._close_cleared(ev, obj)

            created: list[DriftEvent] = []
            for f in findings:
                prev = next((e for e in open_events if e.drift_type == f.drift_type), None)
                if prev and prev.fingerprint == f.fingerprint:
                    continue  # same drift, already tracked
                if prev:
                    self._update_existing(prev, f, obj)
                    continue
                created.append(self._process(f, obj))
            self._refresh_gauge()
            return created

    def _context(self, event: DriftEvent, obj: dict[str, Any] | None) -> RiskContext:
        desired = self.snapshot.get((event.resource_type, event.namespace, event.resource_name))
        service = self.catalog.resolve(event.namespace, event.resource_name, obj or desired)
        meta = self.catalog.get(service)
        env, env_crit = self.environment
        return RiskContext(service=service, owner=meta.get("owner"), service_criticality=meta.get("criticality", "medium"),
                           environment=env, environment_criticality=env_crit)

    def _assess(self, event: DriftEvent, obj: dict[str, Any] | None):
        ctx = self._context(event, obj)
        event.affected_service, event.owner = ctx.service, ctx.owner
        classification, incident = self.correlator.correlate(event)
        ctx.emergency = classification == "emergency_change"
        ctx.possible_emergency = classification == "possible_emergency"
        assess(event, ctx, obj, self.rules.policy)
        event.classification = classification
        if incident:
            event.incident_id, event.related_alert = incident.incident_id, incident.alert
        result = decide(event, ctx.environment, self.rules.policy)
        event.decision = result.decision
        event.recommended_action = result.recommended_action
        return result, incident

    def _process(self, event: DriftEvent, obj: dict[str, Any] | None) -> DriftEvent:
        result, incident = self._assess(event, obj)
        if event.decision in (Decision.IGNORE,):
            event.status = DriftStatus.IGNORED
        self.store.save_drift(event)
        self.store.audit("beacon", "drift.detected", event.event_id, {
            "resource": f"{event.resource_type}/{event.namespace}/{event.resource_name}",
            "drift_type": event.drift_type, "changes": [c.model_dump() for c in event.changes],
            "source": event.source, "actor": event.actor})
        self.store.audit("beacon", "risk.assessed", event.event_id, {
            "score": event.risk_score, "severity": event.severity.value, "risk_types": [r.value for r in event.risk_types],
            "breakdown": event.risk_breakdown.model_dump(), "policy_violations": event.policy_violations})
        self.store.audit("beacon", "decision.made", event.event_id, {
            "decision": event.decision.value, "classification": event.classification, "reason": result.reason,
            "dry_run": self.settings.dry_run})

        m.DRIFT_DETECTED.labels(event.resource_type, event.drift_type).inc()
        for r in event.risk_types:
            m.DRIFT_BY_RISK.labels(r.value, event.severity.value).inc()
        for v in event.policy_violations:
            m.POLICY_VIOLATIONS.labels(v.split(":")[0]).inc()
        if event.detection_latency_seconds is not None:
            m.DETECTION_LATENCY.observe(event.detection_latency_seconds)
        m.INCIDENT_CORRELATION.labels(event.classification or "none").inc()

        if incident:
            self.correlator.link(incident, event, f"Beacon detected {event.drift_type.replace('_', ' ')} on "
                                 f"{event.resource_type}/{event.resource_name}: classified as {event.classification}")

        if event.decision in APPROVAL_DECISIONS:
            self._request_approval(event, result.required_approvals, list(result.required_roles))
            # Emergency changes and blocked security drift get a PR straight away; the
            # approval gates the Argo CD sync, not the PR.
            if event.decision == Decision.EMERGENCY_FOLLOWUP:
                self._open_pr(event, "codify")
            elif event.decision == Decision.BLOCK_AND_PR:
                self._open_pr(event, "revert")
        elif event.decision in (Decision.AUTO_RECONCILE, Decision.AUTO_FIX):
            self._auto_reconcile(event)

        self.store.save_drift(event)
        self.notifier.drift(event)
        return event

    def _update_existing(self, prev: DriftEvent, new: DriftEvent, obj: dict[str, Any] | None) -> None:
        prev.changes, prev.field, prev.old_value, prev.new_value = new.changes, new.field, new.old_value, new.new_value
        prev.fingerprint, prev.source, prev.actor = new.fingerprint, new.source, new.actor
        old_decision = prev.decision
        self._assess(prev, obj)
        prev.decision = old_decision if old_decision in APPROVAL_DECISIONS else prev.decision
        self.store.save_drift(prev)
        self.store.audit("beacon", "drift.updated", prev.event_id, {
            "changes": [c.model_dump() for c in new.changes], "score": prev.risk_score})

    def _close_cleared(self, ev: DriftEvent, obj: dict[str, Any] | None) -> None:
        rem = self.store.remediation_for(ev.event_id)
        if rem and (ev.status == DriftStatus.SYNCING or (rem.mode == "revert" and ev.status in (
                DriftStatus.REMEDIATION_CREATED, DriftStatus.APPROVED))):
            self.verify(ev.event_id)
            return
        ev.status = DriftStatus.RESOLVED
        self.store.save_drift(ev)
        self.store.audit("beacon", "drift.resolved", ev.event_id, {"reason": "live state matches Git again"})
        apr = self.store.approval_for(ev.event_id)
        if apr and apr.status == "pending":
            apr.status = "expired"
            apr.comment = "Drift cleared before a decision was made."
            self.store.save_approval(apr)
        if ev.incident_id and (inc := self.store.get_incident(ev.incident_id)):
            self.correlator.link(inc, ev, f"{ev.resource_type}/{ev.resource_name} back in line with Git")

    def _refresh_gauge(self) -> None:
        counts = {s.value: 0 for s in Severity}
        for e in self.store.list_drift(limit=1000):
            if e.status not in CLOSED:
                counts[e.severity.value] += 1
        for sev, n in counts.items():
            m.OPEN_DRIFT.labels(sev).set(n)

    # -- approvals -------------------------------------------------------------------
    def _request_approval(self, event: DriftEvent, required: int, roles: list[str]) -> Approval:
        apr = Approval(drift_event_id=event.event_id, required_approvals=max(1, required), required_roles=roles,
                       expires_at=utcnow() + timedelta(minutes=self.settings.approval_ttl_minutes))
        self.store.save_approval(apr)
        event.status = DriftStatus.PENDING_APPROVAL
        event.remediation_status = "pending_approval"
        self.store.audit("beacon", "approval.requested", apr.approval_id, {
            "drift_event_id": event.event_id, "required_approvals": apr.required_approvals, "roles": roles})
        return apr

    def approve(self, approval_id: str, approver: str, role: str | None = None, comment: str | None = None,
                resolution: str | None = None) -> Approval:
        with self._lock:
            apr = self._pending(approval_id)
            if any(a["approver"] == approver for a in apr.approvers):
                raise ValueError(f"{approver} already approved; a second, different approver is required")
            apr.approvers.append({"approver": approver, "role": role, "comment": comment, "at": utcnow().isoformat()})
            self.store.audit(approver, "approval.approved", approval_id, {"role": role, "comment": comment, "resolution": resolution})
            event = self.store.get_drift(apr.drift_event_id)
            if resolution:
                apr.resolution = resolution
            if len(apr.approvers) < apr.required_approvals:
                self.store.save_approval(apr)
                return apr
            apr.status, apr.approved_at, apr.comment = "approved", utcnow(), comment
            apr.resolution = apr.resolution or self._default_resolution(event)
            self.store.save_approval(apr)
            m.APPROVAL_LATENCY.observe((apr.approved_at - apr.requested_at).total_seconds())
            event.status = DriftStatus.APPROVED
            self.store.save_drift(event)
            self.notifier.send({"text": f":white_check_mark: {', '.join(a['approver'] for a in apr.approvers)} approved "
                                        f"`{apr.resolution}` for {event.resource_type}/{event.resource_name} ({event.event_id})"})
            self._execute(event, apr.resolution)
            return apr

    def reject(self, approval_id: str, approver: str, comment: str | None = None) -> Approval:
        with self._lock:
            apr = self._pending(approval_id)
            apr.status, apr.comment = "rejected", comment
            apr.approvers.append({"approver": approver, "decision": "rejected", "comment": comment, "at": utcnow().isoformat()})
            self.store.save_approval(apr)
            event = self.store.get_drift(apr.drift_event_id)
            event.status, event.remediation_status = DriftStatus.REJECTED, "rejected"
            self.store.save_drift(event)
            self.store.audit(approver, "approval.rejected", approval_id, {"comment": comment, "drift_event_id": event.event_id})
            return apr

    def expire_approvals(self) -> int:
        n = 0
        for apr in self.store.list_approvals("pending"):
            if apr.expires_at and apr.expires_at < utcnow():
                apr.status = "expired"
                self.store.save_approval(apr)
                self.store.audit("beacon", "approval.expired", apr.approval_id, {"drift_event_id": apr.drift_event_id})
                n += 1
        return n

    def _pending(self, approval_id: str) -> Approval:
        apr = self.store.get_approval(approval_id)
        if apr is None:
            raise KeyError(approval_id)
        if apr.status != "pending":
            raise ValueError(f"approval is {apr.status}")
        if apr.expires_at and apr.expires_at < utcnow():
            apr.status = "expired"
            self.store.save_approval(apr)
            raise ValueError("approval expired")
        return apr

    @staticmethod
    def _default_resolution(event: DriftEvent) -> str:
        return "codify" if event.decision == Decision.EMERGENCY_FOLLOWUP else "revert"

    # -- remediation -----------------------------------------------------------------
    def _open_pr(self, event: DriftEvent, mode: str) -> Remediation:
        existing = self.store.remediation_for(event.event_id)
        if existing and existing.mode == mode and existing.pr_url:
            return existing
        rem = new_remediation(event, mode)
        gitops_root = Path(self.settings.git_repo_root) / "gitops"
        live = self.live.get((event.resource_type, event.namespace, event.resource_name))
        try:
            rem.file_changes = plan_changes(event, mode, gitops_root, Path(self.settings.git_repo_root), live)
            rem.pr_body = render_pr_body(event, mode, event.incident_id, self.settings.dashboard_url)
            reviewers = []  # GitHub logins come from CODEOWNERS in a real repo
            pr = self.pr.open_pr(rem.branch, rem.file_changes, pr_title(event, mode), rem.pr_body, pr_labels(event), reviewers)
            rem.pr_url, rem.pr_number, rem.status = pr.url, pr.number, "created"
            event.remediation_pr, event.remediation_status = pr.url, "pr_open"
            m.REMEDIATION_PR.labels(mode).inc()
            self.store.audit("beacon", "remediation.pr_created", event.event_id,
                             {"mode": mode, "pr": pr.url, "files": list(rem.file_changes)})
        except Exception as exc:  # GitHub down, manifest missing, ...
            rem.status = "failed"
            event.remediation_status = "pr_failed"
            self.store.audit("beacon", "remediation.pr_failed", event.event_id, {"mode": mode, "error": str(exc)})
            self.notifier.send({"text": f":x: Beacon could not open a remediation PR for {event.event_id}: {exc}"})
            log.exception("PR creation failed")
        self.store.save_remediation(rem)
        self.store.save_drift(event)
        return rem

    def _execute(self, event: DriftEvent, mode: str) -> Remediation:
        rem = self._open_pr(event, mode)
        if rem.status != "failed":
            event.status = DriftStatus.REMEDIATION_CREATED
        self.store.save_drift(event)
        return rem

    def _auto_reconcile(self, event: DriftEvent) -> None:
        if self.settings.dry_run:
            self.store.audit("beacon", "reconcile.dry_run", event.event_id, {"would": "argocd sync"})
            return
        res = self.argocd.sync(self.settings.argocd_app)
        event.status = DriftStatus.SYNCING
        self.store.audit("beacon", "reconcile.sync_triggered", event.event_id, {"argocd": res})

    def _wait_for_commit(self, sha: str, timeout: float = 120) -> bool:
        """Wait until the local GitOps checkout contains ``sha`` (git-sync or a fetch brings it in)."""
        root = Path(self.settings.git_repo_root)
        deadline = time.monotonic() + timeout
        while True:
            if self.settings.git_sync:
                self.reload_desired(pull=True)
            res = subprocess.run(["git", "-C", str(root), "merge-base", "--is-ancestor", sha, "HEAD"],
                                 capture_output=True, timeout=30)
            if res.returncode == 0:
                return True
            if time.monotonic() > deadline:
                log.warning("merge commit %s did not reach %s within %ss", sha, root, timeout)
                return False
            time.sleep(3)

    def on_pr_merged(self, event_id: str, merge_sha: str | None = None) -> DriftEvent:
        """Called by the PR poller, the GitHub webhook or the CLI once a remediation PR is merged."""
        if merge_sha and self.settings.wait_for_merge:
            self._wait_for_commit(merge_sha)  # outside the lock: the watcher keeps running
        with self._lock:
            event = self.store.get_drift(event_id)
            if event is None:
                raise KeyError(event_id)
            rem = self.store.remediation_for(event_id)
            apr = self.store.approval_for(event_id)
            if apr and apr.status != "approved":
                # The PR was merged in GitHub: that review counts as the approval.
                apr.status, apr.approved_at = "approved", utcnow()
                apr.approvers.append({"approver": "github-pr-review", "at": utcnow().isoformat()})
                apr.resolution = apr.resolution or (rem.mode if rem else self._default_resolution(event))
                self.store.save_approval(apr)
            if rem:
                rem.status = "merged"
                self.store.save_remediation(rem)
            self.store.audit("github", "remediation.merged", event_id, {"sha": merge_sha, "pr": event.remediation_pr})
            event.status, event.remediation_status = DriftStatus.SYNCING, "syncing"
            self.store.save_drift(event)
            self.reload_desired(pull=True)
            res = self.argocd.sync(self.settings.argocd_app, merge_sha)
            self.store.audit("beacon", "argocd.sync_triggered", event_id, {"app": self.settings.argocd_app, "result": res})
            # Git changed (e.g. a codify PR): re-evaluate what is already running against it.
            self.recheck()
            return self.store.get_drift(event_id)

    def recheck(self) -> None:
        """Re-run detection for every cached live object and every desired object, e.g. after Git changed."""
        keys = set(self.live) | set(self.snapshot.objects)
        for key in keys:
            if key[0] == "HorizontalPodAutoscaler" or key[1] not in self.settings.namespaces:
                continue
            self.handle_live(key, self.live.get(key), "RECHECK")

    def poll_prs(self) -> list[str]:
        """Check open remediation PRs on GitHub; a merge triggers the Argo CD sync (no webhook needed)."""
        merged = []
        for rem in self.store.list_remediations():
            if rem.status != "created" or rem.pr_number is None:
                continue
            try:
                st = self.pr.pr_state(rem.pr_number)
            except Exception as exc:  # GitHub hiccup: try again next round
                log.warning("PR state check failed for #%s: %s", rem.pr_number, exc)
                continue
            if st.get("merged"):
                self.on_pr_merged(rem.drift_event_id, st.get("merge_commit_sha"))
                merged.append(rem.drift_event_id)
            elif st.get("state") == "closed":
                rem.status = "closed"
                self.store.save_remediation(rem)
                self.store.audit("github", "remediation.closed_unmerged", rem.drift_event_id, {"pr": rem.pr_url})
        return merged

    # -- verification ----------------------------------------------------------------
    def verify(self, event_id: str, attempt: int = 0, max_attempts: int = 12, retry_seconds: float = 5.0) -> dict[str, Any]:
        event = self.store.get_drift(event_id)
        if event is None:
            raise KeyError(event_id)
        key = (event.resource_type, event.namespace, event.resource_name)
        live = self.live_reader(key) if self.live_reader else self.live.get(key)
        desired = self.snapshot.get(key)
        rem = self.store.remediation_for(event_id)
        checks: dict[str, bool] = {}
        checks["resource_exists"] = (live is not None) == (desired is not None)
        checks["matches_desired"] = not self.detector.compare(key, desired, live, self.snapshot)
        if event.resource_type == "Deployment" and live:
            st, spec = live.get("status") or {}, live.get("spec") or {}
            checks["deployment_available"] = (st.get("availableReplicas") or 0) >= (spec.get("replicas") or 0) \
                if st else True
        active = [i for i in self.store.list_incidents()
                  if i.status == "active" and i.service == event.affected_service and i.severity in ("critical",)]
        checks["no_critical_alerts"] = not active
        argo = self.argocd.status(self.settings.argocd_app)
        if not argo.get("dry_run"):
            checks["argocd_synced"] = argo.get("sync") == "Synced"
        ok = all(checks.values())
        result = {"ok": ok, "checks": checks, "argocd": argo, "at": utcnow().isoformat(), "attempt": attempt}
        still_syncing = not ok and attempt < max_attempts
        if still_syncing:
            # Argo CD may still be running, or pods are still rolling out: check again shortly
            # and only report a failure once the retry budget is spent.
            event.status, event.remediation_status = DriftStatus.SYNCING, "verifying"
            self.store.save_drift(event)
            t = threading.Timer(retry_seconds, self.verify, args=(event_id, attempt + 1, max_attempts, retry_seconds))
            t.daemon = True
            t.start()
            return {**result, "pending": True}
        event.status = DriftStatus.VERIFIED if ok else DriftStatus.VERIFICATION_FAILED
        event.remediation_status = "verified" if ok else "verification_failed"
        self.store.save_drift(event)
        if rem:
            rem.status, rem.verification = ("verified" if ok else "failed"), result
            self.store.save_remediation(rem)
        (m.REMEDIATION_SUCCESS if ok else m.VERIFICATION_FAILURES).inc()
        self.store.audit("beacon", "verification." + ("passed" if ok else "failed"), event_id, result)
        if ok:
            self.notifier.send({"text": f":large_green_circle: Verified: {event.resource_type}/{event.resource_name} "
                                        f"matches Git and Argo CD is synced ({event_id})"})
        else:
            self.notifier.send({"text": f":x: Beacon verification failed for {event.resource_type}/{event.resource_name} "
                                        f"({event_id}): {[k for k, v in checks.items() if not v]}"})
        if event.incident_id and (inc := self.store.get_incident(event.incident_id)):
            self.correlator.link(inc, event, f"Verification {'passed' if ok else 'FAILED'} for {event.resource_type}/{event.resource_name}")
        return result

    # -- alerts ------------------------------------------------------------------------
    def ingest_alerts(self, alerts: list[Alert]) -> list[str]:
        ids = []
        for a in alerts:
            inc = self.correlator.ingest(a)
            if inc:
                ids.append(inc.incident_id)
                self.store.audit("alertmanager", f"alert.{a.status}", inc.incident_id,
                                 {"alertname": a.alertname, "service": a.service, "namespace": a.namespace})
        return ids

    # -- simulation ------------------------------------------------------------------
    def simulate(self, manifests: str) -> list[dict[str, Any]]:
        """Assess a proposed manifest against Git and policy without touching the cluster or the store."""
        out = []
        default_ns = self.settings.namespaces[0] if self.settings.namespaces else "default"
        for doc in yaml.safe_load_all(manifests):
            if not isinstance(doc, dict) or not doc.get("kind"):
                continue
            key = key_of(doc, default_ns)
            desired = self.snapshot.get(key)
            findings = self.detector.compare(key, desired, doc, self.snapshot)
            results = []
            for f in findings:
                f.source = "simulation"
                ctx = self._context(f, doc)
                assess(f, ctx, doc, self.rules.policy)
                from .risk import scan_object
                f.policy_violations = sorted(set(f.policy_violations) | set(scan_object(doc, self.rules.policy)))
                d = decide(f, ctx.environment, self.rules.policy)
                results.append({
                    "drift_type": f.drift_type, "changes": [c.model_dump() for c in f.changes],
                    "risk_score": f.risk_score, "severity": f.severity.value,
                    "risk_types": [r.value for r in f.risk_types], "policy_violations": f.policy_violations,
                    "explanation": f.explanation, "decision": d.decision.value,
                    "merge_gate": "block" if d.decision == Decision.BLOCK_AND_PR or f.severity.rank >= Severity.HIGH.rank else "review"
                    if d.decision in APPROVAL_DECISIONS else "pass",
                    "recommended_action": d.recommended_action,
                })
            out.append({"resource": f"{key[0]}/{key[1]}/{key[2]}", "in_git": desired is not None, "findings": results})
        return out
