"""GitHub remediation flow: PR creation against the REST API and merge detection by polling."""

import base64
import copy
import json

import httpx

from beacon.gitops import GitHubClient, PullRequest
from beacon.models import DriftStatus

from .conftest import touched


def test_github_client_opens_pr_with_labels():
    calls = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append((req.method, req.url.path, json.loads(req.content) if req.content else None))
        p = req.url.path
        if req.method == "GET" and p.endswith("/git/ref/heads/e2e/base"):
            return httpx.Response(200, json={"object": {"sha": "abc123"}})
        if req.method == "POST" and p.endswith("/git/refs"):
            return httpx.Response(201, json={})
        if req.method == "GET" and "/contents/" in p:
            return httpx.Response(200, json={"sha": "filesha"})
        if req.method == "PUT" and "/contents/" in p:
            return httpx.Response(200, json={})
        if req.method == "POST" and p.endswith("/pulls"):
            return httpx.Response(201, json={"number": 7, "html_url": "https://github.com/o/r/pull/7"})
        if p.endswith("/labels"):
            return httpx.Response(200, json=[])
        if req.method == "GET" and p.endswith("/pulls/7"):
            return httpx.Response(200, json={"state": "closed", "merged": True, "merge_commit_sha": "m1"})
        return httpx.Response(404, json={"message": p})

    gh = GitHubClient("tok", "o/r", base="e2e/base")
    gh.http = httpx.Client(base_url="https://api.github.com", transport=httpx.MockTransport(handler))
    pr = gh.open_pr("beacon/drv_1-revert", {"gitops/x.yaml": "a: 1\n"}, "Restore", "body", ["beacon", "security"])
    assert pr.url.endswith("/pull/7") and pr.number == 7
    put = next(c for c in calls if c[0] == "PUT")
    assert put[2]["sha"] == "filesha" and put[2]["branch"] == "beacon/drv_1-revert"
    assert base64.b64decode(put[2]["content"]).decode() == "a: 1\n"
    pull = next(c for c in calls if c[1].endswith("/pulls") and c[0] == "POST")
    assert pull[2]["base"] == "e2e/base" and pull[2]["head"] == "beacon/drv_1-revert"
    assert any(c[1].endswith("/issues/7/labels") for c in calls)
    assert gh.pr_state(7) == {"state": "closed", "merged": True, "merge_commit_sha": "m1"}


class FakeGitHub:
    def __init__(self):
        self.prs, self.merged = {}, set()

    def open_pr(self, branch, files, title, body, labels, reviewers=None):
        n = len(self.prs) + 1
        self.prs[n] = files
        return PullRequest(url=f"https://github.com/o/r/pull/{n}", number=n, branch=branch)

    def pr_state(self, number):
        return {"state": "closed" if number in self.merged else "open", "merged": number in self.merged,
                "merge_commit_sha": f"sha{number}" if number in self.merged else None}


def test_codify_pr_merge_detected_by_polling_and_verified(beacon, key, tmp_path):
    gh = FakeGitHub()
    beacon.pr = gh
    k = key("Deployment", "payment-api")
    obj = touched(copy.deepcopy(beacon.live[k]), "kubectl-scale")
    obj["spec"]["replicas"] = 12
    obj["status"] = {"replicas": 12, "availableReplicas": 12, "readyReplicas": 12}
    from beacon.incidents import parse_alertmanager

    from .conftest import FIRING
    beacon.ingest_alerts(parse_alertmanager(FIRING))
    [ev] = beacon.handle_live(k, obj)
    rem = beacon.store.remediation_for(ev.event_id)
    assert rem.pr_number == 1 and "replicas: 12" in next(iter(gh.prs[1].values()))
    assert beacon.poll_prs() == []

    # Simulate the merged Git state: desired now says 12 replicas.
    gh.merged.add(1)
    beacon.snapshot.objects[k]["spec"]["replicas"] = 12
    beacon.reload_desired = lambda pull=False: beacon.snapshot  # Git already "pulled" above
    assert beacon.poll_prs() == [ev.event_id]
    final = beacon.store.get_drift(ev.event_id)
    assert final.status == DriftStatus.VERIFIED, final.status
    assert beacon.store.remediation_for(ev.event_id).status == "verified"
    assert beacon.store.approval_for(ev.event_id).status == "approved"
    assert beacon.poll_prs() == []  # not processed twice


def test_closed_unmerged_pr_is_recorded(beacon, key):
    gh = FakeGitHub()
    beacon.pr = gh
    gh.pr_state = lambda n: {"state": "closed", "merged": False}
    [ev] = beacon.handle_live(key("NetworkPolicy", "payments-default-deny"), None, "DELETED")
    beacon.poll_prs()
    assert beacon.store.remediation_for(ev.event_id).status == "closed"


def test_verification_fails_only_after_retries(beacon, key):
    [ev] = beacon.handle_live(key("NetworkPolicy", "payments-default-deny"), None, "DELETED")
    pending = beacon.verify(ev.event_id, attempt=0, max_attempts=3, retry_seconds=3600)
    assert pending.get("pending") and beacon.store.get_drift(ev.event_id).status == DriftStatus.SYNCING
    final = beacon.verify(ev.event_id, attempt=3, max_attempts=3)
    assert final["ok"] is False and final["checks"]["resource_exists"] is False
    assert beacon.store.get_drift(ev.event_id).status == DriftStatus.VERIFICATION_FAILED


def test_new_git_commit_is_picked_up_and_rechecked(beacon, key, monkeypatch):
    """git-sync moved the checkout: Beacon re-reads Git and re-evaluates live objects."""
    k = key("Deployment", "payment-api")
    obj = touched(copy.deepcopy(beacon.live[k]))
    obj["spec"]["replicas"] = 5
    [ev] = beacon.handle_live(k, obj)
    beacon.snapshot.objects[k]["spec"]["replicas"] = 5          # what the new commit says
    monkeypatch.setattr(beacon, "reload_desired", lambda pull=False: beacon.snapshot)
    monkeypatch.setattr(beacon, "git_head", lambda: "newcommit")
    assert beacon.refresh_if_git_changed() is True
    assert beacon.store.get_drift(ev.event_id).status == DriftStatus.RESOLVED
    assert beacon.refresh_if_git_changed() is False             # same commit: nothing to do
