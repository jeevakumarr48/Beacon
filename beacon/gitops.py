"""Edit manifests in the GitOps repo and open remediation pull requests on GitHub."""

from __future__ import annotations

import base64
import copy
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import yaml

from .models import DriftEvent, Remediation

log = logging.getLogger(__name__)
_SEG = re.compile(r"([^.\[\]]+)(?:\[([^\]]+)\])?")


def _segments(path: str) -> list[tuple[str, str | None]]:
    """Split ``a.b[x].c`` into [(a,None),(b,x),(c,None)]. Annotation keys with dots are not editable here."""
    return [(m.group(1), m.group(2)) for m in _SEG.finditer(path)]


def set_path(obj: dict[str, Any], path: str, value: Any) -> None:
    """Set (or delete, when value is None) a field addressed by a Beacon path."""
    segs = _segments(path)
    cur: Any = obj
    for i, (key, item) in enumerate(segs):
        last = i == len(segs) - 1
        if item is None:
            if last:
                if value is None:
                    cur.pop(key, None)
                else:
                    cur[key] = copy.deepcopy(value)
                return
            cur = cur.setdefault(key, {})
        else:
            lst = cur.setdefault(key, [])
            match = next((x for x in lst if isinstance(x, dict) and x.get("name") == item), None)
            if last:
                if value is None:
                    cur[key] = [x for x in lst if x is not match]
                elif match is None:
                    lst.append(copy.deepcopy(value))
                else:
                    lst[lst.index(match)] = copy.deepcopy(value)
                return
            if match is None:
                match = {"name": item}
                lst.append(match)
            cur = match


def find_manifest(root: Path, kind: str, name: str, namespace: str) -> tuple[Path, int] | None:
    """Locate the file and document index that declares a resource."""
    for f in sorted(root.rglob("*.y*ml")):
        if f.name.startswith("kustomization"):
            continue
        try:
            docs = list(yaml.safe_load_all(f.read_text()))
        except yaml.YAMLError:
            continue
        for i, d in enumerate(docs):
            if isinstance(d, dict) and d.get("kind") == kind and d.get("metadata", {}).get("name") == name \
                    and d.get("metadata", {}).get("namespace", namespace) == namespace:
                return f, i
    return None


def clean_live(obj: dict[str, Any]) -> dict[str, Any]:
    o = copy.deepcopy(obj)
    o.pop("status", None)
    md = o.get("metadata", {})
    for k in ("resourceVersion", "uid", "generation", "creationTimestamp", "managedFields", "selfLink", "ownerReferences"):
        md.pop(k, None)
    ann = md.get("annotations") or {}
    ann.pop("kubectl.kubernetes.io/last-applied-configuration", None)
    if not ann:
        md.pop("annotations", None)
    return o


def _dump(docs: list[Any]) -> str:
    return yaml.safe_dump_all(docs, sort_keys=False, default_flow_style=False)


def plan_changes(event: DriftEvent, mode: str, gitops_root: Path, repo_root: Path,
                 live: dict[str, Any] | None) -> dict[str, str]:
    """Return {repo-relative path: new file content} for the remediation.

    revert: Git already holds the right state. Stamp the resource with a
            ``beacon.io/remediation`` annotation so the merge is traceable and
            Argo CD re-applies the Git version.
    codify: write the live values into Git so Git matches the cluster.
    """
    found = find_manifest(gitops_root, event.resource_type, event.resource_name, event.namespace)
    if found is None:
        if mode == "codify" and live is not None:
            rel = gitops_root / f"{event.resource_type.lower()}-{event.resource_name}.yaml"
            return {str(rel.relative_to(repo_root)): _dump([clean_live(live)])}
        if mode == "revert" and event.change_type.value == "added":
            # Nothing in Git to restore; the PR documents that the resource must be removed.
            rel = repo_root / "remediations" / f"{event.event_id}.md"
            return {str(rel.relative_to(repo_root)): f"Delete {event.resource_type}/{event.resource_name} "
                    f"in {event.namespace}: it is not declared in Git.\n"}
        raise FileNotFoundError(f"No manifest for {event.resource_type}/{event.resource_name}")
    path, idx = found
    docs = list(yaml.safe_load_all(path.read_text()))
    doc = docs[idx]
    if mode == "codify":
        if event.change_type.value == "deleted":
            docs.pop(idx)
        else:
            for c in event.changes:
                if not c.path.startswith("("):
                    set_path(doc, c.path, c.new_value)
    else:
        doc.setdefault("metadata", {}).setdefault("annotations", {})["beacon.io/remediation"] = event.event_id
    return {str(path.relative_to(repo_root)): _dump(docs)}


def render_pr_body(event: DriftEvent, mode: str, incident_ref: str | None, dashboard_url: str) -> str:
    rows = "\n".join(f"| `{c.path}` | `{c.old_value}` | `{c.new_value}` |" for c in event.changes) or "| (none) | | |"
    choice = ("- [x] Retain the live change and codify it in Git\n- [ ] Revert to the Git state"
              if mode == "codify" else
              "- [ ] Retain the live change and codify it in Git\n- [x] Revert to the Git state")
    violations = "\n".join(f"- {v}" for v in event.policy_violations) or "- none"
    revert_plan = (f"Revert this PR; Argo CD then restores `{event.field}` to `{event.new_value}`."
                   if mode == "codify" else
                   "Merging re-applies the Git version through Argo CD. Revert this PR to stop the sync.")
    return f"""## Beacon remediation

### Detected change

| | |
|---|---|
| Resource | `{event.resource_type}/{event.resource_name}` |
| Namespace | `{event.namespace}` |
| Cluster | `{event.cluster}` |
| Change | {event.change_type.value} ({event.drift_type}) |
| Source | {event.source}{f" ({event.actor})" if event.actor else ""} |
| Git commit | `{event.git_commit or "unknown"}` |

| Field | Git (desired) | Live |
|---|---|---|
{rows}

### Risk assessment

- Risk type: {", ".join(r.value for r in event.risk_types) or event.risk_type.value}
- Risk score: **{event.risk_score}/100**
- Severity: **{event.severity.value}**
- Classification: {event.classification}
- Related alert: {event.related_alert or "none"}
- Incident: {incident_ref or "none"}

{event.explanation}

**Policy violations**

{violations}

### Recommended action

{event.recommended_action}

{choice}

### Rollback plan

{revert_plan}

### Approval

- [ ] Service owner approval ({event.owner or "unknown owner"})
- [ ] SRE approval
- [ ] Security approval{" (required)" if "security" in [r.value for r in event.risk_types] else ", if applicable"}

---
Beacon event [`{event.event_id}`]({dashboard_url}/#/drift/{event.event_id})
"""


@dataclass
class PullRequest:
    url: str
    number: int | None
    branch: str


class GitHubClient:
    """Minimal GitHub REST client: branch, commit files, open PR, add labels."""

    def __init__(self, token: str, repo: str, base: str = "main", api: str = "https://api.github.com"):
        self.repo, self.base = repo, base
        self.http = httpx.Client(base_url=api, timeout=30, headers={
            "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "beacon-remediator"})

    def _req(self, method: str, url: str, **kw) -> dict[str, Any]:
        r = self.http.request(method, f"/repos/{self.repo}{url}", **kw)
        if r.status_code >= 400:
            raise RuntimeError(f"GitHub {method} {url} -> {r.status_code}: {r.text[:300]}")
        return r.json() if r.content else {}

    def open_pr(self, branch: str, files: dict[str, str], title: str, body: str, labels: list[str],
                reviewers: list[str] | None = None) -> PullRequest:
        sha = self._req("GET", f"/git/ref/heads/{self.base}")["object"]["sha"]
        self._req("POST", "/git/refs", json={"ref": f"refs/heads/{branch}", "sha": sha})
        for path, content in files.items():
            existing = self.http.get(f"/repos/{self.repo}/contents/{path}", params={"ref": branch})
            payload = {"message": f"beacon: {title}", "branch": branch,
                       "content": base64.b64encode(content.encode()).decode()}
            if existing.status_code == 200:
                payload["sha"] = existing.json()["sha"]
            self._req("PUT", f"/contents/{path}", json=payload)
        pr = self._req("POST", "/pulls", json={"title": title, "head": branch, "base": self.base, "body": body})
        try:
            self._req("POST", f"/issues/{pr['number']}/labels", json={"labels": labels})
            if reviewers:
                self._req("POST", f"/pulls/{pr['number']}/requested_reviewers", json={"reviewers": reviewers})
        except RuntimeError as exc:  # labels/reviewers are best effort
            log.warning("PR decoration failed: %s", exc)
        return PullRequest(url=pr["html_url"], number=pr["number"], branch=branch)

    def pr_state(self, number: int) -> dict[str, Any]:
        pr = self._req("GET", f"/pulls/{number}")
        return {"state": pr["state"], "merged": pr.get("merged", False), "merge_commit_sha": pr.get("merge_commit_sha")}


class OutboxPRClient:
    """Dry-run stand-in for GitHub: writes the PR to a local folder."""

    def __init__(self, root: Path):
        self.root = root

    def open_pr(self, branch: str, files: dict[str, str], title: str, body: str, labels: list[str],
                reviewers: list[str] | None = None) -> PullRequest:
        d = self.root / branch.replace("/", "_")
        (d / "files").mkdir(parents=True, exist_ok=True)
        (d / "PR.md").write_text(f"# {title}\n\nLabels: {', '.join(labels)}\n\n{body}")
        for path, content in files.items():
            target = d / "files" / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content)
        return PullRequest(url=f"file://{d / 'PR.md'}", number=None, branch=branch)

    def pr_state(self, number: int) -> dict[str, Any]:
        return {"state": "open", "merged": False}


def pr_labels(event: DriftEvent) -> list[str]:
    labels = {"beacon", *[r.value for r in event.risk_types if r.value != "low_impact"]}
    if event.severity.value in ("critical", "high"):
        labels.add(event.severity.value)
    return sorted(labels)


def pr_title(event: DriftEvent, mode: str) -> str:
    res = f"{event.resource_type}/{event.resource_name}"
    if event.classification == "emergency_change" and mode == "codify":
        return f"Codify emergency {event.drift_type.replace('_', ' ')} for {res}"
    if mode == "codify":
        return f"Codify live {event.drift_type.replace('_', ' ')} for {res}"
    prefix = "[URGENT] " if event.severity.value == "critical" else ""
    return f"{prefix}Restore Git state for {res} ({event.drift_type.replace('_', ' ')})"


def new_remediation(event: DriftEvent, mode: str) -> Remediation:
    return Remediation(drift_event_id=event.event_id, mode=mode, branch=f"beacon/{event.event_id}-{mode}")
