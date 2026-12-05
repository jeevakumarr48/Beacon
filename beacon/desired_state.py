"""Desired state: render manifests from Git and index them by resource key."""

from __future__ import annotations

import logging
import shutil
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

log = logging.getLogger(__name__)

ResourceKey = tuple[str, str, str]  # (kind, namespace, name)

WATCHED_KINDS = ("Deployment", "Service", "NetworkPolicy", "Ingress", "ConfigMap", "Role", "RoleBinding")


def key_of(obj: dict[str, Any], default_ns: str = "default") -> ResourceKey:
    md = obj.get("metadata", {})
    return (obj.get("kind", ""), md.get("namespace") or default_ns, md.get("name", ""))


@dataclass
class GitInfo:
    commit: str | None = None
    author: str | None = None
    committed_at: datetime | None = None
    subject: str | None = None


@dataclass
class DesiredSnapshot:
    source_path: str
    objects: dict[ResourceKey, dict[str, Any]] = field(default_factory=dict)
    git: GitInfo = field(default_factory=GitInfo)
    loaded_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def get(self, key: ResourceKey) -> dict[str, Any] | None:
        return self.objects.get(key)

    def namespaces(self) -> set[str]:
        return {k[1] for k in self.objects}

    def hpa_targets(self) -> set[tuple[str, str]]:
        """(namespace, deployment) pairs scaled by an HPA declared in Git."""
        out = set()
        for (kind, ns, _), obj in self.objects.items():
            if kind == "HorizontalPodAutoscaler":
                ref = obj.get("spec", {}).get("scaleTargetRef", {})
                if ref.get("kind") == "Deployment":
                    out.add((ns, ref.get("name")))
        return out


def _iter_docs(text: str) -> Iterable[dict[str, Any]]:
    for doc in yaml.safe_load_all(text):
        if isinstance(doc, dict) and doc.get("kind"):
            if doc["kind"].endswith("List") and "items" in doc:
                yield from doc["items"]
            else:
                yield doc


def _render_kustomize_fallback(path: Path) -> list[dict[str, Any]]:
    """Tiny kustomize subset: ``resources`` and ``namespace``. Used when no binary is installed."""
    kfile = next((path / n for n in ("kustomization.yaml", "kustomization.yml", "Kustomization") if (path / n).exists()), None)
    if kfile is None:
        out = []
        for f in sorted(path.glob("*.y*ml")):
            out.extend(_iter_docs(f.read_text()))
        return out
    spec = yaml.safe_load(kfile.read_text()) or {}
    unsupported = set(spec) - {"apiVersion", "kind", "resources", "namespace", "commonLabels", "labels"}
    if unsupported:
        log.warning("kustomize binary not found; ignoring unsupported fields %s", sorted(unsupported))
    objs: list[dict[str, Any]] = []
    for res in spec.get("resources", []):
        target = (path / res).resolve()
        if target.is_dir():
            objs.extend(_render_kustomize_fallback(target))
        else:
            objs.extend(_iter_docs(target.read_text()))
    if ns := spec.get("namespace"):
        for o in objs:
            if o.get("kind") != "Namespace":
                o.setdefault("metadata", {})["namespace"] = ns
    return objs


def render(path: Path) -> list[dict[str, Any]]:
    """Render a directory with kustomize (or kubectl kustomize) and fall back to a built-in subset."""
    if path.is_file():
        return list(_iter_docs(path.read_text()))
    for cmd in (["kustomize", "build", str(path)], ["kubectl", "kustomize", str(path)]):
        if shutil.which(cmd[0]) and any((path / n).exists() for n in ("kustomization.yaml", "kustomization.yml")):
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            if res.returncode == 0:
                return list(_iter_docs(res.stdout))
            log.warning("%s failed: %s", " ".join(cmd), res.stderr.strip())
    return _render_kustomize_fallback(path)


def git_info(repo_root: Path, path: Path) -> GitInfo:
    if not shutil.which("git"):
        return GitInfo()
    try:
        res = subprocess.run(
            ["git", "-C", str(repo_root), "log", "-1", "--format=%H%x1f%an%x1f%cI%x1f%s", "--", str(path)],
            capture_output=True, text=True, timeout=10,
        )
        if res.returncode != 0 or not res.stdout.strip():
            return GitInfo()
        commit, author, when, subject = res.stdout.strip().split("\x1f", 3)
        return GitInfo(commit=commit, author=author, committed_at=datetime.fromisoformat(when), subject=subject)
    except Exception:  # pragma: no cover - git is optional
        return GitInfo()


def load_snapshot(path: Path, repo_root: Path | None = None, default_ns: str = "default") -> DesiredSnapshot:
    snap = DesiredSnapshot(source_path=str(path))
    for obj in render(path):
        snap.objects[key_of(obj, default_ns)] = obj
    if repo_root:
        snap.git = git_info(repo_root, path)
    log.info("desired state loaded: %d objects from %s (commit %s)", len(snap.objects), path, snap.git.commit)
    return snap
