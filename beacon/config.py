"""Runtime settings and the YAML rule files Beacon loads at startup."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent


def _env_bool(name: str, default: bool) -> bool:
    val = os.getenv(name)
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class Settings:
    cluster: str = field(default_factory=lambda: os.getenv("BEACON_CLUSTER", "prod-sim"))
    namespaces: list[str] = field(
        default_factory=lambda: [n for n in os.getenv("BEACON_NAMESPACES", "payments").split(",") if n]
    )
    gitops_path: Path = field(
        default_factory=lambda: Path(os.getenv("BEACON_GITOPS_PATH", ROOT / "gitops/apps/payment-api/overlays/prod-sim"))
    )
    git_repo_root: Path = field(default_factory=lambda: Path(os.getenv("BEACON_GIT_ROOT", ROOT)))
    config_dir: Path = field(default_factory=lambda: Path(os.getenv("BEACON_CONFIG_DIR", ROOT / "config")))
    outbox_dir: Path | None = field(default_factory=lambda: Path(p) if (p := os.getenv("BEACON_OUTBOX_DIR")) else None)
    db_path: str = field(default_factory=lambda: os.getenv("BEACON_DB", str(ROOT / "beacon.db")))
    dry_run: bool = field(default_factory=lambda: _env_bool("BEACON_DRY_RUN", True))
    # Write remediation PRs to a local outbox even when not in dry-run (used by the kind e2e test).
    pr_outbox: bool = field(default_factory=lambda: _env_bool("BEACON_PR_OUTBOX", False))
    # Fetch the GitOps base branch and check it out (detached) when desired state reloads.
    git_sync: bool = field(default_factory=lambda: _env_bool("BEACON_GIT_SYNC", False))
    # After a merge, wait until the local checkout has the merge commit before re-reading Git.
    wait_for_merge: bool = field(default_factory=lambda: _env_bool("BEACON_WAIT_FOR_MERGE", False))
    pr_poll_seconds: int = field(default_factory=lambda: int(os.getenv("BEACON_PR_POLL_SECONDS", "15")))
    github_token: str | None = field(default_factory=lambda: os.getenv("BEACON_GITHUB_TOKEN"))
    github_repo: str | None = field(default_factory=lambda: os.getenv("BEACON_GITHUB_REPO"))  # owner/name
    github_base: str = field(default_factory=lambda: os.getenv("BEACON_GITHUB_BASE", "main"))
    argocd_url: str | None = field(default_factory=lambda: os.getenv("BEACON_ARGOCD_URL"))
    argocd_token: str | None = field(default_factory=lambda: os.getenv("BEACON_ARGOCD_TOKEN"))
    argocd_app: str = field(default_factory=lambda: os.getenv("BEACON_ARGOCD_APP", "payment-api"))
    argocd_verify_tls: bool = field(default_factory=lambda: _env_bool("BEACON_ARGOCD_VERIFY_TLS", False))
    slack_webhook: str | None = field(default_factory=lambda: os.getenv("BEACON_SLACK_WEBHOOK"))
    dashboard_url: str = field(default_factory=lambda: os.getenv("BEACON_DASHBOARD_URL", "http://localhost:8080"))
    approval_ttl_minutes: int = field(default_factory=lambda: int(os.getenv("BEACON_APPROVAL_TTL_MIN", "240")))
    api_token: str | None = field(default_factory=lambda: os.getenv("BEACON_API_TOKEN"))


def load_yaml(path: Path) -> dict[str, Any]:
    with open(path) as fh:
        return yaml.safe_load(fh) or {}


@dataclass
class RuleSet:
    ownership: dict[str, Any]
    services: dict[str, Any]
    policy: dict[str, Any]

    @classmethod
    def load(cls, config_dir: Path) -> RuleSet:
        return cls(
            ownership=load_yaml(config_dir / "ownership.yaml"),
            services=load_yaml(config_dir / "services.yaml"),
            policy=load_yaml(config_dir / "policy.yaml"),
        )
