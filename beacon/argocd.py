"""Argo CD REST client: trigger a sync and read sync/health status."""

from __future__ import annotations

from typing import Any

import httpx


class ArgoCDClient:
    def __init__(self, url: str, token: str, verify_tls: bool = False):
        self.http = httpx.Client(base_url=url.rstrip("/"), timeout=30, verify=verify_tls,
                                 headers={"Authorization": f"Bearer {token}"})

    def sync(self, app: str, revision: str | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"prune": False}
        if revision:
            body["revision"] = revision
        r = self.http.post(f"/api/v1/applications/{app}/sync", json=body)
        r.raise_for_status()
        return r.json()

    def status(self, app: str) -> dict[str, Any]:
        r = self.http.get(f"/api/v1/applications/{app}", params={"refresh": "normal"})
        r.raise_for_status()
        st = r.json().get("status", {})
        return {
            "sync": st.get("sync", {}).get("status"),
            "revision": st.get("sync", {}).get("revision"),
            "health": st.get("health", {}).get("status"),
            "operation": (st.get("operationState") or {}).get("phase"),
        }


class NoopArgoCD:
    """Used in dry-run mode or when Argo CD is not configured."""

    def sync(self, app: str, revision: str | None = None) -> dict[str, Any]:
        return {"dry_run": True, "app": app}

    def status(self, app: str) -> dict[str, Any]:
        return {"sync": "Unknown", "health": "Unknown", "operation": None, "dry_run": True}
