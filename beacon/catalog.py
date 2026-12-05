"""Service catalog lookups: which service owns a resource, its criticality and dependencies."""

from __future__ import annotations

from typing import Any


class ServiceCatalog:
    def __init__(self, raw: dict[str, Any]):
        self.clusters: dict[str, dict[str, Any]] = raw.get("clusters", {})
        self.services: dict[str, dict[str, Any]] = raw.get("services", {})
        self.namespace_defaults: dict[str, str] = raw.get("namespace_defaults", {})

    def environment(self, cluster: str) -> tuple[str, int]:
        c = self.clusters.get(cluster, {})
        return c.get("environment", "production"), int(c.get("criticality", 20))

    def resolve(self, namespace: str, name: str, obj: dict[str, Any] | None) -> str | None:
        labels = (obj or {}).get("metadata", {}).get("labels") or {}
        for svc, meta in self.services.items():
            if meta.get("namespace") != namespace:
                continue
            if name == svc or name.startswith(svc + "-"):
                return svc
            ml = meta.get("match_labels") or {}
            if ml and all(labels.get(k) == v for k, v in ml.items()):
                return svc
        return self.namespace_defaults.get(namespace)

    def get(self, service: str | None) -> dict[str, Any]:
        return self.services.get(service or "", {})

    def related(self, a: str | None, b: str | None) -> bool:
        """True when one service depends on the other."""
        if not a or not b or a == b:
            return False
        return b in self.get(a).get("depends_on", []) or a in self.get(b).get("depends_on", [])
