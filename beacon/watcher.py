"""Real-time Kubernetes watcher.

One thread per (kind, namespace). Each thread lists once to get a consistent
snapshot and a resourceVersion, then watches from that version. On timeout it
re-watches from the last version seen; on 410 Gone (version too old) it relists.
Bookmarks keep the version fresh so reconnects rarely need a relist.
"""

from __future__ import annotations

import logging
import random
import threading
from collections.abc import Callable
from typing import Any

from . import metrics as m

log = logging.getLogger(__name__)

Handler = Callable[[tuple[str, str, str], "dict[str, Any] | None", str], Any]

# kind -> (api class name, list method, apiVersion)
KIND_API = {
    "Deployment": ("AppsV1Api", "list_namespaced_deployment", "apps/v1"),
    "Service": ("CoreV1Api", "list_namespaced_service", "v1"),
    "ConfigMap": ("CoreV1Api", "list_namespaced_config_map", "v1"),
    "NetworkPolicy": ("NetworkingV1Api", "list_namespaced_network_policy", "networking.k8s.io/v1"),
    "Ingress": ("NetworkingV1Api", "list_namespaced_ingress", "networking.k8s.io/v1"),
    "Role": ("RbacAuthorizationV1Api", "list_namespaced_role", "rbac.authorization.k8s.io/v1"),
    "RoleBinding": ("RbacAuthorizationV1Api", "list_namespaced_role_binding", "rbac.authorization.k8s.io/v1"),
}
READ_METHOD = {
    "Deployment": "read_namespaced_deployment", "Service": "read_namespaced_service",
    "ConfigMap": "read_namespaced_config_map", "NetworkPolicy": "read_namespaced_network_policy",
    "Ingress": "read_namespaced_ingress", "Role": "read_namespaced_role", "RoleBinding": "read_namespaced_role_binding",
}


def load_kube_config(context: str | None = None) -> None:
    from kubernetes import config

    try:
        config.load_incluster_config()
        log.info("using in-cluster service account")
    except config.ConfigException:
        config.load_kube_config(context=context)
        log.info("using kubeconfig context %s", context or "(current)")


class KubeWatcher:
    def __init__(self, namespaces: list[str], kinds: list[str], handler: Handler,
                 desired_keys: Callable[[str, str], list] | None = None, timeout_seconds: int = 300):
        from kubernetes import client

        self.client = client
        self.api_client = client.ApiClient()
        self.namespaces, self.kinds = namespaces, kinds
        self.handler = handler
        self.desired_keys = desired_keys
        self.timeout_seconds = timeout_seconds
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self.ready = threading.Event()
        self._synced: set[tuple[str, str]] = set()
        self.resource_versions: dict[tuple[str, str], str | None] = {}

    def _api(self, kind: str):
        cls, method, _ = KIND_API[kind]
        return getattr(getattr(self.client, cls)(self.api_client), method)

    def to_dict(self, kind: str, obj: Any) -> dict[str, Any]:
        d = self.api_client.sanitize_for_serialization(obj)
        d.setdefault("kind", kind)
        d.setdefault("apiVersion", KIND_API[kind][2])
        return d

    def read(self, key: tuple[str, str, str]) -> dict[str, Any] | None:
        from kubernetes.client.rest import ApiException

        kind, ns, name = key
        cls = KIND_API[kind][0]
        try:
            obj = getattr(getattr(self.client, cls)(self.api_client), READ_METHOD[kind])(name, ns)
            return self.to_dict(kind, obj)
        except ApiException as exc:
            if exc.status == 404:
                return None
            raise

    def start(self) -> None:
        for ns in self.namespaces:
            for kind in self.kinds:
                t = threading.Thread(target=self._run, args=(kind, ns), name=f"watch-{kind}-{ns}", daemon=True)
                t.start()
                self._threads.append(t)

    def stop(self) -> None:
        self._stop.set()

    def _relist(self, kind: str, ns: str) -> str:
        lst = self._api(kind)(ns)
        seen = set()
        for item in lst.items:
            d = self.to_dict(kind, item)
            key = (kind, ns, d["metadata"]["name"])
            seen.add(key)
            self.handler(key, d, "SYNC")
        # Resources Git declares but the cluster does not have.
        if self.desired_keys:
            for key in self.desired_keys(kind, ns):
                if key not in seen:
                    self.handler(key, None, "SYNC")
        self._synced.add((kind, ns))
        if len(self._synced) == len(self.namespaces) * len(self.kinds):
            self.ready.set()
        return lst.metadata.resource_version

    def _run(self, kind: str, ns: str) -> None:
        from kubernetes import watch
        from kubernetes.client.rest import ApiException

        rv: str | None = None
        backoff = 1.0
        while not self._stop.is_set():
            try:
                if rv is None:
                    rv = self._relist(kind, ns)
                w = watch.Watch()
                for ev in w.stream(self._api(kind), ns, resource_version=rv, timeout_seconds=self.timeout_seconds,
                                   allow_watch_bookmarks=True, _request_timeout=self.timeout_seconds + 30):
                    if self._stop.is_set():
                        w.stop()
                        return
                    etype = ev["type"]
                    if etype == "ERROR":
                        raw = ev.get("raw_object") or {}
                        if raw.get("code") == 410:
                            m.WATCHER_RECONNECTS.labels(kind, "gone").inc()
                            rv = None
                            break
                        raise RuntimeError(f"watch error: {raw}")
                    obj = ev["object"]
                    meta = obj.metadata if hasattr(obj, "metadata") else None
                    if etype == "BOOKMARK":
                        rv = (ev.get("raw_object") or {}).get("metadata", {}).get("resourceVersion", rv)
                        continue
                    rv = meta.resource_version
                    d = self.to_dict(kind, obj)
                    key = (kind, ns, meta.name)
                    self.handler(key, None if etype == "DELETED" else d, etype)
                else:
                    m.WATCHER_RECONNECTS.labels(kind, "timeout").inc()
                backoff = 1.0
            except ApiException as exc:
                reason = "gone" if exc.status == 410 else f"http_{exc.status}"
                m.WATCHER_RECONNECTS.labels(kind, reason).inc()
                if exc.status == 410:
                    rv = None
                    continue
                log.warning("watch %s/%s failed (%s); retrying in %.0fs", kind, ns, reason, backoff)
                self._sleep(backoff)
                backoff = min(backoff * 2, 60)
            except Exception as exc:  # network drop, API server restart
                m.WATCHER_RECONNECTS.labels(kind, "error").inc()
                log.warning("watch %s/%s dropped: %s; retrying in %.0fs", kind, ns, exc, backoff)
                self._sleep(backoff)
                backoff = min(backoff * 2, 60)
            finally:
                self.resource_versions[(kind, ns)] = rv

    def _sleep(self, seconds: float) -> None:
        self._stop.wait(seconds + random.uniform(0, seconds / 4))
