"""Beacon CLI. ``beacon serve`` runs the controller; other commands talk to the API."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import threading
from typing import Any

import httpx


def _client() -> httpx.Client:
    headers = {}
    if tok := os.getenv("BEACON_API_TOKEN"):
        headers["Authorization"] = f"Bearer {tok}"
    return httpx.Client(base_url=os.getenv("BEACON_URL", "http://localhost:8080"), headers=headers, timeout=30)


def _call(method: str, path: str, **kw) -> Any:
    with _client() as c:
        r = c.request(method, path, **kw)
    if r.status_code >= 400:
        sys.exit(f"error {r.status_code}: {r.text}")
    return r.json()


def _table(rows: list[dict[str, Any]], cols: list[str]) -> None:
    if not rows:
        print("(none)")
        return
    widths = {c: max(len(c), *(len(str(r.get(c, ""))[:48]) for r in rows)) for c in cols}
    print("  ".join(c.upper().ljust(widths[c]) for c in cols))
    for r in rows:
        print("  ".join(str(r.get(c, ""))[:48].ljust(widths[c]) for c in cols))


def serve(args: argparse.Namespace) -> None:
    import uvicorn

    from .api import create_app
    from .config import Settings
    from .desired_state import WATCHED_KINDS
    from .engine import Beacon

    logging.basicConfig(level=os.getenv("BEACON_LOG_LEVEL", "INFO"),
                        format='{"t":"%(asctime)s","level":"%(levelname)s","logger":"%(name)s","msg":"%(message)s"}')
    settings = Settings()
    # In-cluster the GitOps checkout comes from a git-sync sidecar: wait for the first clone.
    import time
    for _ in range(int(os.getenv("BEACON_GIT_WAIT_SECONDS", "180"))):
        if settings.gitops_path.exists():
            break
        if _ == 0:
            logging.info("waiting for GitOps checkout at %s", settings.gitops_path)
        time.sleep(1)
    watcher = None
    live_reader = None
    if args.demo:
        args.no_watch = True
        os.environ.setdefault("BEACON_DB", ":memory:")
        settings = Settings()
    if not args.no_watch:
        from .watcher import KubeWatcher, load_kube_config

        load_kube_config(args.context)
        holder: dict[str, Any] = {}
        watcher = KubeWatcher(settings.namespaces, list(WATCHED_KINDS),
                              handler=lambda k, o, t: holder["b"].handle_live(k, o, t),
                              desired_keys=lambda kind, ns: holder["b"].desired_keys(kind, ns))
        live_reader = watcher.read
    demo_argo = None
    if args.demo:
        from .demo import DemoArgoCD

        demo_argo = DemoArgoCD()
    beacon = Beacon(settings, live_reader=live_reader, argocd=demo_argo)
    if demo_argo:
        demo_argo.beacon = beacon
    if watcher:
        holder["b"] = beacon
        watcher.start()

    def housekeeping() -> None:
        stop = threading.Event()
        while not stop.wait(settings.pr_poll_seconds):
            try:
                beacon.expire_approvals()
                beacon.refresh_if_git_changed()
                beacon.poll_prs()
            except Exception:  # keep the loop alive
                logging.getLogger("beacon").exception("housekeeping failed")

    threading.Thread(target=housekeeping, daemon=True).start()
    if args.demo:
        from .demo import run_scenarios

        threading.Thread(target=run_scenarios, args=(beacon,), daemon=True).start()
    uvicorn.run(create_app(beacon, watcher), host=args.host, port=args.port, log_level="warning")


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="beacon", description="Beacon: safe decisions for live Kubernetes changes")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the watcher and API")
    s.add_argument("--host", default="0.0.0.0")
    s.add_argument("--port", type=int, default=8080)
    s.add_argument("--context", default=os.getenv("BEACON_KUBE_CONTEXT"))
    s.add_argument("--no-watch", action="store_true", help="API only, no cluster connection")
    s.add_argument("--demo", action="store_true", help="no cluster: replay the demo scenarios in memory")

    sub.add_parser("clusters", help="list clusters")
    d = sub.add_parser("drift", help="drift events")
    dsub = d.add_subparsers(dest="action", required=True)
    dl = dsub.add_parser("list")
    dl.add_argument("--status")
    ds = dsub.add_parser("show")
    ds.add_argument("event_id")

    i = sub.add_parser("incidents", help="incidents")
    isub = i.add_subparsers(dest="action", required=True)
    isub.add_parser("list")
    ish = isub.add_parser("show")
    ish.add_argument("incident_id")

    sub.add_parser("policy", help="show policies")
    sub.add_parser("approvals", help="list pending approvals")
    a = sub.add_parser("approve", help="approve a drift event's remediation")
    a.add_argument("event_id")
    a.add_argument("--as", dest="approver", default=os.getenv("USER", "cli"))
    a.add_argument("--role")
    a.add_argument("--comment")
    a.add_argument("--resolution", choices=["codify", "revert"])
    r = sub.add_parser("reject", help="reject a drift event's remediation")
    r.add_argument("event_id")
    r.add_argument("--as", dest="approver", default=os.getenv("USER", "cli"))
    r.add_argument("--comment")
    rm = sub.add_parser("remediate", help="open a remediation PR for an approved event")
    rm.add_argument("event_id")
    rm.add_argument("--mode", choices=["codify", "revert"], default="revert")
    mg = sub.add_parser("merged", help="tell Beacon a remediation PR was merged (triggers Argo CD sync)")
    mg.add_argument("event_id")
    mg.add_argument("--sha")
    v = sub.add_parser("verify", help="verify a remediation")
    v.add_argument("event_id")
    sm = sub.add_parser("simulate", help="assess a proposed manifest without touching the cluster")
    sm.add_argument("--file", required=True)
    sub.add_parser("notify-test", help="send a test Slack message through the running Beacon")
    au = sub.add_parser("audit", help="audit log")
    au.add_argument("action", choices=["export", "verify"])

    args = p.parse_args(argv)

    if args.cmd == "serve":
        return serve(args)
    if args.cmd == "clusters":
        return _table(_call("GET", "/api/v1/clusters"), ["name", "environment", "namespaces", "live_objects"])
    if args.cmd == "drift" and args.action == "list":
        rows = _call("GET", "/api/v1/drift-events", params={"status": args.status} if args.status else None)
        for row in rows:
            row["resource"] = f"{row['resource_type']}/{row['resource_name']}"
            row["change"] = f"{row.get('field')}: {row.get('old_value')} -> {row.get('new_value')}"
        return _table(rows, ["event_id", "timestamp", "namespace", "resource", "drift_type", "risk_score", "severity", "decision", "status"])
    if args.cmd == "drift":
        return print(json.dumps(_call("GET", f"/api/v1/drift-events/{args.event_id}"), indent=2))
    if args.cmd == "incidents" and args.action == "list":
        return _table(_call("GET", "/api/v1/incidents"), ["incident_id", "alert", "service", "status", "started_at"])
    if args.cmd == "incidents":
        return print(json.dumps(_call("GET", f"/api/v1/incidents/{args.incident_id}"), indent=2))
    if args.cmd == "policy":
        return print(json.dumps(_call("GET", "/api/v1/policies"), indent=2))
    if args.cmd == "approvals":
        return _table(_call("GET", "/api/v1/approvals", params={"status": "pending"}),
                      ["approval_id", "drift_event_id", "required_approvals", "required_roles", "status", "expires_at"])
    if args.cmd in ("approve", "reject"):
        detail = _call("GET", f"/api/v1/drift-events/{args.event_id}")
        apr = detail.get("approval") or sys.exit("no approval for that event")
        body = {"approver": args.approver, "comment": args.comment}
        if args.cmd == "approve":
            body |= {"role": args.role, "resolution": args.resolution}
        return print(json.dumps(_call("POST", f"/api/v1/approvals/{apr['approval_id']}/{args.cmd}", json=body), indent=2))
    if args.cmd == "remediate":
        return print(json.dumps(_call("POST", "/api/v1/remediations", json={"drift_event_id": args.event_id, "mode": args.mode}), indent=2))
    if args.cmd == "merged":
        return print(json.dumps(_call("POST", f"/api/v1/remediations/{args.event_id}/merged", params={"sha": args.sha} if args.sha else None), indent=2))
    if args.cmd == "verify":
        return print(json.dumps(_call("POST", f"/api/v1/drift-events/{args.event_id}/verify"), indent=2))
    if args.cmd == "simulate":
        with open(args.file) as fh:
            return print(json.dumps(_call("POST", "/api/v1/simulate", json={"manifest": fh.read()}), indent=2))
    if args.cmd == "notify-test":
        return print(json.dumps(_call("POST", "/api/v1/notifications/test")))
    if args.cmd == "audit":
        data = _call("GET", "/api/v1/audit-events", params={"limit": 100000})
        if args.action == "verify":
            return print("audit chain valid" if data["chain_valid"] else f"audit chain BROKEN at seq {data['first_invalid_seq']}")
        return print(json.dumps(data, indent=2))


if __name__ == "__main__":
    main()
