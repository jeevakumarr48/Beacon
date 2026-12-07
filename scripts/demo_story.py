"""Record Beacon's five-step story on a real cluster: screenshots + caption cards -> GIF/MP4.

1. A Deployment is changed by hand (during a real latency alert).
2. Beacon detects it.
3. Risk classification and incident correlation.
4. A real GitHub remediation PR and a human approval.
5. Argo CD reconciles and Beacon verifies.

Needs: kind cluster with Argo CD, monitoring and Beacon in-cluster (see e2e workflow),
the dashboard at BEACON_URL, GITHUB_TOKEN + GITHUB_REPOSITORY for the PR, and playwright.
Usage: python scripts/demo_story.py demo-out/
"""

from __future__ import annotations

import html
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx
from playwright.sync_api import sync_playwright

URL = os.getenv("BEACON_URL", "http://localhost:8080")
REPO = os.environ["GITHUB_REPOSITORY"]
TOKEN = os.environ["GITHUB_TOKEN"]
OUT = Path(sys.argv[1] if len(sys.argv) > 1 else "demo-out")
OUT.mkdir(parents=True, exist_ok=True)
GH = httpx.Client(base_url="https://api.github.com", timeout=30,
                  headers={"Authorization": f"Bearer {TOKEN}", "Accept": "application/vnd.github+json"})
frames: list[tuple[str, float]] = []

CARD_CSS = """
body{margin:0;width:1280px;height:800px;display:flex;flex-direction:column;justify-content:center;
font:20px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0f1115;color:#e6e8ee;padding:0 90px;box-sizing:border-box}
.step{color:#5b9cff;font-weight:700;letter-spacing:1px;text-transform:uppercase;font-size:16px}
h1{font-size:40px;margin:8px 0 18px}p{color:#aab3c5;margin:0 0 18px}
pre{background:#05070a;border:1px solid #262b36;border-radius:10px;padding:18px 22px;font:15px/1.5 ui-monospace,Menlo,monospace;
color:#c9f7c9;white-space:pre-wrap;max-height:430px;overflow:hidden}
.pr{background:#fff;color:#1f2328;border-radius:10px;padding:18px 26px;max-height:520px;overflow:hidden;font-size:14px}
.pr h1{font-size:22px;margin:0 0 6px}.pr code,.pr td,.pr li,.pr p{color:#1f2328}.pr code{background:#eff1f3;padding:1px 4px;border-radius:4px}.pr table{border-collapse:collapse}.pr td,.pr th{border:1px solid #d0d7de;padding:4px 8px}
.badge{display:inline-block;background:#8250df;color:#fff;border-radius:14px;padding:2px 12px;font-size:13px;margin-left:8px}
"""


def sh(*cmd: str) -> str:
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout.strip()


def api(path: str, method: str = "GET", **kw):
    r = httpx.request(method, URL + path, timeout=30, **kw)
    r.raise_for_status()
    return r.json()


def wait(fn, timeout=180, every=1.0):
    end = time.time() + timeout
    while time.time() < end:
        if (v := fn()):
            return v
        time.sleep(every)
    raise TimeoutError(fn)


def main() -> None:
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1280, "height": 800})

        def shot(name: str, seconds: float = 3.0, caption: str = "") -> None:
            if caption:  # burn a subtitle bar into dashboard frames so the video reads without a voice
                page.evaluate("""c => { let d = document.getElementById('__cap');
                    if (!d) { d = document.createElement('div'); d.id = '__cap'; document.body.appendChild(d); }
                    d.style.cssText = 'position:fixed;left:0;right:0;bottom:0;z-index:99999;padding:16px 40px;' +
                      'background:rgba(5,7,10,.92);color:#fff;font:600 22px/1.4 system-ui,sans-serif;' +
                      'text-align:center;border-top:3px solid #5b9cff';
                    d.textContent = c; }""", caption)
            path = OUT / f"{len(frames):02d}-{name}.png"
            page.screenshot(path=str(path))
            if caption:
                page.evaluate("document.getElementById('__cap')?.remove()")
            frames.append((path.name, seconds))

        def card(step: str, title: str, text: str = "", pre: str = "", raw: str = "", seconds: float = 4.0) -> None:
            body = f'<div class="step">{html.escape(step)}</div><h1>{html.escape(title)}</h1>'
            body += f"<p>{html.escape(text)}</p>" if text else ""
            body += f"<pre>{html.escape(pre)}</pre>" if pre else ""
            body += raw
            page.set_content(f"<html><head><style>{CARD_CSS}</style></head><body>{body}</body></html>")
            shot(step.lower().replace(" ", "-").replace("·", "") or "card", seconds)

        def dash(route: str, wait_s: float = 1.5) -> None:
            page.goto("about:blank")  # set_content keeps the old URL; force a real load of the dashboard
            page.goto(f"{URL}/#/{route}")
            time.sleep(wait_s)
            page.evaluate("window.scrollTo(0,0)")

        card("Beacon", "A safety layer for live Kubernetes changes",
             "Live cluster: kind + Argo CD + Prometheus/Alertmanager. Git is the source of truth. "
             "Everything below is real, recorded in CI.", seconds=4)
        dash("overview")
        shot("overview-clean", 3, "Beacon dashboard: the cluster matches Git, nothing drifted")

        # Real incident: latency SLO breach through Prometheus -> Alertmanager -> Beacon.
        sh("kubectl", "-n", "monitoring", "exec", "deploy/latency-sim", "--", "python", "-c",
           "import urllib.request as u; u.urlopen('http://localhost:8000/set?p95=1.2')")
        inc = wait(lambda: next((i for i in api("/api/v1/incidents") if i["status"] == "active"), None), 180, 2)
        card("Context", "Prometheus: payment-api p95 latency > 800ms",
             "The SLO alert fires in Prometheus and Alertmanager forwards it to Beacon, which opens an incident.",
             pre=f"ALERT {inc['alert']}  service={inc['service']}  namespace={inc['namespace']}  status=firing", seconds=4)

        # 1. Manual change.
        t0 = time.time()
        out = sh("kubectl", "-n", "payments", "scale", "deployment/payment-api", "--replicas=12")
        ev = wait(lambda: next((e for e in api("/api/v1/drift-events") if e["drift_type"] == "replica_change"), None), 60, 0.2)
        detected = time.time() - t0
        card("Step 1 · Manual change", "An on-call engineer scales payment-api by hand",
             "Git says 3 replicas. Nobody opened a PR.",
             pre=f"$ kubectl -n payments scale deployment/payment-api --replicas=12\n{out}", seconds=4)

        # 2. Detection.
        card("Step 2 · Detection", f"Beacon sees it in {detected:.2f}s through the Kubernetes watch API",
             "It compares the live object with Git, ignores controller noise, and reads managedFields "
             "to attribute the change.",
             pre=f"field:   {ev['field']}\nGit:     {ev['old_value']}\nlive:    {ev['new_value']}\n"
                 f"source:  {ev['source']} ({ev['actor']})", seconds=4)
        dash("drift")
        shot("drift-feed", 3.5, "1 · The manual scale shows up as drift: Git says 3 replicas, the cluster runs 12")

        # 3. Risk + incident correlation.
        wait(lambda: api(f"/api/v1/drift-events/{ev['event_id']}")["remediation"], 60, 0.5)
        card("Step 3 · Risk and incident context", "Emergency change, not an unauthorized one",
             "The change hit the same service as the active latency incident, so Beacon allows it, "
             "scores it, and opens a follow-up PR instead of blocking the engineer.", seconds=4)
        dash(f"drift/{ev['event_id']}", 2)
        shot("drift-detail", 5, "2-3 · Who changed what, the risk score, and why it counts as an emergency change")
        dash(f"incidents/{inc['incident_id']}", 1.5)
        shot("incident-timeline", 4, "3 · Incident timeline: the latency alert and the manual change, linked")

        # 4. Real GitHub PR + human approval.
        detail = api(f"/api/v1/drift-events/{ev['event_id']}")
        pr_url = detail["remediation"]["pr_url"]
        number = int(pr_url.rstrip("/").rsplit("/", 1)[1])
        pr = GH.get(f"/repos/{REPO}/pulls/{number}").json()
        rendered = GH.post("/markdown", json={"text": pr["body"], "mode": "gfm", "context": REPO}).text
        labels = "".join(f'<span class="badge">{html.escape(lb["name"])}</span>' for lb in pr.get("labels", []))
        card("Step 4 · GitOps remediation", f"Pull request #{number} opened on GitHub",
             raw=f'<div class="pr"><h1>{html.escape(pr["title"])}{labels}</h1>{rendered}</div>', seconds=7)
        dash(f"drift/{ev['event_id']}", 1.5)
        page.evaluate("window.__beaconPause = true")  # no auto-refresh while we type
        try:
            page.wait_for_selector("#who", timeout=20000)
        except Exception:
            page.screenshot(path=str(OUT / "debug-approval.png"))
            print("approval state:", api(f"/api/v1/drift-events/{ev['event_id']}")["approval"])
            print(page.inner_text("body")[:3000])
            raise
        page.fill("#who", "sre-oncall")
        page.select_option("#role", "service-owner")
        page.select_option("#res", "codify")
        page.fill("#cmt", "Keep 12 replicas: latency is back within SLO with the extra capacity.")
        shot("approval-form", 3.5, "4 · A human approves: keep 12 replicas and write them into Git")
        page.click('button:text-is("Approve")')
        time.sleep(1.2)
        page.evaluate("window.__beaconPause = false")
        shot("approved", 3, "4 · Approved. Beacon pushes the change as a pull request; it never edits the cluster")
        merge = GH.put(f"/repos/{REPO}/pulls/{number}/merge", json={"merge_method": "squash"})
        merge.raise_for_status()
        card("Step 4 · GitOps remediation", f"Reviewer merges PR #{number}",
             "Git now says 12 replicas. Beacon notices the merge by polling the PR; no webhook needed.",
             pre=f"merged: {merge.json().get('sha', '')[:12]}  ->  {pr['base']['ref']}", seconds=4)

        # 5. Argo CD + verification.
        final = wait(lambda: (d := api(f"/api/v1/drift-events/{ev['event_id']}"))["status"] in ("verified", "verification_failed") and d, 240, 2)
        argo = sh("kubectl", "-n", "argocd", "get", "application", "payment-api", "-o",
                  "custom-columns=APP:.metadata.name,SYNC:.status.sync.status,HEALTH:.status.health.status,REVISION:.status.sync.revision")
        replicas = sh("kubectl", "-n", "payments", "get", "deploy/payment-api", "-o", "jsonpath={.spec.replicas}")
        checks = "\n".join(f"{'PASS' if v else 'FAIL'}  {k}" for k, v in final["remediation"]["verification"]["checks"].items())
        card("Step 5 · Reconcile and verify", f"Argo CD syncs, Beacon verifies: {final['status']}",
             pre=f"$ kubectl -n argocd get application payment-api\n{argo}\n\nlive replicas: {replicas}\n\n{checks}", seconds=6)
        dash(f"drift/{ev['event_id']}", 1.5)
        shot("verified", 4, "5 · Argo CD synced the merge and Beacon verified the live state: done")

        sh("kubectl", "-n", "monitoring", "exec", "deploy/latency-sim", "--", "python", "-c",
           "import urllib.request as u; u.urlopen('http://localhost:8000/set?p95=0.1')")
        wait(lambda: not any(i["status"] == "active" for i in api("/api/v1/incidents")), 180, 3)
        dash("audit", 1.5)
        shot("audit", 4, "Every step lands in a tamper-evident, hash-chained audit log")
        card("Beacon", "Detect · understand · decide · remediate through Git · verify · audit",
             "Every step above is in a hash-chained, append-only audit log.", seconds=4)
        browser.close()

    with open(OUT / "frames.txt", "w") as fh:
        for name, secs in frames:
            fh.write(f"file '{name}'\nduration {secs}\n")
        fh.write(f"file '{frames[-1][0]}'\n")
    print(f"{len(frames)} frames in {OUT}")


if __name__ == "__main__":
    main()
