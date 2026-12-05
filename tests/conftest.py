from pathlib import Path

import pytest

from beacon.config import RuleSet, Settings
from beacon.demo import as_live, touched  # noqa: F401  (re-exported for tests)
from beacon.engine import Beacon
from beacon.gitops import OutboxPRClient
from beacon.store import Store

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def settings(tmp_path):
    s = Settings()
    s.cluster = "prod-sim"
    s.namespaces = ["payments"]
    s.gitops_path = ROOT / "gitops/apps/payment-api/overlays/prod-sim"
    s.git_repo_root = ROOT
    s.config_dir = ROOT / "config"
    s.db_path = ":memory:"
    s.dry_run = True
    s.slack_webhook = None
    s.api_token = None
    return s


@pytest.fixture
def beacon(settings, tmp_path):
    b = Beacon(settings, RuleSet.load(settings.config_dir), Store(":memory:"), pr_client=OutboxPRClient(tmp_path / "outbox"))
    # Initial sync: everything in Git is live and healthy.
    for key, obj in list(b.snapshot.objects.items()):
        b.handle_live(key, as_live(obj), "SYNC")
    return b


@pytest.fixture
def key():
    return lambda kind, name: (kind, "payments", name)


FIRING = {
    "version": "4", "status": "firing",
    "alerts": [{
        "status": "firing",
        "labels": {"alertname": "PaymentApiLatencyHigh", "service": "payment-api", "namespace": "payments", "severity": "high"},
        "annotations": {"summary": "payment-api p95 latency > 800ms"},
        "startsAt": "2026-12-05T18:30:00Z", "fingerprint": "lat-1",
    }],
}
