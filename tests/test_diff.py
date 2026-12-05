"""Meaningful drift: no noise from defaults/status/metadata, real changes are found."""

import copy

from beacon.diff import diff_objects
from beacon.ownership import OwnershipModel

from .conftest import as_live


def _deploy(beacon):
    return copy.deepcopy(beacon.snapshot.get(("Deployment", "payments", "payment-api")))


def test_initial_sync_produces_no_drift(beacon):
    assert beacon.store.list_drift() == []


def test_defaults_status_and_metadata_are_ignored(beacon):
    own = OwnershipModel(beacon.rules.ownership)
    for (kind, _, _), obj in beacon.snapshot.objects.items():
        assert diff_objects(own, kind, obj, as_live(obj)) == [], kind


def test_quantity_normalisation(beacon):
    own = OwnershipModel(beacon.rules.ownership)
    d = _deploy(beacon)
    live = as_live(d)
    live["spec"]["template"]["spec"]["containers"][0]["resources"]["limits"]["cpu"] = "0.25"
    assert diff_objects(own, "Deployment", d, live) == []


def test_container_order_is_not_drift(beacon):
    own = OwnershipModel(beacon.rules.ownership)
    d = _deploy(beacon)
    d["spec"]["template"]["spec"]["containers"].append({"name": "sidecar", "image": "ghcr.io/nginxinc/x:1"})
    live = as_live(d)
    live["spec"]["template"]["spec"]["containers"].reverse()
    assert diff_objects(own, "Deployment", d, live) == []


def test_replica_and_image_changes_are_reported_by_field(beacon):
    own = OwnershipModel(beacon.rules.ownership)
    d = _deploy(beacon)
    live = as_live(d)
    live["spec"]["replicas"] = 12
    live["spec"]["template"]["spec"]["containers"][0]["image"] = "nginx:latest"
    paths = {c.path: (c.old_value, c.new_value) for c in diff_objects(own, "Deployment", d, live)}
    assert paths == {
        "spec.replicas": (3, 12),
        "spec.template.spec.containers[api].image": ("ghcr.io/nginxinc/nginx-unprivileged:1.27-alpine", "nginx:latest"),
    }


def test_live_only_sensitive_fields_are_reported(beacon):
    own = OwnershipModel(beacon.rules.ownership)
    d = _deploy(beacon)
    live = as_live(d)
    live["spec"]["template"]["spec"]["hostNetwork"] = True
    live["spec"]["template"]["spec"]["volumes"] = [{"name": "host", "hostPath": {"path": "/"}}]
    paths = {c.path for c in diff_objects(own, "Deployment", d, live)}
    assert "spec.template.spec.hostNetwork" in paths
    assert "spec.template.spec.volumes[host]" in paths


def test_hpa_owned_replicas_are_ignored(beacon):
    own = OwnershipModel(beacon.rules.ownership)
    d = _deploy(beacon)
    live = as_live(d)
    live["spec"]["replicas"] = 9
    assert diff_objects(own, "Deployment", d, live, hpa_managed=True) == []


def test_unrelated_live_annotations_are_ignored(beacon):
    own = OwnershipModel(beacon.rules.ownership)
    d = _deploy(beacon)
    live = as_live(d)
    live["metadata"]["annotations"]["someone/note"] = "hello"
    live["spec"]["template"]["metadata"]["annotations"] = {"kubectl.kubernetes.io/restartedAt": "now"}
    assert diff_objects(own, "Deployment", d, live) == []
