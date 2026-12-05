"""Watcher resumes from resourceVersion and relists on 410 Gone."""

import threading
from types import SimpleNamespace

import pytest

pytest.importorskip("kubernetes")

from beacon import watcher as wmod


class FakeList:
    def __init__(self, items, rv):
        self.items, self.metadata = items, SimpleNamespace(resource_version=rv)


def _obj(name, rv):
    from kubernetes.client import V1ConfigMap, V1ObjectMeta
    return V1ConfigMap(metadata=V1ObjectMeta(name=name, namespace="payments", resource_version=rv), data={"a": "1"})


def test_watch_resume_and_relist(monkeypatch):
    seen, lists = [], []
    stop = threading.Event()

    def handler(key, obj, etype):
        seen.append((etype, key[2], obj is None))

    w = wmod.KubeWatcher(["payments"], ["ConfigMap"], handler, desired_keys=lambda k, ns: [("ConfigMap", ns, "gone-cm")])

    def fake_list(ns, **kw):
        lists.append(kw)
        return FakeList([_obj("cm1", "10")], "10")

    monkeypatch.setattr(w, "_api", lambda kind: fake_list)
    streams = []

    class FakeWatch:
        def stream(self, fn, ns, resource_version=None, **kw):
            streams.append(resource_version)
            if len(streams) == 1:
                yield {"type": "MODIFIED", "object": _obj("cm1", "11"), "raw_object": {}}
                yield {"type": "BOOKMARK", "object": None, "raw_object": {"metadata": {"resourceVersion": "15"}}}
                return  # server timeout -> resume from 15
            if len(streams) == 2:
                yield {"type": "ERROR", "object": None, "raw_object": {"code": 410}}
                return
            stop.set()
            w.stop()
            return
            yield

        def stop(self):
            pass

    monkeypatch.setattr("kubernetes.watch.Watch", FakeWatch)
    t = threading.Thread(target=w._run, args=("ConfigMap", "payments"))
    t.start()
    t.join(5)
    assert streams[:3] == ["10", "15", "10"]  # resumed from bookmark, relisted after 410
    assert len(lists) == 2
    assert ("SYNC", "gone-cm", True) in seen  # desired resource missing live
    assert ("MODIFIED", "cm1", False) in seen
    assert w.ready.is_set()
