"""Meaningful field-level diff between a desired (Git) object and a live object.

Rules, modelled on how Argo CD compares objects:
* Fields declared in Git are compared; a field missing live is reported.
* Fields that exist only live are ignored (API defaulting, controllers, webhooks)
  unless the ownership model marks them sensitive (privileged, hostPath, new containers).
* Lists of objects with a ``name`` are matched by name, so reordering is not drift.
* Kubernetes quantities are compared by value, so ``0.25`` equals ``250m``.
"""

from __future__ import annotations

from typing import Any

from .models import FieldChange
from .ownership import OwnershipModel

_MISSING = object()


def _quantity_equal(a: Any, b: Any) -> bool:
    if not (isinstance(a, (str, int, float)) and isinstance(b, (str, int, float))):
        return False
    try:
        from kubernetes.utils import parse_quantity

        return parse_quantity(a) == parse_quantity(b)
    except Exception:
        return False


def _scalar_equal(a: Any, b: Any) -> bool:
    if a == b:
        return True
    if isinstance(a, (int, float)) and isinstance(b, str) or isinstance(b, (int, float)) and isinstance(a, str):
        if str(a) == str(b):
            return True
    return _quantity_equal(a, b)


def _is_named_list(value: Any) -> bool:
    return isinstance(value, list) and bool(value) and all(isinstance(i, dict) and "name" in i for i in value)


def _join(base: str, key: str) -> str:
    return f"{base}.{key}" if base else key


class Differ:
    def __init__(self, ownership: OwnershipModel, kind: str, hpa_managed: bool = False):
        self.own = ownership
        self.kind = kind
        self.hpa = hpa_managed
        self.changes: list[FieldChange] = []

    def run(self, desired: dict[str, Any], live: dict[str, Any]) -> list[FieldChange]:
        self._walk("", desired, live)
        return self.changes

    # -- internals -------------------------------------------------------------------
    def _owned(self, path: str) -> bool:
        return self.own.owner_of(self.kind, path, self.hpa) == "git"

    def _ignored(self, path: str) -> bool:
        return self.own.owner_of(self.kind, path, self.hpa) in ("ignored", "hpa")

    def _record(self, path: str, old: Any, new: Any) -> None:
        self.changes.append(FieldChange(
            path=path,
            old_value=None if old is _MISSING else old,
            new_value=None if new is _MISSING else new,
        ))

    def _walk(self, path: str, desired: Any, live: Any) -> None:
        if path and self._ignored(path):
            return
        if isinstance(desired, dict) and isinstance(live, dict):
            for key, dval in desired.items():
                sub = _join(path, key)
                if key in live:
                    self._walk(sub, dval, live[key])
                elif not self._ignored(sub) and self._owned(sub):
                    self._record(sub, dval, _MISSING)
            for key, lval in live.items():
                if key in desired:
                    continue
                sub = _join(path, key)
                self._live_only(sub, lval)
            return
        if _is_named_list(desired) and (_is_named_list(live) or live == []):
            d_by = {i["name"]: i for i in desired}
            l_by = {i["name"]: i for i in live}
            for name, item in d_by.items():
                sub = f"{path}[{name}]"
                if name in l_by:
                    self._walk(sub, item, l_by[name])
                elif self._owned(sub):
                    self._record(sub, item, _MISSING)
            for name, item in l_by.items():
                if name not in d_by:
                    self._live_only(f"{path}[{name}]", item)
            return
        if isinstance(desired, list) and isinstance(live, list):
            if len(desired) != len(live) or not all(self._deep_equal(d, lv) for d, lv in zip(desired, live, strict=True)):
                if self._owned(path):
                    self._record(path, desired, live)
            return
        if not _scalar_equal(desired, live) and self._owned(path):
            self._record(path, desired, live)

    def _live_only(self, path: str, value: Any) -> None:
        if self._ignored(path):
            return
        if _is_named_list(value) and (self.own.is_sensitive(self.kind, path) or self.own.sensitive_below(self.kind, path)):
            for item in value:
                self._live_only(f"{path}[{item['name']}]", item)
            return
        if self.own.is_sensitive(self.kind, path):
            if value in (None, False, {}, []):
                return  # explicit safe defaults (privileged: false) are not drift
            self._record(path, _MISSING, value)
        elif isinstance(value, dict) and self.own.sensitive_below(self.kind, path):
            for k, v in value.items():
                self._live_only(_join(path, k), v)

    def _deep_equal(self, a: Any, b: Any) -> bool:
        if isinstance(a, dict) and isinstance(b, dict):
            # Live-only keys inside list items are defaulted fields: ignore them.
            return all(k in b and self._deep_equal(v, b[k]) for k, v in a.items())
        if isinstance(a, list) and isinstance(b, list):
            return len(a) == len(b) and all(self._deep_equal(x, y) for x, y in zip(a, b, strict=True))
        return _scalar_equal(a, b)


def diff_objects(
    ownership: OwnershipModel, kind: str, desired: dict[str, Any], live: dict[str, Any], hpa_managed: bool = False
) -> list[FieldChange]:
    return Differ(ownership, kind, hpa_managed).run(desired, live)
