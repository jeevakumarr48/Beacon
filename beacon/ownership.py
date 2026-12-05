"""Field ownership: which fields Git owns, which controllers own, and which to ignore.

Concrete paths look like ``spec.template.spec.containers[api].image``.
Patterns replace list keys with ``*``: ``spec.template.spec.containers[*].image``.
A pattern covers a path when the path equals it or sits underneath it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

_KEY_RE = re.compile(r"\[[^\]]*\]")


def to_pattern(path: str) -> str:
    return _KEY_RE.sub("[*]", path)


def covers(pattern: str, path: str) -> bool:
    """True when ``path`` equals ``pattern`` or is nested under it."""
    p = to_pattern(path)
    return p == pattern or p.startswith(pattern + ".") or p.startswith(pattern + "[")


def leads_to(path: str, pattern: str) -> bool:
    """True when ``pattern`` is nested under ``path`` (so we must descend to find it)."""
    p = to_pattern(path)
    return pattern.startswith(p + ".") or pattern.startswith(p + "[")


@dataclass
class KindRules:
    managed_by_git: list[str] = field(default_factory=list)
    managed_by_hpa: list[str] = field(default_factory=list)
    sensitive_live_only: list[str] = field(default_factory=list)
    ignored: list[str] = field(default_factory=list)


class OwnershipModel:
    def __init__(self, raw: dict[str, Any]):
        self.global_ignored: list[str] = raw.get("global_ignored", [])
        self.kinds: dict[str, KindRules] = {
            kind: KindRules(**(rules or {})) for kind, rules in (raw.get("kinds") or {}).items()
        }
        self.extra_ignore: list[dict[str, str]] = raw.get("extra_resource_ignore", [])

    def rules(self, kind: str) -> KindRules:
        return self.kinds.get(kind, KindRules())

    def owner_of(self, kind: str, path: str, hpa_managed: bool = False) -> str:
        """Return ``ignored``, ``hpa``, ``git`` or ``unmanaged`` for a field path."""
        rules = self.rules(kind)
        if any(covers(p, path) for p in self.global_ignored + rules.ignored):
            return "ignored"
        if hpa_managed and any(covers(p, path) for p in rules.managed_by_hpa):
            return "hpa"
        if not rules.managed_by_git or any(covers(p, path) for p in rules.managed_by_git):
            return "git"
        # Anything sensitive is always reportable, even when Git did not list it.
        if self.is_sensitive(kind, path):
            return "git"
        return "unmanaged"

    def is_sensitive(self, kind: str, path: str) -> bool:
        """Exact match: the sensitive field itself, or a new item in a sensitive list."""
        p = to_pattern(path)
        return any(p in (s, s + "[*]") for s in self.rules(kind).sensitive_live_only)

    def sensitive_below(self, kind: str, path: str) -> bool:
        return any(leads_to(path, p) for p in self.rules(kind).sensitive_live_only)

    def ignore_extra(self, kind: str, name: str) -> bool:
        return any(r.get("kind") == kind and r.get("name") == name for r in self.extra_ignore)
