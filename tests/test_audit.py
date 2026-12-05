import sqlite3

import pytest

from beacon.store import Store


def test_audit_chain_and_append_only():
    s = Store(":memory:")
    for i in range(5):
        s.audit("tester", "thing.happened", f"x{i}", {"i": i, "api_token": "hunter2"})
    assert s.verify_audit_chain() == (True, None)
    assert s.audit_events()[0].details["api_token"] == "***REDACTED***"
    with pytest.raises(sqlite3.DatabaseError):
        s.db.execute("UPDATE audit_log SET actor='mallory' WHERE seq=2")
    with pytest.raises(sqlite3.DatabaseError):
        s.db.execute("DELETE FROM audit_log WHERE seq=2")


def test_tampering_is_detected():
    s = Store(":memory:")
    for i in range(3):
        s.audit("tester", "a", "s", {"i": i})
    s.db.executescript("DROP TRIGGER audit_no_update; UPDATE audit_log SET details='{\"i\": 99}' WHERE seq=2;")
    assert s.verify_audit_chain() == (False, 2)
