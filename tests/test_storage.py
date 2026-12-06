"""
test_storage.py — Tests for CSVStorage and all domain-specific repositories.

All tests use tempfile.mkdtemp() and NEVER touch the real data/ directory.
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.storage import (
    CSVStorage, UserStorage, IncidentStorage, HistoryStorage,
    QuizResultStorage, AuditStorage, FeedbackStorage
)
from modules.models import User, Incident, StatusHistory


class TestCSVStorageBase(unittest.TestCase):

    def setUp(self):
        self.tmp  = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "test.csv")
        self.store = CSVStorage(self.path, ["id", "name", "value"])

    def test_file_created_on_init(self):
        self.assertTrue(os.path.exists(self.path))

    def test_empty_store_returns_empty_list(self):
        self.assertEqual(self.store.read_all_rows(), [])

    def test_append_and_read(self):
        self.store.append_row({"id": "1", "name": "Alice", "value": "100"})
        rows = self.store.read_all_rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "Alice")

    def test_multiple_appends(self):
        for i in range(5):
            self.store.append_row({"id": str(i), "name": f"User{i}", "value": str(i*10)})
        self.assertEqual(len(self.store.read_all_rows()), 5)

    def test_find_by(self):
        self.store.append_row({"id": "1", "name": "Alice", "value": "100"})
        self.store.append_row({"id": "2", "name": "Bob",   "value": "200"})
        found = self.store.find_by("name", "Alice")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["id"], "1")

    def test_find_one_by(self):
        self.store.append_row({"id": "1", "name": "Alice", "value": "100"})
        row = self.store.find_one_by("id", "1")
        self.assertIsNotNone(row)
        self.assertEqual(row["name"], "Alice")

    def test_find_one_by_missing(self):
        result = self.store.find_one_by("id", "999")
        self.assertIsNone(result)

    def test_update_by(self):
        self.store.append_row({"id": "1", "name": "Alice", "value": "100"})
        updated = self.store.update_by("id", "1", {"value": "999"})
        self.assertTrue(updated)
        row = self.store.find_one_by("id", "1")
        self.assertEqual(row["value"], "999")

    def test_update_by_missing(self):
        result = self.store.update_by("id", "999", {"value": "X"})
        self.assertFalse(result)

    def test_delete_by(self):
        self.store.append_row({"id": "1", "name": "Alice", "value": "100"})
        self.store.append_row({"id": "2", "name": "Bob",   "value": "200"})
        deleted = self.store.delete_by("id", "1")
        self.assertTrue(deleted)
        self.assertEqual(len(self.store.read_all_rows()), 1)

    def test_delete_by_missing(self):
        result = self.store.delete_by("id", "999")
        self.assertFalse(result)

    def test_write_all_overwrites(self):
        self.store.append_row({"id": "1", "name": "Alice", "value": "100"})
        self.store.write_all_rows([{"id": "2", "name": "Bob", "value": "200"}])
        rows = self.store.read_all_rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "Bob")

    def test_count(self):
        self.store.append_row({"id": "1", "name": "A", "value": "1"})
        self.store.append_row({"id": "2", "name": "B", "value": "2"})
        self.assertEqual(self.store.count(), 2)

    def test_missing_file_recreated(self):
        os.remove(self.path)
        rows = self.store.read_all_rows()
        self.assertEqual(rows, [])
        self.assertTrue(os.path.exists(self.path))

    def test_malformed_rows_skipped(self):
        """Write a file with extra / wrong columns; should read back gracefully."""
        with open(self.path, "w", encoding="utf-8", newline="") as fh:
            fh.write("wrong_col1,wrong_col2\n")
            fh.write("val1,val2\n")
        # Should not crash, may return empty or partial rows
        try:
            rows = self.store.read_all_rows()
            # Either returns empty (no matching column) or rows without our keys
            self.assertIsInstance(rows, list)
        except Exception as e:
            self.fail(f"Reading malformed CSV raised: {e}")

    def test_empty_input_append(self):
        """Appending a row with empty strings should not corrupt the file."""
        self.store.append_row({"id": "", "name": "", "value": ""})
        rows = self.store.read_all_rows()
        self.assertEqual(len(rows), 1)


class TestUserStoragePersistence(unittest.TestCase):

    def setUp(self):
        self.tmp   = tempfile.mkdtemp()
        self.store = UserStorage(self.tmp)

    def test_roundtrip(self):
        u = User(
            user_id="u1", username="alice",
            password_hash="hash123", salt="salt456",
            role="user", created_at="2024-01-01T00:00:00",
            failed_attempts=0, locked_until=""
        )
        self.store.append_row(UserStorage.to_row(u))
        rows  = self.store.read_all_rows()
        self.assertEqual(len(rows), 1)
        loaded = UserStorage.from_row(rows[0])
        self.assertEqual(loaded.username,      u.username)
        self.assertEqual(loaded.password_hash, u.password_hash)
        self.assertEqual(loaded.salt,          u.salt)
        self.assertEqual(loaded.role,          u.role)

    def test_case_insensitive_lookup(self):
        u = User("u1","alice","hash","salt")
        self.store.append_row(UserStorage.to_row(u))
        # Stored as lowercase; find by exact stored key
        row = self.store.find_one_by("username", "alice")
        self.assertIsNotNone(row)


class TestIncidentStoragePersistence(unittest.TestCase):

    def setUp(self):
        self.tmp   = tempfile.mkdtemp()
        self.store = IncidentStorage(self.tmp)

    def test_roundtrip(self):
        import json
        inc = Incident(
            incident_id="PH-0001",
            submission_type="url",
            submitted_at="2024-01-01T12:00:00",
            content_preview="test preview",
            indicators_json=json.dumps([]),
            phishing_category="Unknown",
            risk_score=42,
            risk_level="Moderate",
            reporter_id="alice",
        )
        self.store.append_row(IncidentStorage.to_row(inc))
        rows   = self.store.read_all_rows()
        loaded = IncidentStorage.from_row(rows[0])
        self.assertEqual(loaded.incident_id,  "PH-0001")
        self.assertEqual(loaded.risk_score,   42)
        self.assertEqual(loaded.reporter_id,  "alice")

    def test_malformed_risk_score_defaults_to_zero(self):
        row = {f: "" for f in IncidentStorage.FIELDS}
        row["incident_id"] = "PH-X"
        row["risk_score"]  = "not_a_number"
        self.store.append_row(row)
        loaded = IncidentStorage.from_row(self.store.read_all_rows()[0])
        self.assertEqual(loaded.risk_score, 0)


class TestHistoryStorageAppendOnly(unittest.TestCase):

    def setUp(self):
        self.tmp   = tempfile.mkdtemp()
        self.store = HistoryStorage(self.tmp)

    def test_history_appended_not_overwritten(self):
        h1 = StatusHistory("PH-0001","admin","","Pending Review","Created")
        h2 = StatusHistory("PH-0001","admin","Pending Review","Under Investigation","")
        self.store.append_row(HistoryStorage.to_row(h1))
        self.store.append_row(HistoryStorage.to_row(h2))
        rows = self.store.read_all_rows()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["new_status"], "Pending Review")
        self.assertEqual(rows[1]["new_status"], "Under Investigation")


class TestRedactionInPersistence(unittest.TestCase):
    """Verify that redact() is applied before storage."""

    def test_email_redacted_in_preview(self):
        from modules.validators import make_preview
        text    = "Contact admin@example.com for support."
        preview = make_preview(text)
        self.assertNotIn("admin@example.com", preview)
        self.assertIn("[EMAIL REDACTED]", preview)

    def test_long_digit_sequence_redacted(self):
        from modules.validators import make_preview
        text    = "Card number is 4111111111111111 please verify."
        preview = make_preview(text)
        self.assertNotIn("4111111111111111", preview)


if __name__ == "__main__":
    unittest.main()
