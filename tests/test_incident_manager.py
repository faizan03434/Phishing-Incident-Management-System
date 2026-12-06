"""
test_incident_manager.py — Tests for IncidentManager.
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.storage          import (
    IncidentStorage, HistoryStorage, SimulatedStorage, AuditStorage
)
from modules.incident_manager import IncidentManager, VALID_STATUSES
from modules.audit            import AuditLogger
from modules.models           import Indicator, InspectionResult


def _make_manager(tmp_dir: str) -> IncidentManager:
    inc  = IncidentStorage(tmp_dir)
    hist = HistoryStorage(tmp_dir)
    sim  = SimulatedStorage(tmp_dir)
    aud  = AuditLogger(AuditStorage(tmp_dir))
    return IncidentManager(inc, hist, sim, aud)


def _phish_result(url: str = "http://evil.example.com/phish") -> InspectionResult:
    result = InspectionResult(
        submission_type="url",
        content_preview="[REDACTED] phishing test",
        raw_input={"url": url},
    )
    result.indicators = [
        Indicator(group="url_structure", name="No HTTPS",
                  description="HTTP used", severity=0.6, contribution=3.0)
    ]
    result.risk_score     = 20
    result.risk_level     = "Moderate"
    result.phishing_category = "Suspicious Link/Other"
    return result


class TestIncidentCreation(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.mgr = _make_manager(self.tmp)

    def test_incident_created(self):
        inc, dup = self.mgr.create_incident(_phish_result(), "alice")
        self.assertIsNotNone(inc)
        self.assertIsNone(dup)
        self.assertTrue(inc.incident_id.startswith("PH-"))

    def test_unique_ids(self):
        inc1, _ = self.mgr.create_incident(_phish_result("http://a.com/x"), "alice")
        inc2, _ = self.mgr.create_incident(_phish_result("http://b.com/y"), "alice")
        self.assertNotEqual(inc1.incident_id, inc2.incident_id)

    def test_duplicate_detection(self):
        url = "http://same.example.com/phish"
        self.mgr.create_incident(_phish_result(url), "alice")
        _, dup = self.mgr.create_incident(_phish_result(url), "bob")
        self.assertIsNotNone(dup)

    def test_initial_status_pending(self):
        inc, _ = self.mgr.create_incident(_phish_result(), "alice")
        self.assertEqual(inc.status, "Pending Review")

    def test_history_created_on_submit(self):
        inc, _  = self.mgr.create_incident(_phish_result(), "alice")
        history = self.mgr.get_history(inc.incident_id)
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0].new_status, "Pending Review")


class TestIncidentRetrieval(unittest.TestCase):

    def setUp(self):
        self.tmp  = tempfile.mkdtemp()
        self.mgr  = _make_manager(self.tmp)
        self.inc, _ = self.mgr.create_incident(_phish_result(), "alice")

    def test_get_by_id(self):
        found = self.mgr.get_by_id(self.inc.incident_id)
        self.assertIsNotNone(found)
        self.assertEqual(found.incident_id, self.inc.incident_id)

    def test_get_by_id_missing(self):
        self.assertIsNone(self.mgr.get_by_id("PH-9999"))

    def test_get_by_reporter(self):
        results = self.mgr.get_by_reporter("alice")
        self.assertEqual(len(results), 1)

    def test_get_all_returns_all(self):
        self.mgr.create_incident(_phish_result("http://two.com/x"), "bob")
        all_inc = self.mgr.get_all()
        self.assertEqual(len(all_inc), 2)


class TestSearch(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.mgr = _make_manager(self.tmp)
        r = _phish_result()
        r.content_preview = "example credential request detected"
        self.mgr.create_incident(r, "alice")

    def test_keyword_search_found(self):
        results = self.mgr.search_by_keyword("credential")
        self.assertGreater(len(results), 0)

    def test_keyword_search_not_found(self):
        results = self.mgr.search_by_keyword("zzznomatch")
        self.assertEqual(len(results), 0)


class TestFilters(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.mgr = _make_manager(self.tmp)
        r = _phish_result()
        r.risk_level       = "High"
        r.risk_score       = 60
        r.submission_type  = "email"
        r.phishing_category= "Credential Harvesting"
        self.mgr.create_incident(r, "alice")

    def test_filter_by_risk_level(self):
        results = self.mgr.filter_by(risk_level="High")
        self.assertEqual(len(results), 1)

    def test_filter_by_status(self):
        results = self.mgr.filter_by(status="Pending Review")
        self.assertEqual(len(results), 1)

    def test_filter_by_type(self):
        results = self.mgr.filter_by(content_type="email")
        self.assertEqual(len(results), 1)

    def test_filter_by_category(self):
        results = self.mgr.filter_by(category="Credential Harvesting")
        self.assertEqual(len(results), 1)

    def test_filter_no_match(self):
        results = self.mgr.filter_by(risk_level="Critical")
        self.assertEqual(len(results), 0)


class TestStatusUpdate(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.mgr = _make_manager(self.tmp)
        self.inc, _ = self.mgr.create_incident(_phish_result(), "alice")

    def test_valid_status_update(self):
        ok, _ = self.mgr.update_status(
            self.inc.incident_id, "Under Investigation", "admin1"
        )
        self.assertTrue(ok)
        updated = self.mgr.get_by_id(self.inc.incident_id)
        self.assertEqual(updated.status, "Under Investigation")

    def test_invalid_status_rejected(self):
        ok, msg = self.mgr.update_status(
            self.inc.incident_id, "InvalidStatus", "admin1"
        )
        self.assertFalse(ok)

    def test_history_preserved_on_update(self):
        self.mgr.update_status(self.inc.incident_id, "Under Investigation", "admin1")
        self.mgr.update_status(self.inc.incident_id, "Confirmed Phishing", "admin1")
        history = self.mgr.get_history(self.inc.incident_id)
        # Initial creation + 2 updates
        self.assertEqual(len(history), 3)

    def test_history_never_overwritten(self):
        self.mgr.update_status(self.inc.incident_id, "Under Investigation", "admin1",
                               note="First note")
        self.mgr.update_status(self.inc.incident_id, "Confirmed Phishing", "admin1",
                               note="Second note")
        history = self.mgr.get_history(self.inc.incident_id)
        notes   = [h.note for h in history]
        self.assertIn("First note", notes)
        self.assertIn("Second note", notes)


class TestAuditLogging(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.mgr = _make_manager(self.tmp)
        self.inc, _ = self.mgr.create_incident(_phish_result(), "alice")

    def test_status_change_logged(self):
        self.mgr.update_status(self.inc.incident_id, "Confirmed Phishing", "admin1")
        audit = AuditLogger(AuditStorage(self.tmp))
        entries = audit.get_by_target(self.inc.incident_id)
        actions = [e.get("action") for e in entries]
        self.assertIn("STATUS_CHANGE", actions)

    def test_note_added_logged(self):
        self.mgr.add_note(self.inc.incident_id, "Important note", "admin1")
        audit   = AuditLogger(AuditStorage(self.tmp))
        entries = audit.get_by_target(self.inc.incident_id)
        actions = [e.get("action") for e in entries]
        self.assertIn("NOTE_ADDED", actions)

    def test_assign_logged(self):
        self.mgr.assign(self.inc.incident_id, "admin2", "admin1")
        audit   = AuditLogger(AuditStorage(self.tmp))
        entries = audit.get_by_target(self.inc.incident_id)
        actions = [e.get("action") for e in entries]
        self.assertIn("ASSIGNED", actions)


class TestDatasetSeparation(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.mgr = _make_manager(self.tmp)

    def test_demo_loads_to_simulated(self):
        self.mgr.load_demo_data("admin1")
        sim = self.mgr.get_simulated()
        self.assertGreater(len(sim), 0)

    def test_demo_not_in_real_incidents(self):
        self.mgr.load_demo_data("admin1")
        real = self.mgr.get_all()
        real_ids = {i.incident_id for i in real}
        self.assertNotIn("PH-S-0001", real_ids)

    def test_demo_clear(self):
        self.mgr.load_demo_data("admin1")
        self.mgr.clear_demo_data("admin1")
        self.assertEqual(len(self.mgr.get_simulated()), 0)


if __name__ == "__main__":
    unittest.main()
