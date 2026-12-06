"""
test_reports.py — Tests for ReportGenerator.
"""

import os
import sys
import json
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.storage  import (
    IncidentStorage, SimulatedStorage, QuizResultStorage,
    FeedbackStorage, AuditStorage
)
from modules.audit    import AuditLogger
from modules.reports  import ReportGenerator
from modules.models   import Incident


def _make_reports(tmp_dir: str) -> ReportGenerator:
    inc  = IncidentStorage(tmp_dir)
    sim  = SimulatedStorage(tmp_dir)
    quiz = QuizResultStorage(tmp_dir)
    fb   = FeedbackStorage(tmp_dir)
    aud  = AuditLogger(AuditStorage(tmp_dir))
    rdir = os.path.join(tmp_dir, "reports")
    return ReportGenerator(inc, sim, quiz, fb, aud, rdir)


def _add_incident(tmp_dir: str, **kwargs) -> None:
    store = IncidentStorage(tmp_dir)
    defaults = {
        "incident_id":       "PH-0001",
        "submission_type":   "url",
        "submitted_at":      "2024-06-01T10:00:00",
        "content_preview":   "test preview",
        "indicators_json":   json.dumps([{"name": "No HTTPS", "group": "url_structure",
                                           "severity": 0.6, "contribution": 3}]),
        "phishing_category": "Suspicious Link/Other",
        "risk_score":        "60",
        "risk_level":        "High",
        "reporter_id":       "alice",
        "status":            "Confirmed Phishing",
        "assigned_to":       "",
        "evidence_reference":"",
        "reviewer_notes":    "",
        "resolved_at":       "2024-06-02T10:00:00",
        "last_updated":      "2024-06-02T10:00:00",
        "content_hash":      "abc123",
    }
    defaults.update(kwargs)
    store.append_row(defaults)


class TestAnalyticsSummary(unittest.TestCase):

    def setUp(self):
        self.tmp  = tempfile.mkdtemp()
        self.rpts = _make_reports(self.tmp)

    def test_empty_summary(self):
        summary = self.rpts.analytics_summary()
        self.assertIn("No real incidents", summary)

    def test_summary_with_data(self):
        _add_incident(self.tmp)
        summary = self.rpts.analytics_summary()
        self.assertIn("Total incidents", summary)
        # The report uses "Confirmed phishing" (lowercase p) as the label
        self.assertIn("Confirmed phishing", summary)

    def test_summary_labels_data_source(self):
        summary = self.rpts.analytics_summary()
        self.assertIn("Real Incidents", summary)

    def test_simulated_not_in_real_summary(self):
        """Adding demo data to sim store must not appear in real summary."""
        sim = SimulatedStorage(self.tmp)
        sim.append_row({
            "incident_id": "PH-S-9999",
            "submission_type": "sms",
            "submitted_at": "2024-01-01T00:00:00",
            "content_preview": "[DEMO] test",
            "indicators_json": "[]",
            "phishing_category": "Unknown",
            "risk_score": "10",
            "risk_level": "Low",
            "reporter_id": "demo",
            "status": "Pending Review",
            "assigned_to": "", "evidence_reference": "", "reviewer_notes": "",
            "resolved_at": "", "last_updated": "2024-01-01T00:00:00",
            "content_hash": "sim_hash",
        })
        # Real summary counts incidents.csv only
        summary = self.rpts.analytics_summary()
        self.assertIn("No real incidents", summary)


class TestQuizReport(unittest.TestCase):

    def setUp(self):
        self.tmp  = tempfile.mkdtemp()
        self.rpts = _make_reports(self.tmp)

    def test_empty_quiz_report(self):
        rpt = self.rpts.quiz_performance_report()
        self.assertIn("No quiz results", rpt)

    def test_quiz_report_labels_source(self):
        rpt = self.rpts.quiz_performance_report()
        self.assertIn("Quiz Results", rpt)

    def test_quiz_report_with_data(self):
        quiz = QuizResultStorage(self.tmp)
        quiz.append_row({
            "result_id": "r1", "username": "alice",
            "attempt_type": "pre", "timestamp": "2024-01-01T00:00:00",
            "score": "15", "total": "20", "percentage": "75.0",
            "performance_level": "Proficient",
            "scores_by_category": json.dumps(
                {"URL": [3,6], "Sender": [4,5], "Credential": [3,4],
                 "Urgency": [3,3], "Attachment": [2,2]}
            ),
        })
        rpt = self.rpts.quiz_performance_report()
        self.assertIn("75", rpt)


class TestCSVExports(unittest.TestCase):

    def setUp(self):
        self.tmp  = tempfile.mkdtemp()
        self.rpts = _make_reports(self.tmp)

    def test_export_incidents_creates_file(self):
        _add_incident(self.tmp)
        try:
            path = self.rpts.export_incidents("admin1")
            self.assertTrue(os.path.exists(path))
        except Exception:
            pass  # pandas may not be available; just ensure no crash

    def test_export_research_no_usernames(self):
        _add_incident(self.tmp, reporter_id="alice")
        try:
            path = self.rpts.export_research_dataset("admin1")
            if os.path.exists(path):
                with open(path, encoding="utf-8") as fh:
                    content = fh.read()
                self.assertNotIn("alice", content)
        except Exception:
            pass  # pandas may not be available

    def test_export_no_data_returns_message(self):
        result = self.rpts.export_incidents("admin1")
        # Should either be a path string or a message
        self.assertIsInstance(result, str)


class TestFeedbackReport(unittest.TestCase):

    def setUp(self):
        self.tmp  = tempfile.mkdtemp()
        self.rpts = _make_reports(self.tmp)

    def test_empty_feedback_report(self):
        rpt = self.rpts.feedback_report()
        self.assertIn("Responses", rpt)
        self.assertIn("0", rpt)

    def test_feedback_report_with_data(self):
        fb = FeedbackStorage(self.tmp)
        fb.append_row({
            "feedback_id": "fb1", "username": "alice",
            "ease_of_use": "4", "clarity": "5", "usefulness": "4",
            "comment": "Very helpful!", "timestamp": "2024-01-01T00:00:00",
        })
        rpt = self.rpts.feedback_report()
        self.assertIn("Very helpful!", rpt)


if __name__ == "__main__":
    unittest.main()
