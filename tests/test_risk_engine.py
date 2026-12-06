"""
test_risk_engine.py — Tests for RiskAssessmentEngine.
"""

import os
import sys
import json
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.risk_engine import RiskAssessmentEngine
from modules.models      import Indicator, InspectionResult


def _engine(config: dict = None) -> RiskAssessmentEngine:
    """Build an engine with an in-memory config (via temp file)."""
    tmp = tempfile.mktemp(suffix=".json")
    if config:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(config, fh)
        eng = RiskAssessmentEngine(tmp)
        os.unlink(tmp)
    else:
        eng = RiskAssessmentEngine("nonexistent_config_file.json")
    return eng


def _result_with_score(engine: RiskAssessmentEngine,
                       score_target: int) -> InspectionResult:
    """Create an InspectionResult whose score lands at approximately score_target."""
    result = InspectionResult(
        submission_type="url",
        content_preview="test",
    )
    # Add an indicator with the right severity to hit the target score
    # url_structure weight default = 25, so severity = score_target / 25
    sev  = min(score_target / 25.0, 1.0)
    ind  = Indicator(
        group="url_structure",
        name="Test indicator",
        description="Test",
        severity=sev,
        contribution=0,
    )
    result.indicators = [ind]
    return engine.score(result)


class TestScoreCap(unittest.TestCase):

    def test_score_never_exceeds_100(self):
        eng = _engine()
        result = InspectionResult(submission_type="url", content_preview="x")
        # Add all groups at severity 1.0
        for group in eng._weights:
            result.indicators.append(
                Indicator(group=group, name=f"Test {group}",
                          description="", severity=1.0, contribution=25)
            )
        scored = eng.score(result)
        self.assertLessEqual(scored.risk_score, 100)

    def test_score_never_below_zero(self):
        eng = _engine()
        result = InspectionResult(submission_type="url", content_preview="x")
        result.indicators = []
        scored = eng.score(result)
        self.assertGreaterEqual(scored.risk_score, 0)


class TestBoundaryScores(unittest.TestCase):

    def setUp(self):
        self.eng = _engine()

    def _classify(self, score: int) -> str:
        return self.eng._classify(score)

    def test_score_0_is_low(self):
        self.assertEqual(self._classify(0), "Low")

    def test_score_24_is_low(self):
        self.assertEqual(self._classify(24), "Low")

    def test_score_25_is_moderate(self):
        self.assertEqual(self._classify(25), "Moderate")

    def test_score_49_is_moderate(self):
        self.assertEqual(self._classify(49), "Moderate")

    def test_score_50_is_high(self):
        self.assertEqual(self._classify(50), "High")

    def test_score_74_is_high(self):
        self.assertEqual(self._classify(74), "High")

    def test_score_75_is_critical(self):
        self.assertEqual(self._classify(75), "Critical")

    def test_score_100_is_critical(self):
        self.assertEqual(self._classify(100), "Critical")


class TestURLSubWeightCap(unittest.TestCase):

    def test_url_sub_total_capped_at_url_weight(self):
        """Sum of all URL sub-indicators must never exceed url_structure weight."""
        eng = _engine()
        result = InspectionResult(submission_type="url", content_preview="x")
        # Add every URL sub-indicator at severity 1.0
        for key, weight in eng._url_sub_weights.items():
            result.indicators.append(
                Indicator(group="url_structure", name=key,
                          description="", severity=1.0, contribution=weight)
            )
        scored = eng.score(result)
        url_total = sum(
            i.contribution for i in scored.indicators
            if i.group == "url_structure"
        )
        self.assertLessEqual(url_total, eng._weights["url_structure"] + 0.01)


class TestConfigLoading(unittest.TestCase):

    def test_missing_config_uses_defaults(self):
        eng = _engine()  # no config file
        self.assertEqual(eng._weights["url_structure"], 25.0)
        self.assertEqual(eng._weights["credential_request"], 25.0)

    def test_malformed_config_uses_defaults(self):
        tmp = tempfile.mktemp(suffix=".json")
        with open(tmp, "w") as fh:
            fh.write("NOT VALID JSON {{{")
        eng = RiskAssessmentEngine(tmp)
        os.unlink(tmp)
        self.assertEqual(eng._weights["url_structure"], 25.0)

    def test_custom_config_loaded(self):
        cfg = {
            "risk_weights": {"url_structure": 30, "credential_request": 30,
                             "urgency_threat_reward": 10, "sender_mismatch": 20,
                             "suspicious_attachment": 10},
            "url_sub_weights": {},
            "thresholds": {"low_max": 24, "moderate_max": 49, "high_max": 74},
        }
        eng = _engine(cfg)
        # Total = 100, so after normalisation url_structure should be close to 30
        self.assertAlmostEqual(eng._weights["url_structure"], 30.0, places=1)


class TestExplanation(unittest.TestCase):

    def test_explanation_contains_score(self):
        eng    = _engine()
        result = InspectionResult(submission_type="url", content_preview="x")
        result.indicators = [
            Indicator(group="url_structure", name="No HTTPS",
                      description="HTTP used", severity=0.6, contribution=3)
        ]
        scored = eng.score(result)
        expl   = eng.explain(scored)
        self.assertIn(str(scored.risk_score), expl)
        self.assertIn("heuristic", expl.lower())

    def test_explanation_contains_disclaimer(self):
        eng    = _engine()
        result = InspectionResult(submission_type="url", content_preview="x")
        scored = eng.score(result)
        expl   = eng.explain(scored)
        self.assertIn("NOT a calibrated probability", expl)


if __name__ == "__main__":
    unittest.main()
