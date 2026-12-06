"""
test_inspector.py — Tests for PhishingInspector (all indicator groups).
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from modules.risk_engine import RiskAssessmentEngine
from modules.inspector   import PhishingInspector


def _make_inspector():
    engine = RiskAssessmentEngine.__new__(RiskAssessmentEngine)
    engine._weights = {
        "url_structure":         25.0,
        "credential_request":    25.0,
        "urgency_threat_reward": 15.0,
        "sender_mismatch":       20.0,
        "suspicious_attachment": 15.0,
    }
    engine._url_sub_weights = {
        "ip_address": 4, "no_https": 3, "long_url": 2,
        "excess_subdomains": 2, "suspicious_encoding": 3,
        "special_chars": 2, "suspicious_keywords": 3,
        "url_shortener": 3, "punycode": 3,
    }
    engine._thresholds = {"low_max": 24, "moderate_max": 49, "high_max": 74}
    inspector = PhishingInspector(engine)
    return inspector


class TestURLIndicators(unittest.TestCase):

    def setUp(self):
        self.insp = _make_inspector()

    def _groups(self, url: str):
        result = self.insp.inspect_url(url)
        return {ind.name for ind in result.indicators}

    def test_ip_address_detected(self):
        result = self.insp.inspect_url("http://192.168.1.1/login")
        names  = {i.name for i in result.indicators}
        self.assertIn("IP address instead of domain", names)

    def test_no_https_detected(self):
        result = self.insp.inspect_url("http://example.com/page")
        names  = {i.name for i in result.indicators}
        self.assertIn("No HTTPS", names)

    def test_https_no_flag(self):
        result = self.insp.inspect_url("https://example.com/page")
        names  = {i.name for i in result.indicators}
        self.assertNotIn("No HTTPS", names)

    def test_long_url_detected(self):
        url    = "https://example.com/" + "a" * 150
        result = self.insp.inspect_url(url)
        names  = {i.name for i in result.indicators}
        self.assertIn("Unusually long URL", names)

    def test_excessive_subdomains(self):
        result = self.insp.inspect_url("https://a.b.c.d.e.example.com/page")
        names  = {i.name for i in result.indicators}
        self.assertIn("Excessive subdomains", names)

    def test_percent_encoding(self):
        result = self.insp.inspect_url("https://example.com/path%20here%2Fmore")
        names  = {i.name for i in result.indicators}
        self.assertIn("Suspicious URL encoding", names)

    def test_at_in_host(self):
        result = self.insp.inspect_url("https://user@evil.example.com/page")
        names  = {i.name for i in result.indicators}
        self.assertIn("@ in URL host", names)

    def test_suspicious_keywords(self):
        result = self.insp.inspect_url("https://example.com/login?verify=1")
        names  = {i.name for i in result.indicators}
        self.assertIn("Suspicious keywords in URL", names)

    def test_url_shortener(self):
        result = self.insp.inspect_url("https://bit.ly/abc123")
        names  = {i.name for i in result.indicators}
        self.assertIn("URL shortener service", names)

    def test_punycode(self):
        result = self.insp.inspect_url("https://xn--80akhbyknj4f.example.com/")
        names  = {i.name for i in result.indicators}
        self.assertIn("Punycode / IDN domain", names)

    def test_empty_url(self):
        result = self.insp.inspect_url("")
        # Should not crash; should have uncertainty flag
        self.assertIsNotNone(result)

    def test_malformed_url(self):
        result = self.insp.inspect_url("not_a_url_at_all")
        self.assertIsNotNone(result)


class TestEmailIndicators(unittest.TestCase):

    def setUp(self):
        self.insp = _make_inspector()

    def test_urgent_language(self):
        result = self.insp.inspect_email(body="Your account will be suspended immediately!")
        names  = {i.name for i in result.indicators}
        self.assertIn("Urgent / threatening language", names)

    def test_credential_request(self):
        result = self.insp.inspect_email(body="Please provide your password to verify.")
        names  = {i.name for i in result.indicators}
        self.assertIn("Credential / sensitive info request", names)

    def test_reward_language(self):
        result = self.insp.inspect_email(body="Congratulations! You have won a prize.")
        names  = {i.name for i in result.indicators}
        self.assertIn("Reward / prize language", names)

    def test_sender_mismatch(self):
        result = self.insp.inspect_email(
            body="Your account needs updating.",
            sender_address="phisher@evil.example.net",
            sender_display="YourBank Security <phisher@evil.example.net>",
        )
        names = {i.name for i in result.indicators}
        # At minimum should detect brand impersonation or mismatch
        self.assertTrue(
            any("mismatch" in n.lower() or "impersonation" in n.lower()
                for n in names),
            f"Expected sender mismatch indicator. Got: {names}"
        )

    def test_dangerous_attachment_double_ext(self):
        result = self.insp.inspect_email(
            body="See attached.",
            attachment_names=["Invoice.pdf.exe"],
        )
        names = {i.name for i in result.indicators}
        self.assertIn("Double file extension", names)

    def test_dangerous_attachment_scr(self):
        result = self.insp.inspect_email(
            body="Open the attachment.",
            attachment_names=["report.scr"],
        )
        names = {i.name for i in result.indicators}
        self.assertIn("Suspicious file type", names)

    def test_embedded_link_flagged(self):
        result = self.insp.inspect_email(
            body="Click here: http://192.168.1.1/login to verify."
        )
        names  = {i.name for i in result.indicators}
        # Should detect IP-in-URL from embedded link
        self.assertTrue(len(result.indicators) > 0)

    def test_no_indicators_clean_email(self):
        result = self.insp.inspect_email(
            body="Hi, your order has been shipped and will arrive on Friday."
        )
        # May have uncertainty flags but no high-severity indicators
        for ind in result.indicators:
            self.assertLess(ind.severity, 0.9,
                "Clean email should not trigger high-severity indicators")

    def test_uncertainty_when_no_sender(self):
        result = self.insp.inspect_email(body="Some body text.")
        flags  = " ".join(result.uncertainty_flags).lower()
        self.assertIn("sender", flags)


class TestSMSIndicators(unittest.TestCase):

    def setUp(self):
        self.insp = _make_inspector()

    def test_sms_urgent(self):
        result = self.insp.inspect_sms("URGENT: verify your account now!")
        names  = {i.name for i in result.indicators}
        self.assertIn("Urgent / threatening language", names)

    def test_sms_shortener_link(self):
        result = self.insp.inspect_sms("Click here: https://bit.ly/abc to claim prize.")
        names  = {i.name for i in result.indicators}
        self.assertIn("URL shortener service", names)

    def test_sms_empty(self):
        result = self.insp.inspect_sms("")
        self.assertIsNotNone(result)


if __name__ == "__main__":
    unittest.main()
