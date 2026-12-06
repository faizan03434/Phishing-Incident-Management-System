"""
inspector.py — Rule-based, offline phishing inspection engine.

PhishingInspector analyses submitted content for phishing signals across
five indicator groups (A–E).  It returns an InspectionResult containing
all detected indicators, uncertainty flags, risk data, and a recommendation.

SAFETY NOTICE
-------------
This module performs static text analysis only.  It does NOT:
  - open or fetch any URL
  - download any attachment
  - execute any file
  - send any data to an external service
  - request real credentials from the user
"""

from __future__ import annotations

import re
import urllib.parse
from typing import List, Tuple

from modules.models import Indicator, InspectionResult
from modules.validators import redact, make_preview

# ---------------------------------------------------------------------------
# Compiled patterns
# ---------------------------------------------------------------------------

# --- B: Content indicators ---
_URGENT_RE = re.compile(
    r"\b(urgent|immediately|action required|verify now|suspended|limited time|"
    r"expires|expire soon|your account|click here|click now|click below|"
    r"respond immediately|last warning|final notice|act now|warning|alert|"
    r"unauthorized|suspicious activity|compromised|confirm your|update your|"
    r"unusual sign.?in|validate|reactivate|within \d+ hours?|within \d+ days?)\b",
    re.IGNORECASE,
)
_CRED_REQ_RE = re.compile(
    r"\b(password|passwd|pin\b|otp\b|one.?time|verification code|ssn|"
    r"social security|credit card|card number|cvv|cvc|bank account|"
    r"account number|routing number|mother.?s maiden|date of birth|"
    r"enter your|provide your|confirm your password|update your password|"
    r"reset your password|login credentials|sign.?in details|"
    r"billing information|payment information)\b",
    re.IGNORECASE,
)
_REWARD_RE = re.compile(
    r"\b(won|winner|winning|prize|reward|gift card|lucky draw|selected|"
    r"congratulations|free|claim your|cash prize|lottery|jackpot|bonus|"
    r"exclusive offer|limited offer|special offer|you have been chosen|"
    r"inherit|beneficiary|million dollar|million pound)\b",
    re.IGNORECASE,
)
_LINK_IN_TEXT_RE = re.compile(
    r"https?://[^\s\"'<>]+|www\.[^\s\"'<>]+",
    re.IGNORECASE,
)
_BRAND_RE = re.compile(
    r"\b(paypal|ebay|amazon|netflix|apple|microsoft|google|facebook|instagram|"
    r"twitter|bank|hsbc|barclays|lloyds|natwest|wellsfargo|chase|citi|payoneer|"
    r"hmrc|irs|revenue|tax|government|ministry|police|law enforcement|"
    r"support team|help desk|it department|technical support|customer service|"
    r"official notice|your bank|your account|security team)\b",
    re.IGNORECASE,
)

# --- D: Attachment indicators ---
_DANGEROUS_EXT_RE = re.compile(
    r"\.(exe|scr|js|vbs|bat|cmd|ps1|jar|msi|dmg|app|"
    r"doc[xm]?|xl[st][xm]?|pp[ts][xm]?|"      # macro-enabled Office
    r"zip|rar|7z|tar|gz|iso|img|lnk|hta|"
    r"pdf\.exe|jpg\.exe)(\b|$)",                 # double extensions
    re.IGNORECASE,
)
_DOUBLE_EXT_RE = re.compile(
    r"\.\w{2,5}\.(exe|scr|js|vbs|bat|cmd|ps1|jar|msi)\b",
    re.IGNORECASE,
)

# --- A: URL sub-indicators ---
_IP_HOST_RE = re.compile(
    r"^(\d{1,3}\.){3}\d{1,3}$"
)
_SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "buff.ly", "is.gd", "tiny.cc", "rebrand.ly", "cutt.ly",
    "rb.gy", "shorturl.at", "bitly.com", "adf.ly",
}
_SUSPICIOUS_KW_RE = re.compile(
    r"(login|signin|verify|account|secure|update|confirm|password|"
    r"banking|paypal|ebay|amazon|netflix|apple|microsoft|credential|"
    r"webscr|suspended|limited|urgent|validate|reactivate)",
    re.IGNORECASE,
)
_PUNYCODE_RE = re.compile(r"xn--", re.IGNORECASE)
_HEX_ENCODE_RE = re.compile(r"%[0-9a-fA-F]{2}")


# ---------------------------------------------------------------------------
# PhishingInspector
# ---------------------------------------------------------------------------

class PhishingInspector:
    """Analyses URLs, emails and SMS messages for phishing indicators.

    The inspector is configured with a RiskAssessmentEngine that knows the
    group weights.  After detection the engine is called to compute the
    final score.

    Parameters
    ----------
    risk_engine : RiskAssessmentEngine instance (injected via composition).
    """

    def __init__(self, risk_engine) -> None:
        self._engine = risk_engine

    # ------------------------------------------------------------------
    # Public entry points
    # ------------------------------------------------------------------

    def inspect_url(self, url: str) -> InspectionResult:
        """Inspect a single URL string.

        Parameters
        ----------
        url : The raw URL to analyse (not fetched — static analysis only).
        """
        indicators:   List[Indicator] = []
        uncertainty:  List[str]       = []

        if not url or not url.strip():
            uncertainty.append("Empty input provided.")
            result = InspectionResult(
                submission_type="url",
                content_preview="[EMPTY INPUT]",
                indicators=[],
                uncertainty_flags=uncertainty,
            )
            return self._engine.score(result)

        url = url.strip()
        content_preview = make_preview(url)

        # Parse URL
        try:
            parsed = urllib.parse.urlparse(url)
            netloc = parsed.netloc or ""
            path   = parsed.path   or ""
            query  = parsed.query  or ""
        except Exception:
            uncertainty.append("URL could not be fully parsed.")
            parsed = None
            netloc = ""
            path   = url
            query  = ""

        # Build URL sub-indicators
        url_inds = self._check_url_structure(url, parsed, netloc, path, query, uncertainty)
        indicators.extend(url_inds)

        # Check for credential / urgency keywords in URL itself
        if _CRED_REQ_RE.search(url):
            indicators.append(Indicator(
                group="credential_request",
                name="Credential keyword in URL",
                description="URL contains a keyword associated with credential harvesting.",
                severity=0.5,
            ))
        if _URGENT_RE.search(url):
            indicators.append(Indicator(
                group="urgency_threat_reward",
                name="Urgency keyword in URL",
                description="URL contains urgency / threat language.",
                severity=0.3,
            ))

        if len(indicators) == 0:
            uncertainty.append("Low evidence: no indicators detected.")
        elif len(indicators) == 1:
            uncertainty.append("Low evidence: only 1 indicator detected.")

        result = InspectionResult(
            submission_type="url",
            content_preview=content_preview,
            indicators=indicators,
            uncertainty_flags=uncertainty,
            raw_input={"url": url},
        )
        return self._engine.score(result)

    def inspect_email(
        self,
        body: str,
        subject: str = "",
        sender_address: str = "",
        sender_display: str = "",
        attachment_names: List[str] = None,
    ) -> InspectionResult:
        """Inspect an email (body + optional metadata).

        Parameters
        ----------
        body             : Email body text.
        subject          : Optional subject line.
        sender_address   : Optional From address (e.g. user@example.com).
        sender_display   : Optional display name shown as sender.
        attachment_names : Optional list of attachment filenames.
        """
        if attachment_names is None:
            attachment_names = []

        indicators:  List[Indicator] = []
        uncertainty: List[str]       = []

        full_text   = " ".join(filter(None, [subject, body]))
        combined    = " ".join(filter(None, [subject, body,
                                              sender_address, sender_display]))

        if not full_text.strip():
            uncertainty.append("Content very short or empty.")

        content_preview = make_preview(full_text if full_text else "[NO BODY]")

        # B: Content indicators
        self._check_content(full_text, indicators, uncertainty)

        # Embedded links in body
        links = _LINK_IN_TEXT_RE.findall(body)
        if links:
            for lnk in links[:5]:       # limit analysis to first 5
                lnk_inds = self._check_url_structure(
                    lnk, None, "", lnk, "", uncertainty
                )
                for ind in lnk_inds:
                    ind.description = f"[In embedded link] {ind.description}"
                    indicators.append(ind)
            if len(links) > 1:
                indicators.append(Indicator(
                    group="url_structure",
                    name="Multiple embedded links",
                    description=f"Email contains {len(links)} embedded link(s).",
                    severity=min(0.3 * len(links), 1.0),
                ))

        # C: Sender mismatch
        if sender_address and sender_display:
            self._check_sender(sender_address, sender_display, indicators)
        else:
            uncertainty.append("Sender info not supplied — sender check skipped.")

        # D: Attachments
        if attachment_names:
            self._check_attachments(attachment_names, indicators)
        # Check for attachment references in body text
        if re.search(r"\battachment\b|\battached\b|\bopen the file\b|\bsee attached\b",
                     body, re.IGNORECASE):
            if not attachment_names:
                indicators.append(Indicator(
                    group="suspicious_attachment",
                    name="Attachment reference without file",
                    description="Body mentions an attachment but no filename was supplied.",
                    severity=0.3,
                ))

        # E: Social engineering / impersonation
        self._check_social(combined, indicators)

        if len(indicators) == 0:
            uncertainty.append("Low evidence: no indicators detected.")
        elif len(indicators) == 1:
            uncertainty.append("Low evidence: only 1 indicator detected.")

        result = InspectionResult(
            submission_type="email",
            content_preview=content_preview,
            indicators=indicators,
            uncertainty_flags=uncertainty,
            raw_input={
                "subject":        subject,
                "body":           body,
                "sender_address": sender_address,
                "sender_display": sender_display,
                "attachments":    attachment_names,
            },
        )
        return self._engine.score(result)

    def inspect_sms(self, text: str) -> InspectionResult:
        """Inspect an SMS / text message.

        Parameters
        ----------
        text : The raw SMS body text.
        """
        indicators:  List[Indicator] = []
        uncertainty: List[str]       = []

        if not text or not text.strip():
            uncertainty.append("Content very short or empty.")
            result = InspectionResult(
                submission_type="sms",
                content_preview="[EMPTY INPUT]",
                indicators=[],
                uncertainty_flags=uncertainty,
            )
            return self._engine.score(result)

        content_preview = make_preview(text)

        uncertainty.append("Sender info not supplied — sender check skipped.")

        # B: Content indicators
        self._check_content(text, indicators, uncertainty)

        # Embedded links
        links = _LINK_IN_TEXT_RE.findall(text)
        for lnk in links[:3]:
            lnk_inds = self._check_url_structure(
                lnk, None, "", lnk, "", uncertainty
            )
            for ind in lnk_inds:
                ind.description = f"[In SMS link] {ind.description}"
                indicators.append(ind)

        # E: Social engineering
        self._check_social(text, indicators)

        if len(indicators) == 0:
            uncertainty.append("Low evidence: no indicators detected.")
        elif len(indicators) == 1:
            uncertainty.append("Low evidence: only 1 indicator detected.")

        result = InspectionResult(
            submission_type="sms",
            content_preview=content_preview,
            indicators=indicators,
            uncertainty_flags=uncertainty,
            raw_input={"text": text},
        )
        return self._engine.score(result)

    # ------------------------------------------------------------------
    # Private indicator-check helpers
    # ------------------------------------------------------------------

    def _check_url_structure(
        self, url: str, parsed, netloc: str, path: str, query: str,
        uncertainty: List[str]
    ) -> List[Indicator]:
        """Group A: URL structural indicators."""
        inds: List[Indicator] = []
        sub_w = self._engine.url_sub_weights

        if not netloc and parsed is None:
            # Try parsing from scratch
            try:
                parsed = urllib.parse.urlparse(url)
                netloc = parsed.netloc or url
                path   = parsed.path   or ""
                query  = parsed.query  or ""
            except Exception:
                uncertainty.append("URL structure could not be analysed.")
                return inds

        host = netloc.split(":")[0] if netloc else ""

        # A1: IP address instead of domain
        if _IP_HOST_RE.match(host):
            inds.append(Indicator(
                group="url_structure",
                name="IP address instead of domain",
                description=f"URL uses a raw IP ({host}) instead of a domain name.",
                severity=1.0,
                contribution=sub_w.get("ip_address", 4),
            ))

        # A2: No HTTPS
        scheme = (parsed.scheme if parsed else "").lower()
        if scheme and scheme != "https":
            inds.append(Indicator(
                group="url_structure",
                name="No HTTPS",
                description=f"URL uses '{scheme}' rather than HTTPS.",
                severity=0.6,
                contribution=sub_w.get("no_https", 3),
            ))

        # A3: Unusually long URL
        if len(url) > 100:
            sev = min((len(url) - 100) / 300, 1.0)
            inds.append(Indicator(
                group="url_structure",
                name="Unusually long URL",
                description=f"URL length is {len(url)} characters (>100 is suspicious).",
                severity=sev,
                contribution=sub_w.get("long_url", 2),
            ))

        # A4: Excessive subdomains
        if host:
            parts = host.split(".")
            if len(parts) > 4:
                inds.append(Indicator(
                    group="url_structure",
                    name="Excessive subdomains",
                    description=f"Host '{host}' has {len(parts)} labels (>4 is unusual).",
                    severity=min((len(parts) - 4) / 4, 1.0),
                    contribution=sub_w.get("excess_subdomains", 2),
                ))

        # A5: Suspicious encoding (%xx / hex)
        if _HEX_ENCODE_RE.search(netloc + path + query):
            inds.append(Indicator(
                group="url_structure",
                name="Suspicious URL encoding",
                description="URL contains percent-encoded characters that may obfuscate the destination.",
                severity=0.7,
                contribution=sub_w.get("suspicious_encoding", 3),
            ))

        # A6: Special characters (@, //, hyphen abuse)
        if "@" in netloc:
            inds.append(Indicator(
                group="url_structure",
                name="@ in URL host",
                description="'@' in URL hostname can redirect to a different host.",
                severity=0.9,
                contribution=sub_w.get("special_chars", 2),
            ))
        elif host.count("-") >= 3:
            inds.append(Indicator(
                group="url_structure",
                name="Hyphen abuse in domain",
                description=f"Domain '{host}' contains many hyphens — a common phishing pattern.",
                severity=0.5,
                contribution=sub_w.get("special_chars", 2),
            ))

        # A7: Suspicious keywords in URL
        if _SUSPICIOUS_KW_RE.search(url):
            inds.append(Indicator(
                group="url_structure",
                name="Suspicious keywords in URL",
                description="URL path/query contains keywords often used in phishing (e.g. login, verify, account).",
                severity=0.6,
                contribution=sub_w.get("suspicious_keywords", 3),
            ))

        # A8: URL shortener
        if host.lstrip("www.") in _SHORTENER_DOMAINS:
            inds.append(Indicator(
                group="url_structure",
                name="URL shortener service",
                description=f"'{host}' is a known URL shortening service — the real destination is hidden.",
                severity=0.7,
                contribution=sub_w.get("url_shortener", 3),
            ))

        # A9: Punycode / lookalike characters
        if _PUNYCODE_RE.search(url):
            inds.append(Indicator(
                group="url_structure",
                name="Punycode / IDN domain",
                description="Domain contains punycode (xn--) which may be a lookalike character attack.",
                severity=0.9,
                contribution=sub_w.get("punycode", 3),
            ))

        return inds

    def _check_content(self, text: str, inds: List[Indicator],
                       uncertainty: List[str]) -> None:
        """Group B: Content indicators."""
        # B1: Urgency / threats
        if _URGENT_RE.search(text):
            inds.append(Indicator(
                group="urgency_threat_reward",
                name="Urgent / threatening language",
                description="Text contains urgency cues (e.g. 'act now', 'suspended', 'expires').",
                severity=0.7,
            ))

        # B2: Credential requests
        if _CRED_REQ_RE.search(text):
            inds.append(Indicator(
                group="credential_request",
                name="Credential / sensitive info request",
                description="Text requests passwords, PINs, OTPs, card numbers or other sensitive data.",
                severity=0.9,
            ))

        # B3: Rewards / prizes
        if _REWARD_RE.search(text):
            inds.append(Indicator(
                group="urgency_threat_reward",
                name="Reward / prize language",
                description="Text contains reward or lottery-style language (e.g. 'you won', 'claim your prize').",
                severity=0.6,
            ))

        # Content length flag
        if len(text.strip()) < 20:
            uncertainty.append("Content very short — limited analysis possible.")

    def _check_sender(self, sender_addr: str, display_name: str,
                      inds: List[Indicator]) -> None:
        """Group C: Sender mismatch."""
        # Extract domain from sender address
        at_idx = sender_addr.rfind("@")
        if at_idx == -1:
            return
        sender_domain = sender_addr[at_idx + 1:].lower().strip()

        # Check if display name contains a known brand / domain
        # and that domain differs from the sender domain
        display_lower = display_name.lower()
        # Look for domain-like patterns in display name
        dn_match = re.search(r"[\w\-]+\.\w{2,}", display_lower)
        if dn_match:
            dn_domain = dn_match.group(0)
            if dn_domain not in sender_domain and sender_domain not in dn_domain:
                inds.append(Indicator(
                    group="sender_mismatch",
                    name="Display name / sender domain mismatch",
                    description=(
                        f"Display name suggests '{dn_domain}' but actual "
                        f"sender domain is '{sender_domain}'."
                    ),
                    severity=0.9,
                ))
        # Brand name in display name but not in sender domain
        if _BRAND_RE.search(display_name):
            brand_match = _BRAND_RE.search(display_name)
            brand = brand_match.group(0).lower()
            if brand not in sender_domain:
                inds.append(Indicator(
                    group="sender_mismatch",
                    name="Brand impersonation in display name",
                    description=(
                        f"Display name references '{brand}' but sender "
                        f"domain '{sender_domain}' does not match."
                    ),
                    severity=0.85,
                ))

    def _check_attachments(self, names: List[str],
                           inds: List[Indicator]) -> None:
        """Group D: Attachment indicators."""
        for name in names:
            if _DOUBLE_EXT_RE.search(name):
                inds.append(Indicator(
                    group="suspicious_attachment",
                    name="Double file extension",
                    description=f"Filename '{name}' uses a double extension to disguise an executable.",
                    severity=1.0,
                ))
            elif _DANGEROUS_EXT_RE.search(name):
                inds.append(Indicator(
                    group="suspicious_attachment",
                    name="Suspicious file type",
                    description=f"Attachment '{name}' has a potentially dangerous extension.",
                    severity=0.8,
                ))

    def _check_social(self, text: str, inds: List[Indicator]) -> None:
        """Group E: Social-engineering / impersonation indicators."""
        if _BRAND_RE.search(text):
            brand_match = _BRAND_RE.search(text)
            brand = brand_match.group(0)
            inds.append(Indicator(
                group="urgency_threat_reward",
                name="Brand / authority impersonation",
                description=(
                    f"Content references '{brand}' — may be impersonating a "
                    "trusted organisation, bank or authority. (Heuristic only.)"
                ),
                severity=0.5,
            ))
