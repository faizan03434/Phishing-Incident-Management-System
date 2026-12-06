"""
risk_engine.py — Explainable, configurable risk scoring engine.

Formula
-------
  group_score(g) = weight(g) × max_severity(g)
  total_score    = min(100, round(Σ group_scores))

where max_severity is the highest severity value among all indicators
in that group (0.0–1.0).  Using the max (rather than the sum) prevents
one group from exceeding its configured weight even when multiple
indicators fire within the same group.

URL sub-indicators are scored individually (each has its own sub-weight)
but their total contribution is capped at the url_structure weight (25).

All weights and thresholds come from config.json and are validated on
load.  Safe defaults are used if the file is missing or malformed.

DISCLAIMER
----------
This is a heuristic score, not a calibrated probability or a guaranteed
phishing-detection result.  It should be treated as decision-support
information only.
"""

from __future__ import annotations

import json
import os
from typing import Dict, List, Tuple

from modules.models import Indicator, InspectionResult

# ---------------------------------------------------------------------------
# Default configuration values (used if config.json is missing/malformed)
# ---------------------------------------------------------------------------

DEFAULT_WEIGHTS: Dict[str, float] = {
    "url_structure":         25.0,
    "credential_request":    25.0,
    "urgency_threat_reward": 15.0,
    "sender_mismatch":       20.0,
    "suspicious_attachment": 15.0,
}

DEFAULT_URL_SUB_WEIGHTS: Dict[str, float] = {
    "ip_address":          4.0,
    "no_https":            3.0,
    "long_url":            2.0,
    "excess_subdomains":   2.0,
    "suspicious_encoding": 3.0,
    "special_chars":       2.0,
    "suspicious_keywords": 3.0,
    "url_shortener":       3.0,
    "punycode":            3.0,
}

DEFAULT_THRESHOLDS = {
    "low_max":      24,
    "moderate_max": 49,
    "high_max":     74,
}

# Phishing category heuristic rules
# Maps category label → groups that must have at least one indicator
CATEGORY_RULES: List[Tuple[str, list]] = [
    ("Credential Harvesting",        ["credential_request"]),
    ("Malicious Attachment",         ["suspicious_attachment"]),
    ("Account Suspension/Urgency",   ["urgency_threat_reward", "credential_request"]),
    ("Reward/Prize Scam",            ["urgency_threat_reward"]),
    ("Impersonation",                ["sender_mismatch"]),
    ("Suspicious Link/Other",        ["url_structure"]),
]


class RiskAssessmentEngine:
    """Scores an InspectionResult and determines its risk classification.

    Parameters
    ----------
    config_path : Path to config.json.  Loaded once at construction.
    """

    def __init__(self, config_path: str = "config.json") -> None:
        self._weights:          Dict[str, float] = {}
        self._url_sub_weights:  Dict[str, float] = {}
        self._thresholds:       Dict[str, int]   = {}
        self._load_config(config_path)

    # ------------------------------------------------------------------
    # Configuration loading
    # ------------------------------------------------------------------

    def _load_config(self, path: str) -> None:
        """Load and validate config.json; fall back to defaults on error."""
        cfg: dict = {}
        try:
            with open(path, "r", encoding="utf-8") as fh:
                cfg = json.load(fh)
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            pass  # will use defaults for all keys

        # --- Group weights ---
        raw_w = cfg.get("risk_weights", {})
        self._weights = {}
        for key, default in DEFAULT_WEIGHTS.items():
            try:
                val = float(raw_w.get(key, default))
                self._weights[key] = max(0.0, val)
            except (TypeError, ValueError):
                self._weights[key] = default

        # Warn but do not crash if weights don't sum to ~100
        total_w = sum(self._weights.values())
        if abs(total_w - 100.0) > 1.0:
            # Normalise silently
            factor = 100.0 / total_w if total_w else 1.0
            self._weights = {k: v * factor for k, v in self._weights.items()}

        # --- URL sub-weights ---
        raw_sw = cfg.get("url_sub_weights", {})
        self._url_sub_weights = {}
        for key, default in DEFAULT_URL_SUB_WEIGHTS.items():
            try:
                val = float(raw_sw.get(key, default))
                self._url_sub_weights[key] = max(0.0, val)
            except (TypeError, ValueError):
                self._url_sub_weights[key] = default

        # --- Thresholds ---
        raw_t = cfg.get("thresholds", {})
        self._thresholds = {}
        for key, default in DEFAULT_THRESHOLDS.items():
            try:
                val = int(raw_t.get(key, default))
                self._thresholds[key] = max(0, val)
            except (TypeError, ValueError):
                self._thresholds[key] = default

    # ------------------------------------------------------------------
    # Properties (read-only access for the inspector)
    # ------------------------------------------------------------------

    @property
    def url_sub_weights(self) -> Dict[str, float]:
        """Read-only view of URL sub-indicator weights."""
        return dict(self._url_sub_weights)

    @property
    def group_weights(self) -> Dict[str, float]:
        """Read-only view of group weights."""
        return dict(self._weights)

    # ------------------------------------------------------------------
    # Scoring
    # ------------------------------------------------------------------

    def score(self, result: InspectionResult) -> InspectionResult:
        """Compute the risk score and populate result in-place.

        Modifies and returns the result with:
          - risk_score (0–100)
          - risk_level string
          - phishing_category heuristic label
          - recommendation text
          - each indicator's contribution field updated

        The score is computed as:
          total = Σ_groups  weight(g) × max_severity_in_group(g)
        then the URL group is handled specially: individual sub-indicator
        contributions are summed and capped at the url_structure weight.
        """
        indicators = result.indicators
        total_score = 0.0

        # --- URL sub-indicators (summed, then capped) ---
        url_inds = [i for i in indicators if i.group == "url_structure"]
        url_total = 0.0
        for ind in url_inds:
            # sub-weight was already stored in contribution by inspector
            # (or fall back to severity × sub_weight_sum / count)
            sub_contrib = float(ind.contribution) if ind.contribution else (
                ind.severity * self._url_sub_weights.get("suspicious_keywords", 3)
            )
            url_total += sub_contrib
        url_cap    = self._weights.get("url_structure", 25.0)
        url_actual = min(url_total, url_cap)

        # Update individual contributions (scale down if capped)
        if url_total > 0 and url_actual < url_total:
            scale = url_actual / url_total
            for ind in url_inds:
                ind.contribution = round(float(ind.contribution) * scale, 2)
        elif url_inds:
            for ind in url_inds:
                ind.contribution = round(float(ind.contribution), 2)

        total_score += url_actual

        # --- Other groups ---
        for group_key, weight in self._weights.items():
            if group_key == "url_structure":
                continue
            group_inds = [i for i in indicators if i.group == group_key]
            if not group_inds:
                continue
            max_sev = max(i.severity for i in group_inds)
            group_contrib = weight * max_sev
            total_score += group_contrib
            # Distribute contribution proportionally across inds in group
            for ind in group_inds:
                ind.contribution = round(weight * ind.severity, 2)

        # --- Clamp ---
        result.risk_score = min(100, max(0, round(total_score)))

        # --- Classify ---
        result.risk_level = self._classify(result.risk_score)

        # --- Phishing category (heuristic) ---
        result.phishing_category = self._categorise(indicators)

        # --- Recommendation ---
        result.recommendation = self._build_recommendation(result)

        return result

    def _classify(self, score: int) -> str:
        """Return 'Low' | 'Moderate' | 'High' | 'Critical'."""
        if score <= self._thresholds.get("low_max", 24):
            return "Low"
        if score <= self._thresholds.get("moderate_max", 49):
            return "Moderate"
        if score <= self._thresholds.get("high_max", 74):
            return "High"
        return "Critical"

    def _categorise(self, indicators: List[Indicator]) -> str:
        """Heuristically assign a phishing category based on indicator groups."""
        groups_present = {i.group for i in indicators}
        # Credential + urgency = Account Suspension
        if ("credential_request" in groups_present and
                "urgency_threat_reward" in groups_present):
            return "Account Suspension/Urgency"
        for category, required_groups in CATEGORY_RULES:
            if all(g in groups_present for g in required_groups):
                return category
        if groups_present:
            return "Suspicious Link/Other"
        return "Unknown"

    def _build_recommendation(self, result: InspectionResult) -> str:
        base = (
            "⚠  RECOMMENDATION (applies regardless of risk level):\n"
            "   • Do not click any link in this content.\n"
            "   • Do not enter any credentials or personal information.\n"
            "   • Do not open any attachments.\n"
            "   • Submit this as an incident report for further review.\n"
        )
        if result.risk_level in ("High", "Critical"):
            base += (
                "   • This content exhibits strong phishing signals. "
                "Treat it as malicious until an analyst confirms otherwise.\n"
            )
        elif result.risk_level == "Moderate":
            base += (
                "   • Moderate suspicion. Exercise caution and report if unsure.\n"
            )
        else:
            base += (
                "   • Low suspicion, but phishing can be subtle. Stay vigilant.\n"
            )
        return base

    def explain(self, result: InspectionResult) -> str:
        """Build a human-readable explanation of how the score was computed.

        Numbers are derived from the actual weights and severities — never
        hardcoded.
        """
        lines = [
            "─" * 60,
            f"  Risk Score  : {result.risk_score}/100",
            f"  Risk Level  : {result.risk_level.upper()}",
            f"  Category    : {result.phishing_category}  (heuristic guess)",
            "─" * 60,
        ]

        if result.indicators:
            lines.append("  Detected Indicators:")
            for idx, ind in enumerate(result.indicators, 1):
                lines.append(
                    f"    {idx}. [{ind.group}] {ind.name}"
                    f"  (+{ind.contribution:.1f} pts, severity={ind.severity:.2f})"
                )
                lines.append(f"       {ind.description}")
        else:
            lines.append("  No indicators detected.")

        lines.append("")
        lines.append("  Classification reason:")

        t = self._thresholds
        if result.risk_score <= t.get("low_max", 24):
            reason = (
                f"Score {result.risk_score} ≤ {t.get('low_max', 24)} "
                "(Low threshold). Few or no strong phishing signals."
            )
        elif result.risk_score <= t.get("moderate_max", 49):
            reason = (
                f"Score {result.risk_score} in [{t.get('low_max',24)+1}–"
                f"{t.get('moderate_max',49)}] (Moderate range). Some signals present."
            )
        elif result.risk_score <= t.get("high_max", 74):
            reason = (
                f"Score {result.risk_score} in [{t.get('moderate_max',49)+1}–"
                f"{t.get('high_max',74)}] (High range). Multiple indicators found."
            )
        else:
            reason = (
                f"Score {result.risk_score} > {t.get('high_max', 74)} "
                "(Critical threshold). Strong phishing signals present."
            )
        lines.append(f"    {reason}")

        lines.append("")
        lines.append(result.recommendation)

        lines.append("  Limitations & Uncertainty:")
        for flag in result.uncertainty_flags:
            lines.append(f"    ⚠  {flag}")
        lines.append(
            "    ⚠  This is a heuristic score, NOT a calibrated probability "
            "or a guaranteed detection result."
        )
        lines.append(
            "    ⚠  A low score does not guarantee the content is safe."
        )
        lines.append("─" * 60)
        return "\n".join(lines)
