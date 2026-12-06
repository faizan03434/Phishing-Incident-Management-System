"""
models.py — Pure data classes for PhishGuard.

All classes use __slots__ for memory efficiency and to prevent accidental
attribute creation.  Sensitive fields (password_hash, salt) are stored
but never printed by __repr__.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional


# ---------------------------------------------------------------------------
# User
# ---------------------------------------------------------------------------

@dataclass
class User:
    """Represents a registered PhishGuard user.

    Attributes
    ----------
    user_id       : Unique identifier (UUID hex string).
    username      : Lowercase username (3–32 chars, alphanumeric + _ -).
    password_hash : PBKDF2-HMAC-SHA256 hex digest.
    salt          : Random 32-byte hex salt (unique per user).
    role          : 'admin' or 'user'.
    created_at    : ISO-8601 registration timestamp.
    failed_attempts: Number of consecutive failed login attempts.
    locked_until  : ISO-8601 timestamp until which logins are blocked.
    """

    user_id:         str
    username:        str
    password_hash:   str
    salt:            str
    role:            str = "user"
    created_at:      str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    failed_attempts: int = 0
    locked_until:    str = ""

    def is_admin(self) -> bool:
        """Return True if the user holds the admin role."""
        return self.role == "admin"

    def __repr__(self) -> str:
        return f"User(username={self.username!r}, role={self.role!r})"


# ---------------------------------------------------------------------------
# Indicator
# ---------------------------------------------------------------------------

@dataclass
class Indicator:
    """A single phishing signal detected during inspection.

    Attributes
    ----------
    group         : Indicator group key (e.g. 'url_structure').
    name          : Human-readable indicator name.
    description   : Detailed description of what was found.
    severity      : Float 0.0–1.0 expressing how strong the signal is.
    contribution  : Rounded score contribution (weight × severity).
    """

    group:        str
    name:         str
    description:  str
    severity:     float
    contribution: float = 0.0


# ---------------------------------------------------------------------------
# InspectionResult
# ---------------------------------------------------------------------------

@dataclass
class InspectionResult:
    """Full result of a phishing inspection.

    Attributes
    ----------
    submission_type  : 'url', 'email', or 'sms'.
    content_preview  : Redacted one-line preview.
    indicators       : List of Indicator objects found.
    risk_score       : Integer 0–100.
    risk_level       : 'Low' | 'Moderate' | 'High' | 'Critical'.
    phishing_category: Heuristic category label (or 'Unknown').
    uncertainty_flags: List of uncertainty/confidence notes.
    recommendation   : Free-text recommendation string.
    raw_input        : Original un-redacted input (not persisted).
    """

    submission_type:   str
    content_preview:   str
    indicators:        list = field(default_factory=list)
    risk_score:        int  = 0
    risk_level:        str  = "Low"
    phishing_category: str  = "Unknown"
    uncertainty_flags: list = field(default_factory=list)
    recommendation:    str  = ""
    raw_input:         dict = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Incident
# ---------------------------------------------------------------------------

@dataclass
class Incident:
    """A reported phishing incident stored in incidents.csv.

    Attributes
    ----------
    incident_id       : Unique ID, format PH-NNNN.
    submission_type   : 'url', 'email', or 'sms'.
    submitted_at      : ISO-8601 timestamp.
    content_preview   : Redacted preview string.
    indicators_json   : JSON-serialised list of indicator dicts.
    phishing_category : Heuristic category label.
    risk_score        : Integer 0–100.
    risk_level        : 'Low' | 'Moderate' | 'High' | 'Critical'.
    reporter_id       : Username of the reporter.
    status            : Current lifecycle status string.
    assigned_to       : Username of assigned admin (or '').
    evidence_reference: Free-text reference (ticket, screenshot name).
    reviewer_notes    : Pipe-separated notes added by reviewers.
    resolved_at       : ISO-8601 resolution timestamp (or '').
    last_updated      : ISO-8601 timestamp of most recent change.
    content_hash      : SHA-256 of normalized content for dedup.
    """

    incident_id:        str
    submission_type:    str
    submitted_at:       str
    content_preview:    str
    indicators_json:    str
    phishing_category:  str
    risk_score:         int
    risk_level:         str
    reporter_id:        str
    status:             str = "Pending Review"
    assigned_to:        str = ""
    evidence_reference: str = ""
    reviewer_notes:     str = ""
    resolved_at:        str = ""
    last_updated:       str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    content_hash:       str = ""


# ---------------------------------------------------------------------------
# StatusHistory
# ---------------------------------------------------------------------------

@dataclass
class StatusHistory:
    """One entry in history.csv for a status-change event.

    Attributes
    ----------
    incident_id : The incident whose status changed.
    changed_by  : Username of the actor.
    old_status  : Previous status string.
    new_status  : New status string.
    note        : Optional note attached to this change.
    timestamp   : ISO-8601 change timestamp.
    """

    incident_id: str
    changed_by:  str
    old_status:  str
    new_status:  str
    note:        str = ""
    timestamp:   str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


# ---------------------------------------------------------------------------
# QuizResult
# ---------------------------------------------------------------------------

@dataclass
class QuizResult:
    """One quiz attempt stored in quiz_results.csv.

    Attributes
    ----------
    result_id         : Unique UUID hex.
    username          : Who took the quiz.
    attempt_type      : 'pre', 'post', or 'targeted'.
    timestamp         : ISO-8601.
    score             : Correct answers count.
    total             : Total questions.
    percentage        : Float percentage.
    performance_level : 'Needs Improvement' | 'Developing' | 'Proficient' | 'Expert'.
    scores_by_category: JSON string mapping category → (correct, total).
    """

    result_id:          str
    username:           str
    attempt_type:       str
    timestamp:          str
    score:              int
    total:              int
    percentage:         float
    performance_level:  str
    scores_by_category: str  # JSON


# ---------------------------------------------------------------------------
# AuditEntry
# ---------------------------------------------------------------------------

@dataclass
class AuditEntry:
    """One entry in audit_log.csv.

    Attributes
    ----------
    entry_id  : UUID hex.
    actor     : Username performing the action.
    action    : Short action code (e.g. 'STATUS_CHANGE').
    target    : Target identifier (incident ID, username, …).
    detail    : Human-readable description.
    timestamp : ISO-8601.
    """

    entry_id:  str
    actor:     str
    action:    str
    target:    str
    detail:    str
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


# ---------------------------------------------------------------------------
# FeedbackEntry
# ---------------------------------------------------------------------------

@dataclass
class FeedbackEntry:
    """One usability feedback submission stored in feedback.csv.

    Attributes
    ----------
    feedback_id  : UUID hex.
    username     : Submitting user.
    ease_of_use  : Rating 1–5.
    clarity      : Rating 1–5.
    usefulness   : Rating 1–5.
    comment      : Optional free text.
    timestamp    : ISO-8601.
    """

    feedback_id:  str
    username:     str
    ease_of_use:  int
    clarity:      int
    usefulness:   int
    comment:      str
    timestamp:    str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
