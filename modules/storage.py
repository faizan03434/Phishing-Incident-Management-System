"""
storage.py — CSV-backed persistence layer for PhishGuard.

Design
------
CSVStorage is a generic repository that handles read / write / append
operations for any CSV file.  Each domain-specific repository (users,
incidents, etc.) is a thin subclass that knows its own column schema and
maps rows to / from the appropriate dataclass.

All files are opened with encoding='utf-8' and newline='' as required
by Python's csv module to work correctly on Windows, Linux and macOS.
"""

from __future__ import annotations

import csv
import os
import json
from dataclasses import asdict, fields as dc_fields
from typing import Any, Dict, List, Optional, Type, TypeVar

from modules.models import (
    User, Incident, StatusHistory, QuizResult, AuditEntry, FeedbackEntry
)

T = TypeVar("T")


# ---------------------------------------------------------------------------
# Base CSV repository
# ---------------------------------------------------------------------------

class CSVStorage:
    """Generic CSV storage for a single file.

    Provides read_all, write_all, append_row, find_by and delete_by
    operations.  Subclasses define the column fieldnames and
    implement _to_row / _from_row for their specific dataclass.

    Parameters
    ----------
    filepath : Absolute path to the CSV file.
    fieldnames: Ordered list of column headers.
    """

    def __init__(self, filepath: str, fieldnames: List[str]) -> None:
        """Initialise the storage and ensure the file / directory exist."""
        self._filepath   = filepath
        self._fieldnames = fieldnames
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        if not os.path.exists(filepath):
            self._write_header()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _write_header(self) -> None:
        with open(self._filepath, "w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=self._fieldnames,
                                    extrasaction="ignore")
            writer.writeheader()

    def _ensure_file(self) -> None:
        """Re-create the file with just a header if it has been deleted."""
        if not os.path.exists(self._filepath):
            self._write_header()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def read_all_rows(self) -> List[Dict[str, str]]:
        """Return every data row as a list of plain string dicts.

        Skips rows that do not contain the expected fieldnames
        (graceful handling of malformed / legacy files).
        """
        self._ensure_file()
        rows: List[Dict[str, str]] = []
        try:
            with open(self._filepath, "r", encoding="utf-8", newline="") as fh:
                reader = csv.DictReader(fh)
                for row in reader:
                    # Only keep rows that have at least the first fieldname
                    if self._fieldnames[0] in row:
                        rows.append(dict(row))
        except (OSError, csv.Error):
            pass
        return rows

    def write_all_rows(self, rows: List[Dict[str, str]]) -> None:
        """Overwrite the entire file with the supplied rows."""
        with open(self._filepath, "w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=self._fieldnames,
                                    extrasaction="ignore")
            writer.writeheader()
            for row in rows:
                writer.writerow({k: row.get(k, "") for k in self._fieldnames})

    def append_row(self, row: Dict[str, str]) -> None:
        """Append a single row (never truncates; creates header if missing)."""
        self._ensure_file()
        with open(self._filepath, "a", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=self._fieldnames,
                                    extrasaction="ignore")
            writer.writerow({k: row.get(k, "") for k in self._fieldnames})

    def find_by(self, field: str, value: str) -> List[Dict[str, str]]:
        """Return all rows where row[field] == value (exact string match)."""
        return [r for r in self.read_all_rows() if r.get(field) == value]

    def find_one_by(self, field: str, value: str) -> Optional[Dict[str, str]]:
        """Return the first row matching field == value, or None."""
        for r in self.read_all_rows():
            if r.get(field) == value:
                return r
        return None

    def update_by(self, key_field: str, key_value: str,
                  updates: Dict[str, str]) -> bool:
        """Update the first row matching key_field == key_value.

        Returns True if a row was found and updated.
        """
        rows = self.read_all_rows()
        updated = False
        for row in rows:
            if row.get(key_field) == key_value:
                row.update(updates)
                updated = True
                break
        if updated:
            self.write_all_rows(rows)
        return updated

    def delete_by(self, key_field: str, key_value: str) -> bool:
        """Delete the first row matching key_field == key_value.

        Returns True if a row was removed.
        """
        rows = self.read_all_rows()
        new_rows = [r for r in rows if r.get(key_field) != key_value]
        if len(new_rows) < len(rows):
            self.write_all_rows(new_rows)
            return True
        return False

    def count(self) -> int:
        """Return the number of data rows (excluding header)."""
        return len(self.read_all_rows())


# ---------------------------------------------------------------------------
# Domain-specific repositories
# ---------------------------------------------------------------------------

class UserStorage(CSVStorage):
    """CSV repository for User objects."""

    FIELDS = [
        "user_id", "username", "password_hash", "salt", "role",
        "created_at", "failed_attempts", "locked_until"
    ]

    def __init__(self, data_dir: str) -> None:
        super().__init__(os.path.join(data_dir, "users.csv"), self.FIELDS)

    @staticmethod
    def to_row(u: User) -> Dict[str, str]:
        """Convert a User dataclass to a CSV row dict."""
        return {
            "user_id":         u.user_id,
            "username":        u.username,
            "password_hash":   u.password_hash,
            "salt":            u.salt,
            "role":            u.role,
            "created_at":      u.created_at,
            "failed_attempts": str(u.failed_attempts),
            "locked_until":    u.locked_until,
        }

    @staticmethod
    def from_row(row: Dict[str, str]) -> User:
        """Build a User dataclass from a CSV row dict."""
        return User(
            user_id=row.get("user_id", ""),
            username=row.get("username", ""),
            password_hash=row.get("password_hash", ""),
            salt=row.get("salt", ""),
            role=row.get("role", "user"),
            created_at=row.get("created_at", ""),
            failed_attempts=int(row.get("failed_attempts", "0") or "0"),
            locked_until=row.get("locked_until", ""),
        )


class IncidentStorage(CSVStorage):
    """CSV repository for Incident objects."""

    FIELDS = [
        "incident_id", "submission_type", "submitted_at", "content_preview",
        "indicators_json", "phishing_category", "risk_score", "risk_level",
        "reporter_id", "status", "assigned_to", "evidence_reference",
        "reviewer_notes", "resolved_at", "last_updated", "content_hash"
    ]

    def __init__(self, data_dir: str) -> None:
        super().__init__(os.path.join(data_dir, "incidents.csv"), self.FIELDS)

    @staticmethod
    def to_row(inc: Incident) -> Dict[str, str]:
        return {
            "incident_id":        inc.incident_id,
            "submission_type":    inc.submission_type,
            "submitted_at":       inc.submitted_at,
            "content_preview":    inc.content_preview,
            "indicators_json":    inc.indicators_json,
            "phishing_category":  inc.phishing_category,
            "risk_score":         str(inc.risk_score),
            "risk_level":         inc.risk_level,
            "reporter_id":        inc.reporter_id,
            "status":             inc.status,
            "assigned_to":        inc.assigned_to,
            "evidence_reference": inc.evidence_reference,
            "reviewer_notes":     inc.reviewer_notes,
            "resolved_at":        inc.resolved_at,
            "last_updated":       inc.last_updated,
            "content_hash":       inc.content_hash,
        }

    @staticmethod
    def from_row(row: Dict[str, str]) -> Incident:
        try:
            _risk_score = int(row.get("risk_score", "0") or "0")
        except (ValueError, TypeError):
            _risk_score = 0
        return Incident(
            incident_id=row.get("incident_id", ""),
            submission_type=row.get("submission_type", ""),
            submitted_at=row.get("submitted_at", ""),
            content_preview=row.get("content_preview", ""),
            indicators_json=row.get("indicators_json", "[]"),
            phishing_category=row.get("phishing_category", "Unknown"),
            risk_score=_risk_score,
            risk_level=row.get("risk_level", "Low"),
            reporter_id=row.get("reporter_id", ""),
            status=row.get("status", "Pending Review"),
            assigned_to=row.get("assigned_to", ""),
            evidence_reference=row.get("evidence_reference", ""),
            reviewer_notes=row.get("reviewer_notes", ""),
            resolved_at=row.get("resolved_at", ""),
            last_updated=row.get("last_updated", ""),
            content_hash=row.get("content_hash", ""),
        )


class HistoryStorage(CSVStorage):
    """Append-only CSV for status-change history."""

    FIELDS = [
        "incident_id", "changed_by", "old_status",
        "new_status", "note", "timestamp"
    ]

    def __init__(self, data_dir: str) -> None:
        super().__init__(os.path.join(data_dir, "history.csv"), self.FIELDS)

    @staticmethod
    def to_row(h: StatusHistory) -> Dict[str, str]:
        return {
            "incident_id": h.incident_id,
            "changed_by":  h.changed_by,
            "old_status":  h.old_status,
            "new_status":  h.new_status,
            "note":        h.note,
            "timestamp":   h.timestamp,
        }

    @staticmethod
    def from_row(row: Dict[str, str]) -> StatusHistory:
        return StatusHistory(
            incident_id=row.get("incident_id", ""),
            changed_by=row.get("changed_by", ""),
            old_status=row.get("old_status", ""),
            new_status=row.get("new_status", ""),
            note=row.get("note", ""),
            timestamp=row.get("timestamp", ""),
        )


class QuizResultStorage(CSVStorage):
    """CSV repository for quiz attempt results."""

    FIELDS = [
        "result_id", "username", "attempt_type", "timestamp",
        "score", "total", "percentage", "performance_level",
        "scores_by_category"
    ]

    def __init__(self, data_dir: str) -> None:
        super().__init__(os.path.join(data_dir, "quiz_results.csv"), self.FIELDS)

    @staticmethod
    def to_row(qr: QuizResult) -> Dict[str, str]:
        return {
            "result_id":          qr.result_id,
            "username":           qr.username,
            "attempt_type":       qr.attempt_type,
            "timestamp":          qr.timestamp,
            "score":              str(qr.score),
            "total":              str(qr.total),
            "percentage":         f"{qr.percentage:.2f}",
            "performance_level":  qr.performance_level,
            "scores_by_category": qr.scores_by_category,
        }

    @staticmethod
    def from_row(row: Dict[str, str]) -> QuizResult:
        return QuizResult(
            result_id=row.get("result_id", ""),
            username=row.get("username", ""),
            attempt_type=row.get("attempt_type", "pre"),
            timestamp=row.get("timestamp", ""),
            score=int(row.get("score", "0") or "0"),
            total=int(row.get("total", "0") or "0"),
            percentage=float(row.get("percentage", "0.0") or "0.0"),
            performance_level=row.get("performance_level", ""),
            scores_by_category=row.get("scores_by_category", "{}"),
        )


class SimulatedStorage(CSVStorage):
    """Separate CSV for awareness-simulation / demo data (never mixed with real incidents)."""

    FIELDS = IncidentStorage.FIELDS  # same schema, different file

    def __init__(self, data_dir: str) -> None:
        super().__init__(os.path.join(data_dir, "simulated_results.csv"), self.FIELDS)


class AuditStorage(CSVStorage):
    """Append-only CSV for the admin audit log."""

    FIELDS = ["entry_id", "actor", "action", "target", "detail", "timestamp"]

    def __init__(self, data_dir: str) -> None:
        super().__init__(os.path.join(data_dir, "audit_log.csv"), self.FIELDS)

    @staticmethod
    def to_row(e: AuditEntry) -> Dict[str, str]:
        return {
            "entry_id":  e.entry_id,
            "actor":     e.actor,
            "action":    e.action,
            "target":    e.target,
            "detail":    e.detail,
            "timestamp": e.timestamp,
        }


class FeedbackStorage(CSVStorage):
    """CSV repository for usability feedback."""

    FIELDS = [
        "feedback_id", "username", "ease_of_use",
        "clarity", "usefulness", "comment", "timestamp"
    ]

    def __init__(self, data_dir: str) -> None:
        super().__init__(os.path.join(data_dir, "feedback.csv"), self.FIELDS)

    @staticmethod
    def to_row(fb: FeedbackEntry) -> Dict[str, str]:
        return {
            "feedback_id":  fb.feedback_id,
            "username":     fb.username,
            "ease_of_use":  str(fb.ease_of_use),
            "clarity":      str(fb.clarity),
            "usefulness":   str(fb.usefulness),
            "comment":      fb.comment,
            "timestamp":    fb.timestamp,
        }

    @staticmethod
    def from_row(row: Dict[str, str]) -> FeedbackEntry:
        return FeedbackEntry(
            feedback_id=row.get("feedback_id", ""),
            username=row.get("username", ""),
            ease_of_use=int(row.get("ease_of_use", "0") or "0"),
            clarity=int(row.get("clarity", "0") or "0"),
            usefulness=int(row.get("usefulness", "0") or "0"),
            comment=row.get("comment", ""),
            timestamp=row.get("timestamp", ""),
        )
