"""
incident_manager.py — Incident lifecycle and case-management service.

Responsibilities
----------------
* Generate unique, never-reused incident IDs (PH-NNNN format).
* Create, retrieve, update and search incidents.
* Enforce status-change history (append-only history.csv).
* Detect duplicate submissions via SHA-256 of normalized content.
* Assign incidents to admins.
* All mutating actions are audited through the injected AuditLogger.

Dataset separation
------------------
Real incidents → incidents.csv (IncidentStorage)
Simulated/demo → simulated_results.csv (SimulatedStorage)
Reports MUST NOT mix these two datasets.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from typing import List, Optional, Dict

from modules.models import Incident, InspectionResult, StatusHistory
from modules.storage import IncidentStorage, HistoryStorage, SimulatedStorage
from modules.audit import AuditLogger
from modules.validators import make_preview

# Valid lifecycle statuses
VALID_STATUSES = [
    "Pending Review",
    "Under Investigation",
    "Confirmed Phishing",
    "Benign / False Positive",
    "Inconclusive",
    "Resolved",
]


class IncidentManager:
    """Manages the full lifecycle of phishing incident reports.

    Parameters
    ----------
    inc_storage  : IncidentStorage for real incidents.
    hist_storage : HistoryStorage for status-change history.
    sim_storage  : SimulatedStorage for demo/simulation data.
    audit        : AuditLogger instance.
    """

    def __init__(
        self,
        inc_storage:  IncidentStorage,
        hist_storage: HistoryStorage,
        sim_storage:  SimulatedStorage,
        audit:        AuditLogger,
    ) -> None:
        self._inc   = inc_storage
        self._hist  = hist_storage
        self._sim   = sim_storage
        self._audit = audit

    # ------------------------------------------------------------------
    # ID generation
    # ------------------------------------------------------------------

    def _next_id(self) -> str:
        """Return the next PH-NNNN id that has never been used.

        Reads all existing IDs (including history) so IDs are never
        reused even after deletions or malformed rows.
        """
        used: set[int] = set()
        for row in self._inc.read_all_rows():
            iid = row.get("incident_id", "")
            m   = re.match(r"^PH-(\d+)$", iid)
            if m:
                used.add(int(m.group(1)))
        # Also check simulated store for overlap avoidance
        for row in self._sim.read_all_rows():
            iid = row.get("incident_id", "")
            m   = re.match(r"^PH-S-(\d+)$", iid)
            if m:
                used.add(int(m.group(1)))
        n = 1
        while n in used:
            n += 1
        return f"PH-{n:04d}"

    # ------------------------------------------------------------------
    # Content hashing (for duplicate detection)
    # ------------------------------------------------------------------

    @staticmethod
    def _content_hash(result: InspectionResult) -> str:
        """SHA-256 of the normalized raw input (type + content)."""
        raw = result.raw_input or {}
        normalized = json.dumps(
            {k: str(v).lower().strip() for k, v in raw.items()},
            sort_keys=True,
        )
        return hashlib.sha256(
            (result.submission_type + normalized).encode("utf-8")
        ).hexdigest()

    # ------------------------------------------------------------------
    # Create
    # ------------------------------------------------------------------

    def create_incident(
        self,
        result: InspectionResult,
        reporter_id: str,
    ) -> tuple[Incident, Optional[str]]:
        """Persist a new incident from an InspectionResult.

        Parameters
        ----------
        result      : Scored InspectionResult from PhishingInspector.
        reporter_id : Username of the reporting user.

        Returns
        -------
        (new_incident, duplicate_of_id)
        duplicate_of_id is the ID of an existing incident with the same
        content hash, or None if no duplicate was found.
        """
        content_hash  = self._content_hash(result)
        duplicate_id: Optional[str] = None

        # Duplicate detection
        for row in self._inc.read_all_rows():
            if row.get("content_hash") == content_hash:
                duplicate_id = row.get("incident_id")
                break

        incident_id = self._next_id()
        now         = datetime.now(timezone.utc).isoformat()

        # Serialise indicators
        ind_data = [
            {
                "group":        ind.group,
                "name":         ind.name,
                "description":  ind.description,
                "severity":     round(ind.severity, 4),
                "contribution": round(float(ind.contribution), 2),
            }
            for ind in result.indicators
        ]

        incident = Incident(
            incident_id=incident_id,
            submission_type=result.submission_type,
            submitted_at=now,
            content_preview=result.content_preview,
            indicators_json=json.dumps(ind_data),
            phishing_category=result.phishing_category,
            risk_score=result.risk_score,
            risk_level=result.risk_level,
            reporter_id=reporter_id,
            status="Pending Review",
            last_updated=now,
            content_hash=content_hash,
        )
        self._inc.append_row(IncidentStorage.to_row(incident))

        # Record initial status in history
        self._append_history(
            incident_id=incident_id,
            changed_by=reporter_id,
            old_status="",
            new_status="Pending Review",
            note="Incident created.",
        )
        return incident, duplicate_id

    # ------------------------------------------------------------------
    # Read
    # ------------------------------------------------------------------

    def get_all(self) -> List[Incident]:
        """Return all real incidents (most recent first)."""
        rows = self._inc.read_all_rows()
        incidents = [IncidentStorage.from_row(r) for r in rows]
        return list(reversed(incidents))

    def get_by_id(self, incident_id: str) -> Optional[Incident]:
        """Return a single incident by ID, or None if not found."""
        row = self._inc.find_one_by("incident_id", incident_id)
        return IncidentStorage.from_row(row) if row else None

    def get_by_reporter(self, reporter_id: str) -> List[Incident]:
        """Return all incidents filed by *reporter_id*."""
        rows = self._inc.find_by("reporter_id", reporter_id)
        return [IncidentStorage.from_row(r) for r in rows]

    def get_history(self, incident_id: str) -> List[StatusHistory]:
        """Return full status-change history for an incident."""
        rows = self._hist.find_by("incident_id", incident_id)
        return [HistoryStorage.from_row(r) for r in rows]

    # ------------------------------------------------------------------
    # Search & filter
    # ------------------------------------------------------------------

    def search_by_keyword(self, keyword: str) -> List[Incident]:
        """Full-text keyword search across preview, category, indicators."""
        kw = keyword.lower()
        results = []
        for row in self._inc.read_all_rows():
            haystack = " ".join([
                row.get("content_preview", ""),
                row.get("phishing_category", ""),
                row.get("indicators_json", ""),
                row.get("reviewer_notes", ""),
                row.get("incident_id", ""),
            ]).lower()
            if kw in haystack:
                results.append(IncidentStorage.from_row(row))
        return results

    def filter_by(
        self,
        risk_level:    Optional[str] = None,
        status:        Optional[str] = None,
        content_type:  Optional[str] = None,
        category:      Optional[str] = None,
    ) -> List[Incident]:
        """Filter incidents by one or more criteria (AND logic)."""
        results = []
        for row in self._inc.read_all_rows():
            inc = IncidentStorage.from_row(row)
            if risk_level   and inc.risk_level        != risk_level:   continue
            if status       and inc.status            != status:        continue
            if content_type and inc.submission_type   != content_type:  continue
            if category     and inc.phishing_category != category:      continue
            results.append(inc)
        return results

    # ------------------------------------------------------------------
    # Update
    # ------------------------------------------------------------------

    def update_status(
        self,
        incident_id: str,
        new_status:  str,
        changed_by:  str,
        note:        str = "",
    ) -> tuple[bool, str]:
        """Change the lifecycle status of an incident.

        Records the change in history.csv and audit_log.csv.

        Returns (True, '') on success, (False, error_msg) on failure.
        Raises PermissionError for non-admin callers — but that check
        is enforced in the UI / PhishGuardApp layer since the manager
        does not hold a reference to AuthService.
        """
        if new_status not in VALID_STATUSES:
            return False, f"Invalid status '{new_status}'."

        incident = self.get_by_id(incident_id)
        if incident is None:
            return False, f"Incident '{incident_id}' not found."

        old_status = incident.status
        now        = datetime.now(timezone.utc).isoformat()
        updates    = {"status": new_status, "last_updated": now}
        if new_status == "Resolved":
            updates["resolved_at"] = now

        self._inc.update_by("incident_id", incident_id, updates)
        self._append_history(incident_id, changed_by, old_status, new_status, note)
        self._audit.log(
            actor=changed_by,
            action="STATUS_CHANGE",
            target=incident_id,
            detail=f"{old_status} → {new_status}. Note: {note or '(none)'}",
        )
        return True, ""

    def add_note(
        self,
        incident_id: str,
        note:        str,
        added_by:    str,
    ) -> tuple[bool, str]:
        """Append a reviewer note (pipe-separated in the notes field)."""
        incident = self.get_by_id(incident_id)
        if incident is None:
            return False, f"Incident '{incident_id}' not found."
        if not note.strip():
            return False, "Note cannot be empty."

        ts         = datetime.now(timezone.utc).isoformat()
        entry      = f"[{ts}] {added_by}: {note.strip()}"
        existing   = incident.reviewer_notes
        new_notes  = f"{existing} | {entry}" if existing else entry
        self._inc.update_by("incident_id", incident_id,
                            {"reviewer_notes": new_notes, "last_updated": ts})
        self._audit.log(added_by, "NOTE_ADDED", incident_id, f"Note: {note[:80]}")
        return True, ""

    def assign(
        self,
        incident_id: str,
        assignee:    str,
        assigned_by: str,
    ) -> tuple[bool, str]:
        """Assign an incident to an admin user."""
        incident = self.get_by_id(incident_id)
        if incident is None:
            return False, f"Incident '{incident_id}' not found."

        now = datetime.now(timezone.utc).isoformat()
        self._inc.update_by("incident_id", incident_id,
                            {"assigned_to": assignee, "last_updated": now})
        self._audit.log(
            assigned_by, "ASSIGNED", incident_id,
            f"Assigned to '{assignee}'",
        )
        return True, ""

    def set_evidence(
        self,
        incident_id: str,
        reference:   str,
        actor:       str,
    ) -> tuple[bool, str]:
        """Set / update the evidence_reference field (free-text only)."""
        incident = self.get_by_id(incident_id)
        if incident is None:
            return False, f"Incident '{incident_id}' not found."
        now = datetime.now(timezone.utc).isoformat()
        self._inc.update_by("incident_id", incident_id,
                            {"evidence_reference": reference, "last_updated": now})
        self._audit.log(actor, "EVIDENCE_SET", incident_id,
                        f"Reference: {reference[:80]}")
        return True, ""

    # ------------------------------------------------------------------
    # Simulated / demo data
    # ------------------------------------------------------------------

    def load_demo_data(self, actor: str) -> int:
        """Load a small set of clearly-labelled fictional demo incidents.

        Returns the number of demo incidents loaded.
        Data is written to simulated_results.csv, never to incidents.csv.
        """
        now = datetime.now(timezone.utc).isoformat()
        demo_rows = [
            {
                "incident_id":        "PH-S-0001",
                "submission_type":    "email",
                "submitted_at":       now,
                "content_preview":    "[DEMO] Urgent: verify your example.org account",
                "indicators_json":    json.dumps([
                    {"group": "urgency_threat_reward", "name": "Urgent language",
                     "description": "Demo indicator", "severity": 0.8, "contribution": 12.0},
                    {"group": "credential_request", "name": "Credential request",
                     "description": "Demo indicator", "severity": 0.9, "contribution": 22.5},
                ]),
                "phishing_category":  "Account Suspension/Urgency",
                "risk_score":         "75",
                "risk_level":         "Critical",
                "reporter_id":        "demo_user",
                "status":             "Confirmed Phishing",
                "assigned_to":        "",
                "evidence_reference": "DEMO DATA — fictional",
                "reviewer_notes":     "This is simulated demo data for demonstration purposes only.",
                "resolved_at":        now,
                "last_updated":       now,
                "content_hash":       "demo_hash_0001",
            },
            {
                "incident_id":        "PH-S-0002",
                "submission_type":    "url",
                "submitted_at":       now,
                "content_preview":    "[DEMO] http://example-phishing.example.org/login",
                "indicators_json":    json.dumps([
                    {"group": "url_structure", "name": "No HTTPS",
                     "description": "Demo indicator", "severity": 0.6, "contribution": 3.0},
                    {"group": "url_structure", "name": "Suspicious keywords in URL",
                     "description": "Demo indicator", "severity": 0.6, "contribution": 3.0},
                ]),
                "phishing_category":  "Credential Harvesting",
                "risk_score":         "35",
                "risk_level":         "Moderate",
                "reporter_id":        "demo_user",
                "status":             "Benign / False Positive",
                "assigned_to":        "",
                "evidence_reference": "DEMO DATA — fictional",
                "reviewer_notes":     "This is simulated demo data for demonstration purposes only.",
                "resolved_at":        now,
                "last_updated":       now,
                "content_hash":       "demo_hash_0002",
            },
            {
                "incident_id":        "PH-S-0003",
                "submission_type":    "sms",
                "submitted_at":       now,
                "content_preview":    "[DEMO] You have won a prize. Claim at example.org/prize",
                "indicators_json":    json.dumps([
                    {"group": "urgency_threat_reward", "name": "Reward language",
                     "description": "Demo indicator", "severity": 0.6, "contribution": 9.0},
                ]),
                "phishing_category":  "Reward/Prize Scam",
                "risk_score":         "20",
                "risk_level":         "Low",
                "reporter_id":        "demo_user",
                "status":             "Pending Review",
                "assigned_to":        "",
                "evidence_reference": "DEMO DATA — fictional",
                "reviewer_notes":     "This is simulated demo data for demonstration purposes only.",
                "resolved_at":        "",
                "last_updated":       now,
                "content_hash":       "demo_hash_0003",
            },
        ]
        # Avoid writing duplicate demo rows
        existing_ids = {r.get("incident_id") for r in self._sim.read_all_rows()}
        count = 0
        for row in demo_rows:
            if row["incident_id"] not in existing_ids:
                self._sim.append_row(row)
                count += 1

        self._audit.log(actor, "DEMO_LOADED", "simulated_results.csv",
                        f"{count} demo records loaded.")
        return count

    def clear_demo_data(self, actor: str) -> None:
        """Remove all rows from simulated_results.csv."""
        self._sim.write_all_rows([])
        self._audit.log(actor, "DEMO_CLEARED", "simulated_results.csv",
                        "All simulated demo data cleared.")

    def get_simulated(self) -> List[dict]:
        """Return all simulated/demo rows (raw dicts)."""
        return self._sim.read_all_rows()

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _append_history(
        self,
        incident_id: str,
        changed_by:  str,
        old_status:  str,
        new_status:  str,
        note:        str,
    ) -> None:
        entry = StatusHistory(
            incident_id=incident_id,
            changed_by=changed_by,
            old_status=old_status,
            new_status=new_status,
            note=note,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )
        self._hist.append_row(HistoryStorage.to_row(entry))
