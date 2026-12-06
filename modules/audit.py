"""
audit.py — Append-only audit logger for admin actions.

Every admin action (status changes, notes, assignments, user management,
exports) is recorded with actor, action code, target identifier, a
human-readable detail string and a UTC timestamp.

The log file is append-only: AuditLogger never overwrites or deletes
existing entries.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import List

from modules.models import AuditEntry
from modules.storage import AuditStorage


class AuditLogger:
    """Records admin actions to audit_log.csv.

    Parameters
    ----------
    storage : AuditStorage instance (injected via composition).
    """

    def __init__(self, storage: AuditStorage) -> None:
        self._store = storage

    def log(self, actor: str, action: str, target: str, detail: str) -> None:
        """Append one audit entry.

        Parameters
        ----------
        actor  : Username of the person performing the action.
        action : Short action code (e.g. 'STATUS_CHANGE', 'NOTE_ADDED').
        target : Target identifier (incident ID, username, …).
        detail : Human-readable description of what was done.
        """
        entry = AuditEntry(
            entry_id=uuid.uuid4().hex,
            actor=actor,
            action=action,
            target=target,
            detail=detail,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )
        self._store.append_row(AuditStorage.to_row(entry))

    def get_all(self) -> List[dict]:
        """Return all audit-log rows as plain dicts (most recent last)."""
        return self._store.read_all_rows()

    def get_by_actor(self, actor: str) -> List[dict]:
        """Return audit entries where actor == *actor*."""
        return [r for r in self._store.read_all_rows()
                if r.get("actor", "").lower() == actor.lower()]

    def get_by_target(self, target: str) -> List[dict]:
        """Return audit entries for a given target (e.g. incident ID)."""
        return [r for r in self._store.read_all_rows()
                if r.get("target", "") == target]
