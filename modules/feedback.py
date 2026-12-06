"""
feedback.py — Usability feedback collection and summarisation.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Dict, List

from modules.models import FeedbackEntry
from modules.storage import FeedbackStorage


class FeedbackManager:
    """Collects and summarises user feedback on the PhishGuard system.

    Parameters
    ----------
    storage : FeedbackStorage instance.
    """

    def __init__(self, storage: FeedbackStorage) -> None:
        self._store = storage

    def submit(
        self,
        username:    str,
        ease_of_use: int,
        clarity:     int,
        usefulness:  int,
        comment:     str = "",
    ) -> FeedbackEntry:
        """Record a feedback submission.

        Parameters
        ----------
        username    : Who is submitting.
        ease_of_use : Rating 1–5.
        clarity     : Rating 1–5 (clarity of explanations).
        usefulness  : Rating 1–5 (usefulness of training).
        comment     : Optional free-text comment.
        """
        entry = FeedbackEntry(
            feedback_id=uuid.uuid4().hex,
            username=username,
            ease_of_use=ease_of_use,
            clarity=clarity,
            usefulness=usefulness,
            comment=comment,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )
        self._store.append_row(FeedbackStorage.to_row(entry))
        return entry

    def get_all(self) -> List[FeedbackEntry]:
        """Return all feedback entries."""
        return [FeedbackStorage.from_row(r) for r in self._store.read_all_rows()]

    def summary(self) -> Dict:
        """Return aggregate statistics over all feedback.

        Returns a dict with:
          count           : Number of responses.
          avg_ease        : Average ease-of-use rating.
          avg_clarity     : Average clarity rating.
          avg_usefulness  : Average usefulness rating.
          overall_avg     : Mean of the three averages.
          comments        : List of non-empty comment strings.
        """
        entries = self.get_all()
        if not entries:
            return {
                "count": 0,
                "avg_ease": 0.0,
                "avg_clarity": 0.0,
                "avg_usefulness": 0.0,
                "overall_avg": 0.0,
                "comments": [],
            }
        n = len(entries)
        avg_ease  = round(sum(e.ease_of_use for e in entries) / n, 2)
        avg_clar  = round(sum(e.clarity     for e in entries) / n, 2)
        avg_use   = round(sum(e.usefulness  for e in entries) / n, 2)
        overall   = round((avg_ease + avg_clar + avg_use) / 3, 2)
        comments  = [e.comment for e in entries if e.comment.strip()]
        return {
            "count":          n,
            "avg_ease":       avg_ease,
            "avg_clarity":    avg_clar,
            "avg_usefulness": avg_use,
            "overall_avg":    overall,
            "comments":       comments,
        }
