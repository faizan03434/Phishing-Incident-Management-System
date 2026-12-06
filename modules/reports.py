"""
reports.py — Analytics and report generation using Pandas.

ReportGenerator reads from IncidentStorage and QuizResultStorage,
runs all aggregations via Pandas DataFrames, and either displays
summaries in the terminal or exports timestamped CSV files to reports/.

Dataset separation
------------------
Real incidents   → incidents.csv      (always labelled)
Simulated data   → simulated_results.csv (always labelled)
Quiz results     → quiz_results.csv   (always labelled)

The two incident datasets are NEVER mixed in a single report table.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from typing import List, Optional

try:
    import pandas as pd
    HAS_PANDAS = True
except ImportError:
    HAS_PANDAS = False

try:
    from tabulate import tabulate
    HAS_TABULATE = True
except ImportError:
    HAS_TABULATE = False

from modules.storage import IncidentStorage, SimulatedStorage, QuizResultStorage, FeedbackStorage
from modules.audit import AuditLogger


def _tabulate(data, headers="keys", fmt="simple"):
    """Wrapper: use tabulate if available, else print basic table."""
    if HAS_TABULATE and HAS_PANDAS and isinstance(data, pd.DataFrame):
        return tabulate(data, headers=headers, tablefmt=fmt, showindex=False)
    # Fallback
    if HAS_PANDAS and isinstance(data, pd.DataFrame):
        return data.to_string(index=False)
    return str(data)


class ReportGenerator:
    """Generates analytics reports and exports for PhishGuard.

    Parameters
    ----------
    inc_storage  : IncidentStorage (real incidents).
    sim_storage  : SimulatedStorage (demo/simulated data).
    quiz_storage : QuizResultStorage.
    fb_storage   : FeedbackStorage.
    audit        : AuditLogger for recording export actions.
    reports_dir  : Directory for exported CSV files.
    """

    def __init__(
        self,
        inc_storage:  IncidentStorage,
        sim_storage:  SimulatedStorage,
        quiz_storage: QuizResultStorage,
        fb_storage:   FeedbackStorage,
        audit:        AuditLogger,
        reports_dir:  str,
    ) -> None:
        self._inc      = inc_storage
        self._sim      = sim_storage
        self._quiz     = quiz_storage
        self._fb       = fb_storage
        self._audit    = audit
        self._rpt_dir  = reports_dir
        os.makedirs(reports_dir, exist_ok=True)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _load_real_df(self) -> Optional["pd.DataFrame"]:
        """Load real incidents into a Pandas DataFrame."""
        if not HAS_PANDAS:
            return None
        rows = self._inc.read_all_rows()
        if not rows:
            return pd.DataFrame()
        df = pd.DataFrame(rows)
        for col in ["risk_score"]:
            if col in df.columns:
                df[col] = pd.to_numeric(df[col], errors="coerce")
        return df

    def _load_sim_df(self) -> Optional["pd.DataFrame"]:
        """Load simulated incidents into a Pandas DataFrame."""
        if not HAS_PANDAS:
            return None
        rows = self._sim.read_all_rows()
        if not rows:
            return pd.DataFrame()
        df = pd.DataFrame(rows)
        for col in ["risk_score"]:
            if col in df.columns:
                df[col] = pd.to_numeric(df[col], errors="coerce")
        return df

    def _load_quiz_df(self) -> Optional["pd.DataFrame"]:
        """Load quiz results into a Pandas DataFrame."""
        if not HAS_PANDAS:
            return None
        rows = self._quiz.read_all_rows()
        if not rows:
            return pd.DataFrame()
        df = pd.DataFrame(rows)
        for col in ["score", "total", "percentage"]:
            if col in df.columns:
                df[col] = pd.to_numeric(df[col], errors="coerce")
        return df

    # ------------------------------------------------------------------
    # Analytics dashboard
    # ------------------------------------------------------------------

    def analytics_summary(self) -> str:
        """Return a formatted analytics dashboard string.

        Data source: Real Incidents (incidents.csv).
        """
        rows  = self._inc.read_all_rows()
        lines = [
            "  DATA SOURCE: Real Incidents (incidents.csv)",
            "─" * 60,
        ]
        if not rows:
            lines.append("  No real incidents recorded yet.")
            return "\n".join(lines)

        total    = len(rows)
        high_rc  = sum(1 for r in rows if r.get("risk_level") in ("High", "Critical"))
        critical = sum(1 for r in rows if r.get("risk_level") == "Critical")
        confirmed= sum(1 for r in rows if r.get("status") == "Confirmed Phishing")
        benign   = sum(1 for r in rows if r.get("status") == "Benign / False Positive")
        pending  = sum(1 for r in rows if r.get("status") == "Pending Review")

        lines += [
            f"  Total incidents      : {total}",
            f"  High-risk (High+Crit): {high_rc}",
            f"  Critical-risk        : {critical}",
            f"  Confirmed phishing   : {confirmed}",
            f"  Benign/false pos.    : {benign}",
            f"  Pending review       : {pending}",
            "",
        ]

        # By submission type
        type_counts: dict = {}
        for r in rows:
            t = r.get("submission_type", "unknown")
            type_counts[t] = type_counts.get(t, 0) + 1
        lines.append("  By submission type:")
        for t, c in sorted(type_counts.items(), key=lambda x: -x[1]):
            lines.append(f"    {t:<10}: {c}")
        lines.append("")

        # Risk-level distribution
        level_counts: dict = {}
        for r in rows:
            lv = r.get("risk_level", "Unknown")
            level_counts[lv] = level_counts.get(lv, 0) + 1
        lines.append("  Risk-level distribution:")
        for lv, c in sorted(level_counts.items(), key=lambda x: -x[1]):
            lines.append(f"    {lv:<12}: {c}")
        lines.append("")

        # Phishing category distribution
        cat_counts: dict = {}
        for r in rows:
            cat = r.get("phishing_category", "Unknown")
            cat_counts[cat] = cat_counts.get(cat, 0) + 1
        lines.append("  Phishing category distribution:")
        for cat, c in sorted(cat_counts.items(), key=lambda x: -x[1]):
            lines.append(f"    {cat:<35}: {c}")
        lines.append("")

        # Most frequent indicators
        lines.append("  Most frequent indicators (top 5):")
        freq: dict = {}
        for row in rows:
            try:
                inds = json.loads(row.get("indicators_json", "[]"))
                for ind in inds:
                    name = ind.get("name", "")
                    freq[name] = freq.get(name, 0) + 1
            except (json.JSONDecodeError, TypeError):
                pass
        for name, count in sorted(freq.items(), key=lambda x: -x[1])[:5]:
            lines.append(f"    {name:<45}: {count}")
        lines.append("")

        # Resolution time — pure Python, no pandas datetime
        from datetime import datetime as _dt
        hours_list = []
        for r in rows:
            sub_str = r.get("submitted_at", "")
            res_str = r.get("resolved_at",  "")
            if sub_str and res_str:
                try:
                    # Remove trailing Z or +00:00 for fromisoformat compat
                    sub_str = sub_str.rstrip("Z").split("+")[0]
                    res_str = res_str.rstrip("Z").split("+")[0]
                    sub_dt  = _dt.fromisoformat(sub_str)
                    res_dt  = _dt.fromisoformat(res_str)
                    delta_h = (res_dt - sub_dt).total_seconds() / 3600
                    hours_list.append(delta_h)
                except (ValueError, TypeError):
                    pass
        if hours_list:
            avg_h    = sum(hours_list) / len(hours_list)
            sorted_h = sorted(hours_list)
            n        = len(sorted_h)
            median_h = (sorted_h[n // 2] if n % 2 == 1
                        else (sorted_h[n // 2 - 1] + sorted_h[n // 2]) / 2)
            lines.append("  Resolution time (hours):")
            lines.append(f"    Average : {avg_h:.1f}")
            lines.append(f"    Median  : {median_h:.1f}")
            lines.append("")

        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Quiz performance report
    # ------------------------------------------------------------------

    def quiz_performance_report(self) -> str:
        """Return a quiz performance report string.

        Data source: Quiz Results (quiz_results.csv).
        """
        df = self._load_quiz_df()
        lines = [
            "  DATA SOURCE: Quiz Results (quiz_results.csv)",
            "─" * 60,
        ]
        if df is None or df.empty:
            lines.append("  No quiz results recorded yet.")
            return "\n".join(lines)

        lines.append(f"  Total attempts    : {len(df)}")
        if "attempt_type" in df.columns:
            at_counts = df["attempt_type"].value_counts()
            for t, c in at_counts.items():
                lines.append(f"    {t:<12}: {c}")

        if "percentage" in df.columns:
            lines.append(f"  Avg percentage    : {df['percentage'].mean():.1f}%")
            lines.append(f"  Median percentage : {df['percentage'].median():.1f}%")

        # Pre/post comparison across all users
        if "attempt_type" in df.columns and "percentage" in df.columns:
            pre_df  = df[df["attempt_type"] == "pre"]
            post_df = df[df["attempt_type"] == "post"]
            if not pre_df.empty and not post_df.empty:
                lines.append(
                    f"  Avg pre-test  : {pre_df['percentage'].mean():.1f}%"
                )
                lines.append(
                    f"  Avg post-test : {post_df['percentage'].mean():.1f}%"
                )
                # Count improved users
                pre_map  = pre_df.groupby("username")["percentage"].mean()
                post_map = post_df.groupby("username")["percentage"].mean()
                common   = pre_map.index.intersection(post_map.index)
                improved = sum(1 for u in common if post_map[u] > pre_map[u])
                lines.append(
                    f"  Users who improved (pre→post): {improved}/{len(common)}"
                )

        # Category-wise weakness
        lines.append("")
        lines.append("  Category-wise accuracy (all users, all attempts):")
        from modules.awareness import CATEGORIES
        cat_correct = {c: 0 for c in CATEGORIES}
        cat_total   = {c: 0 for c in CATEGORIES}
        for row in self._quiz.read_all_rows():
            try:
                cat_data = json.loads(row.get("scores_by_category", "{}"))
                for cat, counts in cat_data.items():
                    if isinstance(counts, list) and len(counts) == 2:
                        cat_correct[cat] = cat_correct.get(cat, 0) + int(counts[0])
                        cat_total[cat]   = cat_total.get(cat, 0)   + int(counts[1])
            except (json.JSONDecodeError, TypeError):
                pass
        for cat in CATEGORIES:
            if cat_total.get(cat, 0) > 0:
                acc = round((cat_correct[cat] / cat_total[cat]) * 100, 1)
                lines.append(f"    {cat:<12}: {acc}%  ({cat_correct[cat]}/{cat_total[cat]})")
            else:
                lines.append(f"    {cat:<12}: no data")

        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Feedback summary
    # ------------------------------------------------------------------

    def feedback_report(self) -> str:
        """Return a usability feedback summary.

        Data source: feedback.csv.
        """
        from modules.feedback import FeedbackManager
        fm    = FeedbackManager(self._fb)
        summ  = fm.summary()
        lines = [
            "  DATA SOURCE: Feedback (feedback.csv)",
            "─" * 60,
            f"  Responses        : {summ['count']}",
            f"  Avg ease-of-use  : {summ['avg_ease']}/5",
            f"  Avg clarity      : {summ['avg_clarity']}/5",
            f"  Avg usefulness   : {summ['avg_usefulness']}/5",
            f"  Overall average  : {summ['overall_avg']}/5",
        ]
        if summ["comments"]:
            lines.append("")
            lines.append("  User comments:")
            for c in summ["comments"][:10]:
                lines.append(f"    • {c}")
        return "\n".join(lines)

    # ------------------------------------------------------------------
    # CSV exports
    # ------------------------------------------------------------------

    def _export_path(self, name: str) -> str:
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        return os.path.join(self._rpt_dir, f"{name}_{ts}.csv")

    def export_incidents(self, actor: str) -> str:
        """Export real incidents to a timestamped CSV.  Admin only."""
        if not HAS_PANDAS:
            return "Pandas not available — export skipped."
        df = self._load_real_df()
        if df is None or df.empty:
            return "No real incidents to export."
        # Redact reporter_id before export
        if "reporter_id" in df.columns:
            df["reporter_id"] = df["reporter_id"].apply(
                lambda u: hashlib.sha256(u.encode()).hexdigest()[:12]
            )
        # Drop raw indicators JSON from public export
        if "indicators_json" in df.columns:
            df = df.drop(columns=["indicators_json"])
        path = self._export_path("incidents")
        df.to_csv(path, index=False, encoding="utf-8")
        self._audit.log(actor, "EXPORT", "incidents.csv", f"Exported to {path}")
        return path

    def export_quiz_results(self, actor: str) -> str:
        """Export quiz results to a timestamped CSV."""
        if not HAS_PANDAS:
            return "Pandas not available — export skipped."
        df = self._load_quiz_df()
        if df is None or df.empty:
            return "No quiz results to export."
        path = self._export_path("quiz_results")
        df.to_csv(path, index=False, encoding="utf-8")
        self._audit.log(actor, "EXPORT", "quiz_results.csv", f"Exported to {path}")
        return path

    def export_research_dataset(self, actor: str) -> str:
        """Export an anonymised research dataset (no usernames, no raw content).

        Hashes reporter IDs, removes raw content preview,
        labels source clearly.  Mixes NO simulated data.
        """
        if not HAS_PANDAS:
            return "Pandas not available — export skipped."
        df = self._load_real_df()
        if df is None or df.empty:
            return "No real incidents to export."

        research_cols = [
            "incident_id", "submission_type", "submitted_at",
            "phishing_category", "risk_score", "risk_level",
            "status", "resolved_at",
        ]
        existing = [c for c in research_cols if c in df.columns]
        out = df[existing].copy()
        out.insert(0, "data_source", "Real Incidents — anonymised")
        path = self._export_path("research_dataset_anonymised")
        out.to_csv(path, index=False, encoding="utf-8")
        self._audit.log(actor, "EXPORT_RESEARCH", "incidents.csv",
                        f"Anonymised dataset exported to {path}")
        return path

    def export_full_report(self, actor: str) -> str:
        """Export a combined management report (incidents + quiz summary)."""
        if not HAS_PANDAS:
            return "Pandas not available — export skipped."
        inc_df  = self._load_real_df()
        quiz_df = self._load_quiz_df()
        path    = self._export_path("management_report")

        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write("DATA SOURCE: Real Incidents (incidents.csv)\n")
            if inc_df is not None and not inc_df.empty:
                cols = ["incident_id", "submission_type", "risk_level",
                        "risk_score", "status", "phishing_category"]
                existing = [c for c in cols if c in inc_df.columns]
                inc_df[existing].to_csv(fh, index=False)
            fh.write("\nDATA SOURCE: Quiz Results (quiz_results.csv)\n")
            if quiz_df is not None and not quiz_df.empty:
                cols = ["username", "attempt_type", "score", "total",
                        "percentage", "performance_level", "timestamp"]
                existing = [c for c in cols if c in quiz_df.columns]
                quiz_df[existing].to_csv(fh, index=False)

        self._audit.log(actor, "EXPORT_FULL", "management_report",
                        f"Full report exported to {path}")
        return path
