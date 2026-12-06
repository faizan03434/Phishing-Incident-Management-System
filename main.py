"""
main.py — PhishGuard application entry point.

PhishGuardApp owns all service instances (composition pattern) and drives
the menu-driven console interface.  No business logic lives here — all
decisions are delegated to the appropriate service class.

Run with:
    python main.py
"""

from __future__ import annotations

import getpass
import json
import os
import sys

# ---------------------------------------------------------------------------
# Ensure the project root is on sys.path so "from modules import ..." works
# whether the user launches from inside or outside the PhishGuard directory.
# ---------------------------------------------------------------------------
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

# ---------------------------------------------------------------------------
# Third-party optional imports
# ---------------------------------------------------------------------------
try:
    from colorama import Fore, Back, Style, init as _cinit
    _cinit(autoreset=True)
    C = True
except ImportError:
    class _Stub:                          # type: ignore[no-redef]
        def __getattr__(self, _): return ""
    Fore = Back = Style = _Stub()
    C = False

try:
    from tabulate import tabulate as _tabulate
    def _tab(rows, headers, fmt="simple"):
        return _tabulate(rows, headers=headers, tablefmt=fmt)
except ImportError:
    def _tab(rows, headers, fmt=None):    # type: ignore[misc]
        hdr = "  ".join(str(h) for h in headers)
        sep = "  ".join("-" * len(str(h)) for h in headers)
        lines = [hdr, sep]
        for r in rows:
            lines.append("  ".join(str(v) for v in r))
        return "\n".join(lines)

# ---------------------------------------------------------------------------
# Internal imports
# ---------------------------------------------------------------------------
from modules.auth             import AuthService
from modules.risk_engine      import RiskAssessmentEngine
from modules.inspector        import PhishingInspector
from modules.incident_manager import IncidentManager, VALID_STATUSES
from modules.awareness        import AwarenessQuiz, QUESTIONS, CATEGORIES
from modules.training         import TrainingModule
from modules.feedback         import FeedbackManager
from modules.reports          import ReportGenerator
from modules.audit            import AuditLogger
from modules.storage          import (
    UserStorage, IncidentStorage, HistoryStorage,
    QuizResultStorage, SimulatedStorage, AuditStorage, FeedbackStorage,
)
from modules.validators       import (
    validate_username, validate_password, validate_url,
    require_non_empty, validate_rating,
)

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
_DATA_DIR    = os.path.join(_HERE, "data")
_REPORTS_DIR = os.path.join(_HERE, "reports")
_CONFIG_PATH = os.path.join(_HERE, "config.json")


# ===========================================================================
# UI helpers
# ===========================================================================

def _c(colour_attr: str, text: str) -> str:
    return getattr(Fore, colour_attr, "") + text + Style.RESET_ALL


def _header(title: str) -> None:
    width = 62
    print()
    print(_c("CYAN", "╔" + "═" * width + "╗"))
    pad = (width - len(title)) // 2
    print(_c("CYAN", "║") + " " * pad + _c("YELLOW", title) + " " * (width - pad - len(title)) + _c("CYAN", "║"))
    print(_c("CYAN", "╚" + "═" * width + "╝"))


def _subheader(text: str) -> None:
    print(_c("CYAN", "  ── " + text + " " + "─" * max(0, 50 - len(text))))


def _ok(msg: str) -> None:
    print(_c("GREEN", "  ✓  ") + msg)


def _err(msg: str) -> None:
    print(_c("RED", "  ✗  ") + msg)


def _info(msg: str) -> None:
    print(_c("CYAN", "  ℹ  ") + msg)


def _warn(msg: str) -> None:
    print(_c("YELLOW", "  ⚠  ") + msg)


def _prompt(msg: str) -> str:
    """Safe input() that handles EOF (Ctrl-D/Z) gracefully."""
    try:
        return input(_c("WHITE", "  › ") + msg + " ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return ""


def _prompt_secret(msg: str) -> str:
    """Password prompt via getpass (never echoes)."""
    try:
        return getpass.getpass("  › " + msg + " ")
    except (EOFError, KeyboardInterrupt):
        return ""


def _menu(options: list[str]) -> str:
    """Display a numbered menu and return the validated choice string."""
    for i, opt in enumerate(options, 1):
        print(f"  {_c('CYAN', str(i) + '.')}  {opt}")
    print()
    while True:
        raw = _prompt(f"Choose [1–{len(options)}]:")
        if raw.isdigit() and 1 <= int(raw) <= len(options):
            return raw
        _err(f"Please enter a number between 1 and {len(options)}.")


def _pause() -> None:
    _prompt("Press Enter to continue…")


def _risk_colour(level: str) -> str:
    colors = {
        "Critical": "RED",
        "High":     "MAGENTA",
        "Moderate": "YELLOW",
        "Low":      "GREEN",
    }
    return _c(colors.get(level, "WHITE"), level)


def _status_colour(status: str) -> str:
    colors = {
        "Confirmed Phishing":     "RED",
        "Benign / False Positive":"GREEN",
        "Resolved":               "GREEN",
        "Pending Review":         "YELLOW",
        "Under Investigation":    "CYAN",
        "Inconclusive":           "WHITE",
    }
    return _c(colors.get(status, "WHITE"), status)


# ===========================================================================
# PhishGuardApp
# ===========================================================================

class PhishGuardApp:
    """Top-level application shell.

    Owns all service instances (composition) and routes menu choices
    to the appropriate service method.  Every user-facing method is
    prefixed _do_ to distinguish UI handlers from helpers.
    """

    def __init__(self) -> None:
        """Initialise all service instances."""
        os.makedirs(_DATA_DIR,    exist_ok=True)
        os.makedirs(_REPORTS_DIR, exist_ok=True)

        # Storage layer
        self._user_store  = UserStorage(_DATA_DIR)
        self._inc_store   = IncidentStorage(_DATA_DIR)
        self._hist_store  = HistoryStorage(_DATA_DIR)
        self._quiz_store  = QuizResultStorage(_DATA_DIR)
        self._sim_store   = SimulatedStorage(_DATA_DIR)
        self._audit_store = AuditStorage(_DATA_DIR)
        self._fb_store    = FeedbackStorage(_DATA_DIR)

        # Services
        with open(_CONFIG_PATH, "r", encoding="utf-8") as fh:
            _cfg = json.load(fh)

        self._audit    = AuditLogger(self._audit_store)
        self._auth     = AuthService(self._user_store, _cfg)
        self._engine   = RiskAssessmentEngine(_CONFIG_PATH)
        self._inspector= PhishingInspector(self._engine)
        self._inc_mgr  = IncidentManager(
            self._inc_store, self._hist_store,
            self._sim_store, self._audit
        )
        self._quiz_svc = AwarenessQuiz(self._quiz_store)
        self._training = TrainingModule(self._quiz_svc)
        self._fb_mgr   = FeedbackManager(self._fb_store)
        self._reports  = ReportGenerator(
            self._inc_store, self._sim_store, self._quiz_store,
            self._fb_store, self._audit, _REPORTS_DIR
        )

        # In-memory last inspection result (for submit-incident shortcut)
        self._last_result = None

    # ------------------------------------------------------------------
    # Entry point
    # ------------------------------------------------------------------

    def run(self) -> None:
        """Start the application."""
        self._print_banner()
        self._first_run_setup()
        self._main_loop()

    # ------------------------------------------------------------------
    # Banner
    # ------------------------------------------------------------------

    def _print_banner(self) -> None:
        print()
        print(_c("CYAN",
            "  ╔══════════════════════════════════════════════════════╗\n"
            "  ║   PhishGuard  —  Phishing Intelligence Framework     ║\n"
            "  ║   University OOP Project  |  Offline  |  v2.0        ║\n"
            "  ╚══════════════════════════════════════════════════════╝"
        ))
        print()
        _warn("This tool performs static analysis only.  It does NOT open URLs,")
        _warn("download files, or contact external services.")
        _warn("Never enter real passwords, OTPs or banking credentials here.")
        print()

    # ------------------------------------------------------------------
    # First-run admin setup
    # ------------------------------------------------------------------

    def _first_run_setup(self) -> None:
        """Prompt for admin creation if no admin account exists."""
        if self._auth.has_any_admin():
            return
        _header("FIRST-RUN SETUP")
        _info("No administrator account found.  Please create one now.")
        print()
        while True:
            username = _prompt("Admin username:")
            ok, msg  = validate_username(username)
            if not ok:
                _err(msg); continue
            if self._auth.get_user_public(username):
                _err("Username already taken."); continue
            break
        while True:
            password = _prompt_secret("Admin password (will not echo):")
            if not password:
                _err("Password cannot be empty."); continue
            confirm  = _prompt_secret("Confirm password:")
            if password != confirm:
                _err("Passwords do not match."); continue
            # Validate without echoing the password
            # Pass a dummy cfg to validate policy
            ok, msg = validate_password(password, min_length=8)
            if not ok:
                _err(msg); continue
            break
        ok, msg = self._auth.create_admin(username, password)
        if ok:
            _ok(f"Admin account '{username}' created.  Please log in.")
        else:
            _err(f"Setup failed: {msg}")
        print()

    # ------------------------------------------------------------------
    # Main loop
    # ------------------------------------------------------------------

    def _main_loop(self) -> None:
        while True:
            _header("MAIN MENU")
            choice = _menu(["Register", "Login", "Exit"])
            if choice == "1":
                self._do_register()
            elif choice == "2":
                self._do_login()
            elif choice == "3":
                _info("Goodbye.  Stay vigilant!")
                sys.exit(0)

    # ------------------------------------------------------------------
    # Register
    # ------------------------------------------------------------------

    def _do_register(self) -> None:
        _header("REGISTER")
        username = _prompt("Choose a username:")
        password = _prompt_secret("Choose a password (will not echo):")
        confirm  = _prompt_secret("Confirm password:")
        if password != confirm:
            _err("Passwords do not match."); _pause(); return
        ok, msg = self._auth.register(username, password)
        if ok:
            _ok(f"Account '{username}' created.  You may now log in.")
        else:
            _err(msg)
        _pause()

    # ------------------------------------------------------------------
    # Login
    # ------------------------------------------------------------------

    def _do_login(self) -> None:
        _header("LOGIN")
        username = _prompt("Username:")
        password = _prompt_secret("Password (will not echo):")
        ok, msg  = self._auth.login(username, password)
        if not ok:
            _err(msg); _pause(); return
        _ok(f"Welcome, {self._auth.current_user.username}!")
        print()
        if self._auth.current_user.is_admin():
            self._admin_dashboard()
        else:
            self._user_dashboard()
        self._auth.logout()
        _info("Logged out.")

    # ==================================================================
    # USER DASHBOARD
    # ==================================================================

    def _user_dashboard(self) -> None:
        while True:
            _header(f"USER DASHBOARD  [{self._auth.current_user.username}]")
            opts = [
                "Inspect URL",
                "Inspect Email",
                "Inspect SMS",
                "Submit incident report",
                "View my reported incidents",
                "Take awareness quiz",
                "View my quiz results & susceptibility profile",
                "Awareness training & recommendations",
                "Submit usability feedback",
                "Logout",
            ]
            choice = _menu(opts)
            if   choice == "1":  self._do_inspect_url()
            elif choice == "2":  self._do_inspect_email()
            elif choice == "3":  self._do_inspect_sms()
            elif choice == "4":  self._do_submit_incident()
            elif choice == "5":  self._do_view_my_incidents()
            elif choice == "6":  self._do_take_quiz()
            elif choice == "7":  self._do_my_quiz_results()
            elif choice == "8":  self._do_training()
            elif choice == "9":  self._do_feedback()
            elif choice == "10": break

    # ------------------------------------------------------------------
    # Inspect URL
    # ------------------------------------------------------------------

    def _do_inspect_url(self) -> None:
        _header("INSPECT URL")
        _warn("Paste the URL below.  It will NOT be opened or fetched.")
        url = _prompt("URL to inspect:")
        if not url:
            _err("No URL provided."); _pause(); return
        ok, msg = validate_url(url)
        if not ok:
            _warn(f"URL format note: {msg}  (continuing anyway…)")
        result = self._inspector.inspect_url(url)
        self._last_result = result
        self._display_inspection_result(result)
        _pause()

    # ------------------------------------------------------------------
    # Inspect Email
    # ------------------------------------------------------------------

    def _do_inspect_email(self) -> None:
        _header("INSPECT EMAIL")
        _warn("Enter email details below.  Content stays local — not sent anywhere.")
        subject  = _prompt("Subject line (optional):")
        sender_a = _prompt("Sender address  e.g. user@example.com (optional):")
        sender_d = _prompt("Sender display name (optional):")
        print(_c("CYAN", "  Paste email body — type END on its own line to finish:"))
        body_lines = []
        try:
            while True:
                line = input("    ")
                if line.strip().upper() == "END":
                    break
                body_lines.append(line)
        except (EOFError, KeyboardInterrupt):
            pass
        body = "\n".join(body_lines)

        att_raw = _prompt("Attachment filenames (comma-separated, leave blank if none):")
        attachments = [a.strip() for a in att_raw.split(",") if a.strip()]

        result = self._inspector.inspect_email(
            body=body,
            subject=subject,
            sender_address=sender_a,
            sender_display=sender_d,
            attachment_names=attachments,
        )
        self._last_result = result
        self._display_inspection_result(result)
        _pause()

    # ------------------------------------------------------------------
    # Inspect SMS
    # ------------------------------------------------------------------

    def _do_inspect_sms(self) -> None:
        _header("INSPECT SMS")
        _warn("Paste the SMS text below.  It will NOT be sent anywhere.")
        print(_c("CYAN", "  Paste SMS — type END on its own line to finish:"))
        lines = []
        try:
            while True:
                line = input("    ")
                if line.strip().upper() == "END":
                    break
                lines.append(line)
        except (EOFError, KeyboardInterrupt):
            pass
        text = "\n".join(lines)
        if not text.strip():
            _err("No text provided."); _pause(); return
        result = self._inspector.inspect_sms(text)
        self._last_result = result
        self._display_inspection_result(result)
        _pause()

    # ------------------------------------------------------------------
    # Display inspection result
    # ------------------------------------------------------------------

    def _display_inspection_result(self, result) -> None:
        """Pretty-print an InspectionResult."""
        _subheader("INSPECTION REPORT")
        print(f"  Type       : {result.submission_type.upper()}")
        print(f"  Preview    : {result.content_preview}")
        print()
        # 1. Detected indicators
        _subheader("1. Detected Indicators")
        if result.indicators:
            rows = []
            for idx, ind in enumerate(result.indicators, 1):
                rows.append([
                    idx,
                    ind.group,
                    ind.name[:40],
                    f"{ind.severity:.2f}",
                    f"+{ind.contribution:.1f}",
                ])
            print(_tab(rows, ["#", "Group", "Indicator", "Severity", "Score"]))
        else:
            _info("No indicators detected.")
        print()
        # 2. Risk assessment
        _subheader("2. Risk Assessment")
        print(f"  Risk Score : {_c('YELLOW', str(result.risk_score))}/100")
        print(f"  Risk Level : {_risk_colour(result.risk_level)}")
        print()
        # 3. Final classification
        _subheader("3. Classification")
        print(f"  Category   : {_c('CYAN', result.phishing_category)}")
        print(f"  (Heuristic guess — clearly not a guaranteed verdict)")
        print()
        # 4. Recommendation
        _subheader("4. Recommendation")
        print(result.recommendation)
        # 5. Limitations / uncertainty
        _subheader("5. Limitations & Uncertainty")
        for flag in result.uncertainty_flags:
            _warn(flag)
        _warn("This is a heuristic score, NOT a calibrated probability or guaranteed result.")

    # ------------------------------------------------------------------
    # Submit incident
    # ------------------------------------------------------------------

    def _do_submit_incident(self) -> None:
        _header("SUBMIT INCIDENT REPORT")
        if self._last_result is None:
            _info("No recent inspection in this session.")
            choice = _menu(["Inspect URL and submit",
                             "Inspect Email and submit",
                             "Inspect SMS and submit",
                             "Back"])
            if choice == "1":
                self._do_inspect_url()
            elif choice == "2":
                self._do_inspect_email()
            elif choice == "3":
                self._do_inspect_sms()
            elif choice == "4":
                return
            if self._last_result is None:
                return

        result = self._last_result
        self._display_inspection_result(result)
        print()
        confirm = _prompt("Submit this as an incident report? [y/N]:")
        if confirm.lower() not in ("y", "yes"):
            _info("Submission cancelled."); _pause(); return

        incident, dup_id = self._inc_mgr.create_incident(
            result, self._auth.current_user.username
        )
        _ok(f"Incident created: {incident.incident_id}")
        print(f"  Risk level : {_risk_colour(incident.risk_level)}")
        if dup_id:
            _warn(f"Possible duplicate of {dup_id} — review both before confirming.")
        self._last_result = None
        _pause()

    # ------------------------------------------------------------------
    # View my incidents
    # ------------------------------------------------------------------

    def _do_view_my_incidents(self) -> None:
        _header("MY REPORTED INCIDENTS")
        username  = self._auth.current_user.username
        incidents = self._inc_mgr.get_by_reporter(username)
        if not incidents:
            _info("You have not submitted any incidents yet.")
            _pause(); return
        rows = [
            [inc.incident_id,
             inc.submission_type,
             _risk_colour(inc.risk_level),
             inc.risk_score,
             inc.phishing_category[:25],
             _status_colour(inc.status),
             inc.submitted_at[:10]]
            for inc in incidents
        ]
        print(_tab(rows, ["ID", "Type", "Level", "Score", "Category", "Status", "Date"]))
        _pause()

    # ------------------------------------------------------------------
    # Take quiz
    # ------------------------------------------------------------------

    def _do_take_quiz(self) -> None:
        _header("AWARENESS QUIZ")
        opts = [
            "Pre-test  (full bank, 20 questions)",
            "Post-test (full bank, 20 questions)",
            "Targeted  (questions from one category)",
            "Back",
        ]
        choice = _menu(opts)
        if choice == "4":
            return

        attempt_map = {"1": "pre", "2": "post", "3": "targeted"}
        attempt_type = attempt_map[choice]
        category = None

        if attempt_type == "targeted":
            _info("Choose a category:")
            cat_choice = _menu(CATEGORIES + ["Back"])
            if cat_choice == str(len(CATEGORIES) + 1):
                return
            category = CATEGORIES[int(cat_choice) - 1]
            _info(f"Targeted quiz: {category}")

        questions = self._quiz_svc.get_questions_for(attempt_type, category)
        if not questions:
            _err("No questions available for that selection."); _pause(); return

        _subheader(f"Quiz — {attempt_type.upper()}"
                   + (f" — {category}" if category else ""))
        print(f"  {len(questions)} questions.  Type the option letter (A/B/C/D) for each.\n")

        answers = {}
        for idx, q in enumerate(questions, 1):
            print(f"\n  Q{idx}/{len(questions)} [{q['category']}]")
            print(f"  {q['text']}\n")
            for opt in q["options"]:
                print(f"    {opt}")
            while True:
                raw = _prompt("Your answer (A/B/C/D):").upper()
                if raw in ("A", "B", "C", "D"):
                    break
                _err("Enter A, B, C or D.")
            answers[q["id"]] = raw
            correct = q["answer"].upper()
            if raw == correct:
                _ok("Correct!")
            else:
                _warn(f"Incorrect — the correct answer is {correct}.")
            print(f"  Explanation: {q['explanation']}")

        qr = self._quiz_svc.score_attempt(
            self._auth.current_user.username, attempt_type, answers, category
        )
        print()
        _subheader("RESULT")
        print(f"  Score     : {qr.score}/{qr.total}  ({qr.percentage:.1f}%)")
        print(f"  Level     : {_c('CYAN', qr.performance_level)}")
        _pause()

    # ------------------------------------------------------------------
    # View quiz results & susceptibility profile
    # ------------------------------------------------------------------

    def _do_my_quiz_results(self) -> None:
        _header("MY QUIZ RESULTS")
        username = self._auth.current_user.username
        results  = self._quiz_svc.get_results_for_user(username)
        if not results:
            _info("No quiz attempts yet."); _pause(); return
        rows = [[r.attempt_type, r.score, r.total,
                 f"{r.percentage:.1f}%", r.performance_level, r.timestamp[:10]]
                for r in results]
        print(_tab(rows, ["Type", "Score", "Total", "%", "Level", "Date"]))
        print()
        _subheader("Pre → Post Comparison")
        comp = self._quiz_svc.pre_post_comparison(username)
        if "error" in comp:
            _info(comp["error"])
        else:
            pre  = comp.get("pre_score")
            post = comp.get("post_score")
            note = comp.get("note", "")
            print(f"  Pre-test  : {pre}%  ({comp.get('pre_level', '')})")
            print(f"  Post-test : {post}%  ({comp.get('post_level', '')})")
            if comp.get("improvement") is not None:
                imp = comp["improvement"]
                col = "GREEN" if imp >= 0 else "RED"
                print(f"  {_c(col, note)}")
        print()
        _subheader("Susceptibility Profile")
        profile = self._quiz_svc.susceptibility_profile(username)
        if "error" in profile:
            _info(profile["error"])
        else:
            print(f"  Overall level    : {_c('CYAN', profile['overall_level'])}  ({profile['overall_pct']}%)")
            print(f"  Weakest category : {_c('YELLOW', profile['weakest_category'])}")
            print()
            print("  Accuracy per category:")
            for cat in CATEGORIES:
                acc = profile["category_accuracy"].get(cat)
                acc_str = f"{acc}%" if acc is not None else "not attempted"
                marker  = " ◄ weakest" if cat == profile["weakest_category"] else ""
                print(f"    {cat:<12}: {acc_str}{marker}")
        _pause()

    # ------------------------------------------------------------------
    # Training
    # ------------------------------------------------------------------

    def _do_training(self) -> None:
        _header("AWARENESS TRAINING")
        username = self._auth.current_user.username
        print()
        _subheader("Personalised Recommendation")
        print(self._training.get_recommendation(username))
        print()
        opts  = CATEGORIES + ["View all lessons", "Back"]
        _info("Which lesson would you like to read?")
        choice = _menu(opts)
        if choice == str(len(opts)):
            return
        if choice == str(len(CATEGORIES) + 1):
            for cat in CATEGORIES:
                content = self._training.get_lesson(cat)
                if content:
                    print(content)
                _pause()
            return
        cat     = CATEGORIES[int(choice) - 1]
        content = self._training.get_lesson(cat)
        if content:
            print(content)
        else:
            _err(f"No lesson found for {cat}.")
        _pause()

    # ------------------------------------------------------------------
    # Feedback
    # ------------------------------------------------------------------

    def _do_feedback(self) -> None:
        _header("USABILITY FEEDBACK")
        _info("Rate the following on a scale of 1 (poor) to 5 (excellent).")
        print()
        while True:
            ease_raw = _prompt("Ease of use (1–5):")
            ok, msg  = validate_rating(ease_raw)
            if ok:
                break
            _err(msg)
        while True:
            clar_raw = _prompt("Clarity of explanations (1–5):")
            ok, msg  = validate_rating(clar_raw)
            if ok:
                break
            _err(msg)
        while True:
            use_raw  = _prompt("Usefulness of training (1–5):")
            ok, msg  = validate_rating(use_raw)
            if ok:
                break
            _err(msg)
        comment = _prompt("Any additional comments? (optional — press Enter to skip):")
        self._fb_mgr.submit(
            self._auth.current_user.username,
            int(ease_raw), int(clar_raw), int(use_raw),
            comment,
        )
        _ok("Thank you for your feedback!")
        _pause()

    # ==================================================================
    # ADMIN DASHBOARD
    # ==================================================================

    def _admin_dashboard(self) -> None:
        while True:
            _header(f"ADMIN DASHBOARD  [{self._auth.current_user.username}]")
            opts = [
                "View all incidents",
                "Inspect suspicious content",
                "Search incidents",
                "Filter incidents",
                "Review incident details",
                "Update incident status",
                "Add reviewer notes",
                "Assign incident",
                "View incident history",
                "Manage users",
                "View audit log",
                "Analytics dashboard",
                "Generate management reports",
                "Export CSV reports",
                "View feedback summary",
                "Load / clear demo data",
                "Logout",
            ]
            choice = _menu(opts)
            if   choice == "1":  self._do_view_all_incidents()
            elif choice == "2":  self._do_admin_inspect()
            elif choice == "3":  self._do_search_incidents()
            elif choice == "4":  self._do_filter_incidents()
            elif choice == "5":  self._do_incident_details()
            elif choice == "6":  self._do_update_status()
            elif choice == "7":  self._do_add_note()
            elif choice == "8":  self._do_assign()
            elif choice == "9":  self._do_view_history()
            elif choice == "10": self._do_manage_users()
            elif choice == "11": self._do_audit_log()
            elif choice == "12": self._do_analytics()
            elif choice == "13": self._do_reports()
            elif choice == "14": self._do_exports()
            elif choice == "15": self._do_feedback_summary()
            elif choice == "16": self._do_demo_data()
            elif choice == "17": break

    # ------------------------------------------------------------------
    # Admin: view all incidents
    # ------------------------------------------------------------------

    def _do_view_all_incidents(self) -> None:
        _header("ALL INCIDENTS  [Real Data]")
        incidents = self._inc_mgr.get_all()
        if not incidents:
            _info("No incidents recorded yet."); _pause(); return
        rows = [
            [inc.incident_id,
             inc.submission_type,
             _risk_colour(inc.risk_level),
             inc.risk_score,
             inc.phishing_category[:25],
             _status_colour(inc.status),
             inc.reporter_id,
             inc.submitted_at[:10]]
            for inc in incidents
        ]
        print(_tab(rows, ["ID","Type","Level","Score","Category","Status","Reporter","Date"]))
        _pause()

    # ------------------------------------------------------------------
    # Admin: inspect (same as user menu)
    # ------------------------------------------------------------------

    def _do_admin_inspect(self) -> None:
        opts = ["Inspect URL", "Inspect Email", "Inspect SMS", "Back"]
        choice = _menu(opts)
        if choice == "1": self._do_inspect_url()
        elif choice == "2": self._do_inspect_email()
        elif choice == "3": self._do_inspect_sms()

    # ------------------------------------------------------------------
    # Admin: search
    # ------------------------------------------------------------------

    def _do_search_incidents(self) -> None:
        _header("SEARCH INCIDENTS")
        opts = ["Search by ID", "Search by keyword", "Back"]
        choice = _menu(opts)
        if choice == "3":
            return
        if choice == "1":
            iid = _prompt("Incident ID (e.g. PH-0001):")
            inc = self._inc_mgr.get_by_id(iid)
            if inc is None:
                _err(f"Incident '{iid}' not found.")
            else:
                self._show_incident_detail(inc)
        elif choice == "2":
            kw      = _prompt("Keyword:")
            results = self._inc_mgr.search_by_keyword(kw)
            if not results:
                _info("No matching incidents found.")
            else:
                rows = [[i.incident_id, i.risk_level, i.status,
                         i.phishing_category[:25], i.submitted_at[:10]]
                        for i in results]
                print(_tab(rows, ["ID","Level","Status","Category","Date"]))
        _pause()

    # ------------------------------------------------------------------
    # Admin: filter
    # ------------------------------------------------------------------

    def _do_filter_incidents(self) -> None:
        _header("FILTER INCIDENTS")
        _info("Leave blank to skip a filter criterion.")
        risk_map = {"1":"Low","2":"Moderate","3":"High","4":"Critical","":""}
        print("  Risk levels: 1=Low  2=Moderate  3=High  4=Critical")
        risk_raw = _prompt("Risk level [1-4] or blank:")
        risk     = risk_map.get(risk_raw, "")

        print(f"  Statuses: {', '.join(VALID_STATUSES)}")
        status   = _prompt("Status (exact text, or blank):")

        print("  Types: url / email / sms")
        ctype    = _prompt("Type (or blank):")

        category = _prompt("Phishing category (or blank):")

        results  = self._inc_mgr.filter_by(
            risk_level=risk or None,
            status=status or None,
            content_type=ctype or None,
            category=category or None,
        )
        _info(f"{len(results)} incident(s) matched.")
        if results:
            rows = [[i.incident_id, i.risk_level, i.status,
                     i.submission_type, i.phishing_category[:25], i.submitted_at[:10]]
                    for i in results]
            print(_tab(rows, ["ID","Level","Status","Type","Category","Date"]))
        _pause()

    # ------------------------------------------------------------------
    # Admin: review details
    # ------------------------------------------------------------------

    def _do_incident_details(self) -> None:
        _header("INCIDENT DETAILS")
        iid = _prompt("Incident ID:")
        inc = self._inc_mgr.get_by_id(iid)
        if inc is None:
            _err(f"Incident '{iid}' not found."); _pause(); return
        self._show_incident_detail(inc)
        _pause()

    def _show_incident_detail(self, inc) -> None:
        """Pretty-print full incident details."""
        print()
        _subheader(f"Incident {inc.incident_id}")
        print(f"  Type       : {inc.submission_type}")
        print(f"  Submitted  : {inc.submitted_at}")
        print(f"  Reporter   : {inc.reporter_id}")
        print(f"  Category   : {inc.phishing_category}")
        print(f"  Risk Score : {inc.risk_score}/100  ({_risk_colour(inc.risk_level)})")
        print(f"  Status     : {_status_colour(inc.status)}")
        print(f"  Assigned   : {inc.assigned_to or '(unassigned)'}")
        print(f"  Evidence   : {inc.evidence_reference or '(none)'}")
        print(f"  Resolved   : {inc.resolved_at or '(not resolved)'}")
        print(f"  Updated    : {inc.last_updated}")
        print()
        print(f"  Preview    : {inc.content_preview}")
        print()
        # Indicators
        try:
            inds = json.loads(inc.indicators_json)
            if inds:
                _subheader("Detected Indicators")
                rows = [[i.get("name","")[:40],
                         i.get("group",""),
                         f"{i.get('severity',0):.2f}",
                         f"+{i.get('contribution',0):.1f}"]
                        for i in inds]
                print(_tab(rows, ["Indicator","Group","Sev","Score"]))
        except (json.JSONDecodeError, TypeError):
            pass
        # Notes
        if inc.reviewer_notes:
            print()
            _subheader("Reviewer Notes")
            for note in inc.reviewer_notes.split(" | "):
                print(f"    {note}")

    # ------------------------------------------------------------------
    # Admin: update status
    # ------------------------------------------------------------------

    def _do_update_status(self) -> None:
        _header("UPDATE INCIDENT STATUS")
        iid = _prompt("Incident ID:")
        inc = self._inc_mgr.get_by_id(iid)
        if inc is None:
            _err(f"Incident '{iid}' not found."); _pause(); return
        print(f"  Current status: {_status_colour(inc.status)}")
        print()
        print("  Available statuses:")
        for i, s in enumerate(VALID_STATUSES, 1):
            print(f"    {i}. {s}")
        print()
        raw = _prompt(f"Choose new status [1–{len(VALID_STATUSES)}]:")
        if not raw.isdigit() or not (1 <= int(raw) <= len(VALID_STATUSES)):
            _err("Invalid choice."); _pause(); return
        new_status = VALID_STATUSES[int(raw) - 1]
        note       = _prompt("Optional note for this change (or Enter to skip):")
        ok, msg    = self._inc_mgr.update_status(
            iid, new_status, self._auth.current_user.username, note
        )
        if ok:
            _ok(f"Status updated to '{new_status}'.")
        else:
            _err(msg)
        _pause()

    # ------------------------------------------------------------------
    # Admin: add note
    # ------------------------------------------------------------------

    def _do_add_note(self) -> None:
        _header("ADD REVIEWER NOTE")
        iid  = _prompt("Incident ID:")
        note = _prompt("Note text:")
        ok, msg = self._inc_mgr.add_note(
            iid, note, self._auth.current_user.username
        )
        _ok("Note added.") if ok else _err(msg)
        _pause()

    # ------------------------------------------------------------------
    # Admin: assign
    # ------------------------------------------------------------------

    def _do_assign(self) -> None:
        _header("ASSIGN INCIDENT")
        iid      = _prompt("Incident ID:")
        assignee = _prompt("Assign to (admin username):")
        ok, msg  = self._inc_mgr.assign(
            iid, assignee, self._auth.current_user.username
        )
        _ok(f"Assigned to '{assignee}'.") if ok else _err(msg)
        _pause()

    # ------------------------------------------------------------------
    # Admin: view history
    # ------------------------------------------------------------------

    def _do_view_history(self) -> None:
        _header("INCIDENT STATUS HISTORY")
        iid     = _prompt("Incident ID:")
        history = self._inc_mgr.get_history(iid)
        if not history:
            _info(f"No history found for '{iid}'.")
        else:
            rows = [[h.timestamp[:19], h.old_status, h.new_status,
                     h.changed_by, h.note[:40]]
                    for h in history]
            print(_tab(rows, ["Timestamp","From","To","By","Note"]))
        _pause()

    # ------------------------------------------------------------------
    # Admin: manage users
    # ------------------------------------------------------------------

    def _do_manage_users(self) -> None:
        _header("MANAGE USERS")
        try:
            users = self._auth.list_users()
        except PermissionError as e:
            _err(str(e)); _pause(); return
        rows  = [[u.username, u.role, u.created_at[:10],
                  u.failed_attempts, u.locked_until[:10] if u.locked_until else ""]
                 for u in users]
        print(_tab(rows, ["Username","Role","Created","Fails","Locked Until"]))
        print()
        opts = [
            "Change user role",
            "Delete user",
            "Unlock user",
            "Back",
        ]
        choice = _menu(opts)
        if choice == "4":
            return
        username = _prompt("Username:")
        if choice == "1":
            new_role = _prompt("New role (admin/user):")
            ok, msg  = self._auth.change_role(username, new_role)
            _ok(msg) if ok else _err(msg)
            self._audit.log(
                self._auth.current_user.username,
                "ROLE_CHANGE", username, f"Role changed to {new_role}"
            )
        elif choice == "2":
            ok, msg = self._auth.delete_user(username)
            _ok(msg) if ok else _err(msg)
            self._audit.log(
                self._auth.current_user.username,
                "USER_DELETE", username, "User deleted"
            )
        elif choice == "3":
            ok, msg = self._auth.unlock_user(username)
            _ok(msg) if ok else _err(msg)
            self._audit.log(
                self._auth.current_user.username,
                "UNLOCK_USER", username, "User unlocked"
            )
        _pause()

    # ------------------------------------------------------------------
    # Admin: audit log
    # ------------------------------------------------------------------

    def _do_audit_log(self) -> None:
        _header("AUDIT LOG")
        entries = self._audit.get_all()
        if not entries:
            _info("No audit entries yet."); _pause(); return
        # Show last 50
        recent = entries[-50:]
        rows   = [[e.get("timestamp","")[:19], e.get("actor",""),
                   e.get("action",""), e.get("target",""),
                   e.get("detail","")[:40]]
                  for e in recent]
        print(_tab(rows, ["Timestamp","Actor","Action","Target","Detail"]))
        _pause()

    # ------------------------------------------------------------------
    # Admin: analytics
    # ------------------------------------------------------------------

    def _do_analytics(self) -> None:
        _header("ANALYTICS DASHBOARD")
        print(self._reports.analytics_summary())
        print()
        print(self._reports.quiz_performance_report())
        _pause()

    # ------------------------------------------------------------------
    # Admin: generate reports
    # ------------------------------------------------------------------

    def _do_reports(self) -> None:
        _header("MANAGEMENT REPORTS")
        opts = [
            "Incident analytics summary",
            "Quiz performance report",
            "Feedback summary",
            "Back",
        ]
        choice = _menu(opts)
        if choice == "4":
            return
        if choice == "1":
            print(self._reports.analytics_summary())
        elif choice == "2":
            print(self._reports.quiz_performance_report())
        elif choice == "3":
            print(self._reports.feedback_report())
        _pause()

    # ------------------------------------------------------------------
    # Admin: exports
    # ------------------------------------------------------------------

    def _do_exports(self) -> None:
        _header("EXPORT CSV REPORTS")
        opts = [
            "Export incidents (hashed reporter IDs)",
            "Export quiz results",
            "Export anonymised research dataset",
            "Export full management report",
            "Back",
        ]
        choice = _menu(opts)
        if choice == "5":
            return
        actor = self._auth.current_user.username
        if choice == "1":
            path = self._reports.export_incidents(actor)
        elif choice == "2":
            path = self._reports.export_quiz_results(actor)
        elif choice == "3":
            path = self._reports.export_research_dataset(actor)
        elif choice == "4":
            path = self._reports.export_full_report(actor)
        else:
            return
        _ok(f"Exported to: {path}")
        _pause()

    # ------------------------------------------------------------------
    # Admin: feedback summary
    # ------------------------------------------------------------------

    def _do_feedback_summary(self) -> None:
        _header("FEEDBACK SUMMARY")
        print(self._reports.feedback_report())
        _pause()

    # ------------------------------------------------------------------
    # Admin: demo data
    # ------------------------------------------------------------------

    def _do_demo_data(self) -> None:
        _header("DEMO DATA")
        _warn("Demo data is entirely fictional and stored separately from real incidents.")
        opts = [
            "Load fictional demo incidents",
            "Clear all demo data",
            "View current demo data",
            "Back",
        ]
        choice = _menu(opts)
        actor  = self._auth.current_user.username
        if choice == "1":
            count = self._inc_mgr.load_demo_data(actor)
            _ok(f"{count} demo incident(s) loaded into simulated_results.csv.")
        elif choice == "2":
            self._inc_mgr.clear_demo_data(actor)
            _ok("Demo data cleared.")
        elif choice == "3":
            rows_data = self._inc_mgr.get_simulated()
            if not rows_data:
                _info("No demo data loaded.")
            else:
                rows = [[r.get("incident_id",""), r.get("risk_level",""),
                         r.get("status",""), r.get("phishing_category","")[:25]]
                        for r in rows_data]
                print(_tab(rows, ["ID","Level","Status","Category"]))
        _pause()


# ===========================================================================
# Entry point
# ===========================================================================

if __name__ == "__main__":
    try:
        app = PhishGuardApp()
        app.run()
    except KeyboardInterrupt:
        print("\n\n" + _c("YELLOW", "  Session interrupted.  Goodbye!"))
        sys.exit(0)
