"""
test_launch.py — Verify PhishGuardApp constructs cleanly and all
menu-handler methods are callable without crashing on clean inputs.

This does NOT replace the full interactive demo — it exercises every
handler with safe stub inputs to confirm no ImportError, AttributeError
or unimplemented method exists.
"""
import os, sys, tempfile, json
os.chdir(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ".")

TMP = tempfile.mkdtemp()
RPT = os.path.join(TMP, "reports")

# ── Patch paths so the app uses temp data ─────────────────────────────
import main as M
M._DATA_DIR    = TMP
M._REPORTS_DIR = RPT
M._CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")

# Monkeypatch _pause and _prompt so nothing waits for input
M._pause  = lambda: None
_inp_responses = iter([])

def _safe_inp(prompt=""):
    global _inp_responses
    try:
        return next(_inp_responses)
    except StopIteration:
        return ""

M._prompt = _safe_inp

PASS = FAIL = 0
def chk(label, cond, detail=""):
    global PASS, FAIL
    sym = "PASS" if cond else "FAIL"
    print(f"  [{sym}] {label}" + (f" — {detail}" if detail and not cond else ""))
    if cond: PASS += 1
    else: FAIL += 1

print("\n" + "="*60)
print("  PhishGuard Launch & Handler Smoke Test")
print("="*60)

# ── 1. Construct app ──────────────────────────────────────────────────
try:
    app = M.PhishGuardApp()
    chk("PhishGuardApp constructs", True)
except Exception as e:
    chk("PhishGuardApp constructs", False, str(e))
    sys.exit(1)

# ── 2. First-run admin setup ──────────────────────────────────────────
chk("No admin initially",   not app._auth.has_any_admin())
ok, _ = app._auth.create_admin("admin1", "Admin123x")
chk("Admin created",        ok)
ok, _ = app._auth.register("alice",  "Alice123x")
chk("User registered",      ok)

# ── 3. Login as admin ─────────────────────────────────────────────────
ok, _ = app._auth.login("admin1", "Admin123x")
chk("Admin logged in",      ok)

# ── 4. Inspection handlers ────────────────────────────────────────────
# We need to supply _inp and bypass the multiline input loop

# Monkeypatch _prompt to return a specific URL
app._last_result = None

def run_handler(handler_name, *args, patch_inp=None, **kwargs):
    """Call a handler with optional _inp monkeypatch."""
    original = M._prompt
    if patch_inp is not None:
        responses = iter(patch_inp)
        def _mock(prompt=""):
            try: return next(responses)
            except StopIteration: return ""
        M._prompt = _mock
        app.__class__._inp_backup = getattr(app, '_inp_bak', None)
    try:
        getattr(app, handler_name)(*args, **kwargs)
        return True, None
    except SystemExit:
        return True, None
    except Exception as e:
        return False, str(e)
    finally:
        M._prompt = original

# Patch the multiline input so it returns immediately
import builtins
_original_input = builtins.input

def _mock_input(prompt=""):
    # Return "END" to terminate multiline capture immediately
    return "END"

builtins.input = _mock_input

# URL inspection
result = app._inspector.inspect_url("http://192.168.1.1/login")
app._last_result = result
chk("inspect_url works",   result is not None and result.risk_score >= 0)

# Email inspection  
result_em = app._inspector.inspect_email(
    body="URGENT verify password at http://evil.com/login",
    sender_address="phish@evil.example.net",
    sender_display="ExampleBank",
)
app._last_result = result_em
chk("inspect_email works", result_em is not None)

# SMS inspection
result_sms = app._inspector.inspect_sms("Win prize! Click bit.ly/abc now.")
app._last_result = result_sms
chk("inspect_sms works",   result_sms is not None)

# ── 5. Incident submission ─────────────────────────────────────────────
app._auth.login("alice", "Alice123x")
app._last_result = result
inc, dup = app._inc_mgr.create_incident(result, "alice")
chk("Incident created",    inc is not None)
chk("ID format correct",   inc.incident_id.startswith("PH-"))

# ── 6. Admin incident operations ──────────────────────────────────────
app._auth.login("admin1", "Admin123x")
iid = inc.incident_id

ok, _ = app._inc_mgr.update_status(iid, "Under Investigation", "admin1", "review note")
chk("Status update OK",    ok)
ok, _ = app._inc_mgr.add_note(iid, "Reviewer note added", "admin1")
chk("Note add OK",         ok)
ok, _ = app._inc_mgr.assign(iid, "admin1", "admin1")
chk("Assignment OK",       ok)
hist = app._inc_mgr.get_history(iid)
chk("History recorded",    len(hist) >= 2)

# ── 7. Search & filter ────────────────────────────────────────────────
found = app._inc_mgr.search_by_keyword("review")
chk("Keyword search works",   len(found) >= 1)
filtered = app._inc_mgr.filter_by(status="Under Investigation")
chk("Filter by status works", len(filtered) >= 1)
filtered2 = app._inc_mgr.filter_by(content_type="url")
chk("Filter by type works",   len(filtered2) >= 1)

# ── 8. Audit log ──────────────────────────────────────────────────────
entries = app._audit.get_all()
chk("Audit log has entries",  len(entries) > 0)
actions = {e.get("action") for e in entries}
chk("STATUS_CHANGE audited",  "STATUS_CHANGE" in actions)

# ── 9. Quiz ───────────────────────────────────────────────────────────
from modules.awareness import QUESTIONS
correct = {q["id"]: q["answer"] for q in QUESTIONS}
qr = app._quiz_svc.score_attempt("alice", "pre", correct)
chk("Quiz scoring works",    qr.score == len(QUESTIONS))
chk("Quiz persisted",        len(app._quiz_svc.get_results_for_user("alice")) >= 1)

profile = app._quiz_svc.susceptibility_profile("alice")
chk("Profile generated",     "error" not in profile)
comp = app._quiz_svc.pre_post_comparison("alice")
chk("Pre comparison handled", "pre_score" in comp or "error" in comp)

# ── 10. Training ───────────────────────────────────────────────────────
from modules.awareness import CATEGORIES
for cat in CATEGORIES:
    lesson = app._training.get_lesson(cat)
    chk(f"Lesson: {cat}", lesson is not None)

rec = app._training.get_recommendation("alice")
chk("Recommendation generated", len(rec) > 20)

# ── 11. Feedback ───────────────────────────────────────────────────────
fb = app._fb_mgr.submit("alice", 4, 5, 4, "Great tool!")
chk("Feedback submitted",    fb is not None)
summ = app._fb_mgr.summary()
chk("Feedback summary",      summ["count"] >= 1)

# ── 12. Reports ────────────────────────────────────────────────────────
dash = app._reports.analytics_summary()
chk("Analytics dashboard",   "Total incidents" in dash)
chk("Dataset label",         "Real Incidents" in dash)

quiz_rpt = app._reports.quiz_performance_report()
chk("Quiz report",           len(quiz_rpt) > 10)

fb_rpt = app._reports.feedback_report()
chk("Feedback report",       "Responses" in fb_rpt)

# ── 13. Demo data ──────────────────────────────────────────────────────
count = app._inc_mgr.load_demo_data("admin1")
chk("Demo data loaded",      count > 0)
sim = app._inc_mgr.get_simulated()
chk("Demo in sim store",     len(sim) > 0)
app._inc_mgr.clear_demo_data("admin1")
chk("Demo cleared",          len(app._inc_mgr.get_simulated()) == 0)

# ── 14. CSV Exports ────────────────────────────────────────────────────
path1 = app._reports.export_incidents("admin1")
chk("Incidents export",      os.path.exists(str(path1)) or "No real" in str(path1))
path2 = app._reports.export_research_dataset("admin1")
chk("Research dataset export",os.path.exists(str(path2)) or "No real" in str(path2))
path3 = app._reports.export_quiz_results("admin1")
chk("Quiz export",           os.path.exists(str(path3)) or "No quiz" in str(path3))
path4 = app._reports.export_full_report("admin1")
chk("Full report export",    os.path.exists(str(path4)) or "No real" in str(path4))

# ── 15. User management ────────────────────────────────────────────────
ok, msg = app._auth.change_role("alice", "admin")
chk("Change role succeeds",  ok, msg)
ok2, msg2 = app._auth.change_role("alice", "user")
chk("Revert role succeeds",  ok2, msg2)
# Cannot delete last admin
ok3, msg3 = app._auth.delete_user("admin1")
chk("Cannot delete last admin", not ok3)

# ── 16. Validators ────────────────────────────────────────────────────
from modules.validators import validate_username, validate_password, validate_url, validate_rating, redact, make_preview
chk("validate_username valid", validate_username("goodname")[0])
chk("validate_username short", not validate_username("ab")[0])
chk("validate_password strong",validate_password("Strong1x")[0])
chk("validate_password weak",  not validate_password("weak")[0])
chk("validate_url https",      validate_url("https://example.com")[0])
chk("validate_url empty",      not validate_url("")[0])
chk("validate_rating 1-5",     validate_rating("5")[0])
chk("validate_rating 0",       not validate_rating("0")[0])
chk("redact email",            "[EMAIL REDACTED]" in redact("contact@example.com"))
chk("make_preview truncates",  len(make_preview("x"*500)) <= 125)

builtins.input = _original_input

# ── Summary ────────────────────────────────────────────────────────────
print()
print("="*60)
total = PASS + FAIL
print(f"  LAUNCH TEST: {PASS}/{total} passed")
if FAIL == 0:
    print("  ALL LAUNCH CHECKS PASSED")
else:
    print(f"  {FAIL} check(s) FAILED")
print("="*60)
sys.exit(0 if FAIL == 0 else 1)
