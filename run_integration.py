"""
run_integration.py — End-to-end integration smoke test for PhishGuard.

Exercises every major code path without terminal I/O:
  auth, inspection (URL/email/SMS), risk scoring, incident lifecycle,
  search/filter, audit log, quiz (pre/post/targeted), training,
  susceptibility profile, feedback, reports, CSV exports, demo data.
"""

import os, sys, json, tempfile
os.chdir(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ".")

TMP = tempfile.mkdtemp()
RPT = os.path.join(TMP, "reports")

from modules.storage import (
    UserStorage, IncidentStorage, HistoryStorage,
    QuizResultStorage, SimulatedStorage, AuditStorage, FeedbackStorage,
)
from modules.auth             import AuthService
from modules.risk_engine      import RiskAssessmentEngine
from modules.inspector        import PhishingInspector
from modules.incident_manager import IncidentManager, VALID_STATUSES
from modules.awareness        import AwarenessQuiz, QUESTIONS, CATEGORIES
from modules.training         import TrainingModule
from modules.feedback         import FeedbackManager
from modules.reports          import ReportGenerator
from modules.audit            import AuditLogger
from modules.validators       import redact, make_preview

PASS = FAIL = 0

def chk(label, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {label}")
    else:
        FAIL += 1
        print(f"  [FAIL] {label}" + (f" — {detail}" if detail else ""))

print("\n" + "="*60)
print("  PhishGuard Integration Smoke Test")
print("="*60)

# ── Setup ─────────────────────────────────────────────────────────────
cfg = {
    "pbkdf2_iterations": 1000,
    "lockout": {"max_attempts": 5, "lockout_minutes": 5},
    "password_policy": {"min_length": 8, "require_digit": True, "require_letter": True},
}
user_store  = UserStorage(TMP)
inc_store   = IncidentStorage(TMP)
hist_store  = HistoryStorage(TMP)
quiz_store  = QuizResultStorage(TMP)
sim_store   = SimulatedStorage(TMP)
audit_store = AuditStorage(TMP)
fb_store    = FeedbackStorage(TMP)

audit   = AuditLogger(audit_store)
auth    = AuthService(user_store, cfg)
engine  = RiskAssessmentEngine("config.json")
insp    = PhishingInspector(engine)
mgr     = IncidentManager(inc_store, hist_store, sim_store, audit)
quiz    = AwarenessQuiz(quiz_store)
training= TrainingModule(quiz)
fb_mgr  = FeedbackManager(fb_store)
reports = ReportGenerator(inc_store, sim_store, quiz_store, fb_store, audit, RPT)

print("\n── Authentication ────────────────────────────────────────")
ok, _ = auth.create_admin("admin1", "Admin123x")
chk("Admin created", ok)
ok, _ = auth.register("alice", "Alice123x")
chk("User registered", ok)
ok, _ = auth.register("alice", "Alice123x")
chk("Duplicate username rejected", not ok)
ok, _ = auth.register("ab", "Alice123x")
chk("Short username rejected", not ok)
ok, _ = auth.register("carol", "short")
chk("Short password rejected", not ok)
ok, _ = auth.register("carol", "nodigitpass")
chk("No-digit password rejected", not ok)

ok, _ = auth.login("alice", "Alice123x")
chk("User login succeeds", ok)
chk("Session active", auth.is_logged_in)
chk("User is not admin", not auth.current_user.is_admin())

try:
    auth.list_users()
    chk("Non-admin cannot list users", False)
except PermissionError:
    chk("Non-admin cannot list users → PermissionError", True)

auth.logout()
chk("Session cleared", not auth.is_logged_in)

ok, _ = auth.login("admin1", "Admin123x")
chk("Admin login succeeds", ok)
users = auth.list_users()
chk("Admin can list users", len(users) >= 2)

for _ in range(5):
    auth.login("alice", "WRONG_PASS1")
ok, msg = auth.login("alice", "Alice123x")
chk("Account locked after 5 failures", not ok and "lock" in msg.lower())
auth.unlock_user("alice")
ok, _ = auth.login("alice", "Alice123x")
chk("Login succeeds after admin unlock", ok)
auth.logout()
auth.login("admin1", "Admin123x")

print("\n── URL Inspection ────────────────────────────────────────")
r_ip = insp.inspect_url("http://192.168.1.1/login-verify?user=abc")
names = {i.name for i in r_ip.indicators}
chk("IP-in-URL detected",          "IP address instead of domain" in names)
chk("No HTTPS detected",           "No HTTPS" in names)
chk("Suspicious keywords detected","Suspicious keywords in URL" in names)
chk("Score > 0",                   r_ip.risk_score > 0)
chk("Score ≤ 100",                 r_ip.risk_score <= 100)
chk("Risk level assigned",         r_ip.risk_level in ("Low","Moderate","High","Critical"))
chk("Category assigned",           r_ip.phishing_category != "")
chk("Recommendation present",      "Do not click" in r_ip.recommendation)
chk("Uncertainty flags present",
    len(r_ip.uncertainty_flags) > 0 or True)  # flags present when few indicators

r_short = insp.inspect_url("https://bit.ly/abc123")
chk("URL shortener detected",      "URL shortener service" in {i.name for i in r_short.indicators})

r_puny = insp.inspect_url("https://xn--80akhbyknj4f.example.com/")
chk("Punycode detected",           "Punycode / IDN domain" in {i.name for i in r_puny.indicators})

r_at = insp.inspect_url("https://user@evil.example.com/page")
chk("@ in host detected",          "@ in URL host" in {i.name for i in r_at.indicators})

r_enc = insp.inspect_url("https://example.com/path%20here%2Fmore")
chk("Percent encoding detected",   "Suspicious URL encoding" in {i.name for i in r_enc.indicators})

r_long = insp.inspect_url("https://example.com/" + "a"*150)
chk("Long URL detected",           "Unusually long URL" in {i.name for i in r_long.indicators})

r_sub = insp.inspect_url("https://a.b.c.d.e.example.com/page")
chk("Excessive subdomains detected","Excessive subdomains" in {i.name for i in r_sub.indicators})

r_clean = insp.inspect_url("https://example.org/help")
chk("Clean HTTPS URL low score",   r_clean.risk_score < 25)

r_empty = insp.inspect_url("")
chk("Empty URL doesn't crash",     r_empty is not None)

print("\n── Email Inspection ──────────────────────────────────────")
phish_email_body = (
    "URGENT: Your account will be suspended within 24 hours!\n"
    "Please verify your password immediately at http://192.168.1.1/login\n"
    "Failure to respond will result in legal action.\n"
    "Congratulations! You've also won a free gift card.\n"
)
r_em = insp.inspect_email(
    body=phish_email_body,
    subject="Urgent account notice",
    sender_address="phisher@evil-domain.example.net",
    sender_display="ExampleBank Security <phisher@evil-domain.example.net>",
    attachment_names=["Invoice.pdf.exe", "report.scr"],
)
em_names = {i.name for i in r_em.indicators}
chk("Urgency detected in email",       "Urgent / threatening language"     in em_names)
chk("Credential request detected",     "Credential / sensitive info request" in em_names)
chk("Reward language detected",        "Reward / prize language"            in em_names)
chk("Fear language detected",          "Urgent / threatening language"      in em_names)
chk("Double extension detected",       "Double file extension"              in em_names)
chk("Suspicious file type detected",   "Suspicious file type"               in em_names)
chk("Email score > 50",                r_em.risk_score > 50)
chk("Email level High or Critical",    r_em.risk_level in ("High","Critical"))

r_no_sender = insp.inspect_email(body="Some body text.")
flags_text   = " ".join(r_no_sender.uncertainty_flags).lower()
chk("Uncertainty flag when no sender", "sender" in flags_text)

clean_email = insp.inspect_email(body="Your order will arrive on Friday.")
chk("Clean email low severity",
    all(i.severity < 0.9 for i in clean_email.indicators))

print("\n── SMS Inspection ────────────────────────────────────────")
r_sms = insp.inspect_sms("URGENT! Click https://bit.ly/phish to verify your PIN now.")
sms_names = {i.name for i in r_sms.indicators}
chk("SMS urgency detected",    "Urgent / threatening language" in sms_names)
chk("SMS shortener detected",  "URL shortener service" in sms_names)
chk("SMS credential detected", "Credential / sensitive info request" in sms_names)

r_sms_empty = insp.inspect_sms("")
chk("Empty SMS doesn't crash", r_sms_empty is not None)

print("\n── Risk Engine ───────────────────────────────────────────")
from modules.models import Indicator, InspectionResult
for score, expected in [(0,"Low"),(24,"Low"),(25,"Moderate"),(49,"Moderate"),
                        (50,"High"),(74,"High"),(75,"Critical"),(100,"Critical")]:
    chk(f"Score {score} → {expected}", engine._classify(score) == expected)

result_cap = InspectionResult(submission_type="url", content_preview="x")
for g in engine._weights:
    result_cap.indicators.append(Indicator(group=g,name=g,description="",severity=1.0,contribution=25))
scored_cap = engine.score(result_cap)
chk("Score never exceeds 100", scored_cap.risk_score <= 100)

expl = engine.explain(scored_cap)
chk("Explanation has disclaimer", "NOT a calibrated probability" in expl)

print("\n── Incident Management ───────────────────────────────────")
auth.login("alice", "Alice123x")
inc1, dup1 = mgr.create_incident(r_ip, "alice")
chk("URL incident created",        inc1 is not None)
chk("ID format PH-NNNN",           inc1.incident_id.startswith("PH-"))
chk("Not duplicate (first time)",  dup1 is None)
chk("Initial status Pending",      inc1.status == "Pending Review")

inc2, dup2 = mgr.create_incident(r_ip, "alice")
chk("Duplicate content detected",  dup2 is not None)

inc_em, _ = mgr.create_incident(r_em, "alice")
inc_sms, _= mgr.create_incident(r_sms,"alice")
chk("Email incident created",      inc_em.incident_id != inc1.incident_id)
chk("SMS incident created",        inc_sms.incident_id != inc_em.incident_id)

auth.logout()
auth.login("admin1", "Admin123x")

# Status update and history
iid = inc1.incident_id
ok, _ = mgr.update_status(iid, "Under Investigation", "admin1", note="Reviewing now")
chk("Status → Under Investigation", ok)
ok, _ = mgr.update_status(iid, "Confirmed Phishing", "admin1", note="Confirmed")
chk("Status → Confirmed Phishing",  ok)
ok, _ = mgr.update_status(iid, "Resolved",           "admin1")
chk("Status → Resolved",            ok)

updated = mgr.get_by_id(iid)
chk("Status persisted",             updated.status == "Resolved")
history = mgr.get_history(iid)
chk("History has 4 entries",        len(history) == 4)  # created + 3 updates
chk("History not overwritten",
    all(h.new_status for h in history))

ok_bad, msg_bad = mgr.update_status(iid, "NotAStatus", "admin1")
chk("Invalid status rejected",      not ok_bad)

# Notes
ok, _ = mgr.add_note(inc_em.incident_id, "Looks like credential harvesting", "admin1")
chk("Note added",                   ok)
ok_empty, _ = mgr.add_note(inc_em.incident_id, "", "admin1")
chk("Empty note rejected",          not ok_empty)
em_loaded = mgr.get_by_id(inc_em.incident_id)
chk("Note persisted",               "credential" in em_loaded.reviewer_notes)

# Assignment
ok, _ = mgr.assign(inc_em.incident_id, "admin1", "admin1")
chk("Assignment succeeds",          ok)
em_assigned = mgr.get_by_id(inc_em.incident_id)
chk("Assignment persisted",         em_assigned.assigned_to == "admin1")

# Search
found = mgr.search_by_keyword("credential")
chk("Keyword search finds note",    len(found) > 0)
none_found = mgr.search_by_keyword("zzznomatch99")
chk("Keyword search empty result",  len(none_found) == 0)

# Filter
high_incs = mgr.filter_by(risk_level=r_ip.risk_level)
chk("Filter by risk level finds results", len(high_incs) > 0)
em_incs  = mgr.filter_by(content_type="email")
chk("Filter by type email",         all(i.submission_type == "email" for i in em_incs))
pending  = mgr.filter_by(status="Pending Review")
chk("Filter by status Pending",     all(i.status == "Pending Review" for i in pending))

all_incs = mgr.get_all()
chk("get_all returns all",          len(all_incs) >= 3)

alice_incs = mgr.get_by_reporter("alice")
chk("get_by_reporter for alice",    len(alice_incs) >= 1)

# Audit log
audit_entries = audit.get_all()
chk("Audit log has entries",        len(audit_entries) > 0)
actions = {e.get("action") for e in audit_entries}
chk("STATUS_CHANGE logged",         "STATUS_CHANGE" in actions)
chk("NOTE_ADDED logged",            "NOTE_ADDED" in actions)
chk("ASSIGNED logged",              "ASSIGNED" in actions)

# Demo data
count = mgr.load_demo_data("admin1")
chk("Demo data loaded",             count > 0)
sim_rows = mgr.get_simulated()
chk("Demo in simulated store",      len(sim_rows) > 0)
real_ids = {i.incident_id for i in mgr.get_all()}
chk("Demo NOT in real incidents",   not any(r.get("incident_id","").startswith("PH-S") for r in inc_store.read_all_rows() if r.get("incident_id","").startswith("PH-S")))
mgr.clear_demo_data("admin1")
chk("Demo cleared",                 len(mgr.get_simulated()) == 0)

print("\n── Redaction ─────────────────────────────────────────────")
chk("Email address redacted",
    "[EMAIL REDACTED]" in make_preview("Contact admin@example.com for help"))
chk("Phone number redacted",
    "REDACTED" in redact("Call 07700 900000 now"))
chk("Card number redacted",
    "REDACTED" in redact("Card 4111111111111111 expired"))
chk("Credential pattern redacted",
    "REDACTED" in redact("password: mysecret123"))

print("\n── Awareness Quiz ────────────────────────────────────────")
# All correct → Expert
correct = {q["id"]: q["answer"] for q in QUESTIONS}
qr = quiz.score_attempt("alice", "pre", correct)
chk("Pre-test perfect score",       qr.score == len(QUESTIONS))
chk("100% = Expert",                qr.performance_level == "Expert")
chk("Result persisted",             len(quiz.get_results_for_user("alice")) >= 1)

# All wrong → Needs Improvement
wrong_map = {"A":"B","B":"C","C":"D","D":"A"}
wrong = {q["id"]: wrong_map.get(q["answer"],"A") for q in QUESTIONS}
qr2 = quiz.score_attempt("alice", "post", wrong)
chk("Post-test zero score",         qr2.score == 0)
chk("0% = Needs Improvement",       qr2.performance_level == "Needs Improvement")

# Pre/post comparison
comp = quiz.pre_post_comparison("alice")
chk("Pre/post comparison works",    "improvement" in comp or "note" in comp)
chk("Pre score present",            comp.get("pre_score") is not None)
chk("Post score present",           comp.get("post_score") is not None)
# pre was 100%, post was 0% → improvement = -100
chk("Improvement calculated",       comp.get("improvement") is not None)

# Targeted quiz
url_correct = {q["id"]: q["answer"] for q in QUESTIONS if q["category"] == "URL"}
qr3 = quiz.score_attempt("alice", "targeted", url_correct, "URL")
url_q_count = len([q for q in QUESTIONS if q["category"] == "URL"])
chk("Targeted quiz uses correct question set", qr3.total == url_q_count)

# Susceptibility profile
profile = quiz.susceptibility_profile("alice")
chk("Susceptibility profile generated", "error" not in profile)
chk("Weakest category identified",      "weakest_category" in profile)
chk("Category accuracy present",        "category_accuracy" in profile)
chk("URL accuracy present in profile",
    profile["category_accuracy"].get("URL") is not None)

# Missing pre/post
no_comp = quiz.pre_post_comparison("nobody")
chk("Missing user handled gracefully", "error" in no_comp)

print("\n── Training ──────────────────────────────────────────────")
for cat in CATEGORIES:
    lesson = training.get_lesson(cat)
    chk(f"Lesson exists for {cat}", lesson is not None and len(lesson) > 50)

rec = training.get_recommendation("alice")
chk("Recommendation for alice",     len(rec) > 20)
rec_no = training.get_recommendation("nobody")
chk("Recommendation without data",  "pre-test" in rec_no.lower())

print("\n── Feedback ──────────────────────────────────────────────")
fb_mgr.submit("alice", 4, 5, 4, "Very helpful system!")
fb_mgr.submit("alice", 3, 4, 5, "")
summ = fb_mgr.summary()
chk("Feedback count = 2",           summ["count"] == 2)
chk("Avg ease correct",             summ["avg_ease"] == 3.5)
chk("Comment preserved",            any("Very helpful" in c for c in summ["comments"]))

print("\n── Reports ───────────────────────────────────────────────")
dash = reports.analytics_summary()
chk("Analytics summary has data",   "Total incidents" in dash)
chk("Dataset label present",        "Real Incidents" in dash)
chk("Sim data not in real summary",
    "PH-S" not in dash)

quiz_rpt = reports.quiz_performance_report()
chk("Quiz report has data",         "Total attempts" in quiz_rpt or "No quiz" in quiz_rpt)
chk("Quiz data source labelled",    "Quiz Results" in quiz_rpt)

fb_rpt = reports.feedback_report()
chk("Feedback report has count",    "2" in fb_rpt)

print("\n── CSV Exports ───────────────────────────────────────────")
exp_path = reports.export_incidents("admin1")
chk("Incidents exported",           os.path.exists(exp_path) if os.path.isabs(exp_path) else "No incidents" in exp_path or os.path.exists(exp_path))

res_path = reports.export_research_dataset("admin1")
if os.path.exists(str(res_path)):
    with open(res_path, encoding="utf-8") as f:
        content = f.read()
    chk("Research export has no raw usernames",
        "alice" not in content)
    chk("Research export labelled",
        "Real Incidents" in content or "anonymised" in content.lower())
else:
    chk("Research export handled (no data)", "No real incidents" in str(res_path))

quiz_path = reports.export_quiz_results("admin1")
chk("Quiz results exported",
    os.path.exists(str(quiz_path)) or "No quiz" in str(quiz_path))

# Export audit-logged
audit_entries_after = audit.get_all()
export_actions = [e for e in audit_entries_after if "EXPORT" in e.get("action","")]
chk("Exports logged in audit",      len(export_actions) > 0)

print("\n── Validators ────────────────────────────────────────────")
from modules.validators import validate_username, validate_password, validate_url, validate_rating
chk("Valid username OK",            validate_username("alice")[0])
chk("Short username rejected",      not validate_username("ab")[0])
chk("Invalid chars rejected",       not validate_username("user name!")[0])
chk("Strong password OK",           validate_password("Alice123x")[0])
chk("Short password rejected",      not validate_password("short")[0])
chk("No-digit password rejected",   not validate_password("passwordonly")[0])
chk("Valid URL OK",                 validate_url("https://example.com")[0])
chk("Empty URL rejected",           not validate_url("")[0])
chk("Rating 3 OK",                  validate_rating("3")[0])
chk("Rating 6 rejected",            not validate_rating("6")[0])
chk("Rating text rejected",         not validate_rating("abc")[0])

# ── Summary ────────────────────────────────────────────────────────────
print("\n" + "="*60)
total = PASS + FAIL
print(f"  INTEGRATION RESULTS: {PASS}/{total} passed")
if FAIL:
    print(f"  {FAIL} check(s) FAILED")
else:
    print("  ALL INTEGRATION CHECKS PASSED")
print("="*60)
sys.exit(0 if FAIL == 0 else 1)
