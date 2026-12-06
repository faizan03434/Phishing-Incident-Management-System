# PhishGuard — An Explainable, Risk-Adaptive Phishing Intelligence and Incident Management Framework

**Version 2.0 | University OOP Project | Python 3.11+ | Fully Offline**

---

## Research Question

> *"How can explainable phishing risk assessment and evidence-based awareness training improve phishing identification and incident-handling capabilities among university students?"*

This system is a research prototype. Its weights, thresholds and rules are **initial design parameters and have not been scientifically validated**. All contributions must be validated against the peer-reviewed literature before any claims of efficacy are made.

---

## 1. Introduction

PhishGuard is a command-line Python application that combines:

- **Static, offline phishing inspection** of URLs, emails and SMS messages
- **Explainable risk scoring** (every point is justified)
- **Full incident lifecycle management** (create → investigate → resolve)
- **Cybersecurity awareness quizzes** with pre-test / post-test comparison
- **Adaptive training** directed at each user's weakest knowledge area
- **Analytics and reporting** using Pandas (exportable to CSV)
- **Role-based access control** (admin and standard user)
- **Usability feedback** collection and summarisation

---

## 2. Problem Statement

Phishing remains one of the most prevalent and damaging cybersecurity threats. Existing detection tools are often opaque, expensive, or cloud-dependent. Users lack structured, evidence-based training tailored to their specific weaknesses. PhishGuard addresses both gaps in a single, offline, explainable system suitable for university teaching and research.

---

## 3. Aim and Objectives

**Aim:** Design and prototype an explainable, risk-adaptive phishing analysis and awareness system for a university context.

**Objectives:**
1. Implement rule-based phishing detection across five indicator groups.
2. Produce human-readable, fully explainable risk assessments.
3. Provide a structured incident management workflow.
4. Deliver pre-test / post-test awareness quizzes with adaptive training.
5. Generate analytics reports that separate real incident data from simulated data.
6. Demonstrate professional Python OOP design principles.

---

## 4. Features

| Feature | Detail |
|---|---|
| URL inspection | 9 structural sub-indicators (IP, HTTPS, length, subdomains, encoding, special chars, keywords, shorteners, punycode) |
| Email inspection | Urgency, credential requests, rewards, sender mismatch, embedded links, attachments |
| SMS inspection | Urgency, credential requests, rewards, embedded links |
| Risk engine | Weighted formula, configurable via config.json, score 0–100, 4 levels |
| Phishing categories | Credential Harvesting, Reward/Prize Scam, Account Suspension/Urgency, Malicious Attachment, Impersonation, Suspicious Link/Other |
| Incident management | PH-NNNN IDs, 6 lifecycle statuses, keyword search, multi-field filtering, notes, assignment, duplicate detection |
| History | Append-only history.csv for every status change |
| Audit log | Append-only audit_log.csv for all admin actions |
| Awareness quiz | 20 fictional questions, 4+ per category (URL/Sender/Credential/Urgency/Attachment) |
| Adaptive training | Targeted lessons + practice quiz for weakest category |
| Pre/post comparison | Per-user and system-wide improvement tracking |
| Redaction | Email addresses, phone numbers, long digit sequences, credential patterns redacted before storage |
| Dataset separation | Real incidents (incidents.csv) never mixed with demo data (simulated_results.csv) |
| CSV exports | Timestamped, no overwriting; anonymised research dataset option |
| Usability feedback | 1–5 rating survey saved to feedback.csv |

---

## 5. Technology Stack

| Component | Library / Module |
|---|---|
| Language | Python 3.11+ |
| Terminal colours | colorama 0.4.6 |
| Formatted tables | tabulate 0.9.0 |
| Analytics | pandas 2.2.2 |
| URL parsing | urllib.parse (stdlib) |
| Password hashing | hashlib PBKDF2-HMAC-SHA256 (stdlib) |
| Constant-time comparison | hmac.compare_digest (stdlib) |
| CSV persistence | csv (stdlib), encoding='utf-8', newline='' |
| Testing | unittest (stdlib) |
| Unique IDs | uuid (stdlib) |

---

## 6. Project Structure

```
PhishGuard/
├── main.py                  ← Application entry point (PhishGuardApp)
├── config.json              ← Risk weights, thresholds, password policy
├── requirements.txt
├── README.md
│
├── modules/
│   ├── __init__.py          ← Package exports
│   ├── models.py            ← Data classes (User, Incident, Indicator, …)
│   ├── storage.py           ← CSVStorage base + domain repositories
│   ├── validators.py        ← Input validation + data redaction
│   ├── auth.py              ← AuthService (PBKDF2, lockout, RBAC)
│   ├── risk_engine.py       ← RiskAssessmentEngine (config-driven scoring)
│   ├── inspector.py         ← PhishingInspector (URL/Email/SMS)
│   ├── incident_manager.py  ← IncidentManager (full lifecycle)
│   ├── awareness.py         ← AwarenessQuiz (20 questions, pre/post)
│   ├── training.py          ← TrainingModule (lessons, recommendations)
│   ├── feedback.py          ← FeedbackManager
│   ├── reports.py           ← ReportGenerator (Pandas analytics)
│   └── audit.py             ← AuditLogger (append-only)
│
├── data/                    ← Auto-created on first run
│   ├── users.csv
│   ├── incidents.csv
│   ├── history.csv
│   ├── quiz_results.csv
│   ├── simulated_results.csv
│   ├── audit_log.csv
│   └── feedback.csv
│
├── reports/                 ← Exported CSV reports (timestamped)
│
└── tests/
    ├── __init__.py
    ├── test_auth.py
    ├── test_inspector.py
    ├── test_risk_engine.py
    ├── test_incident_manager.py
    ├── test_awareness.py
    ├── test_storage.py
    └── test_reports.py
```

---

## 7. Installation (Windows PowerShell)

```powershell
# 1. Navigate into the project directory
cd "PhishGuard"

# 2. Create a virtual environment
python -m venv venv

# 3. Activate it
.\venv\Scripts\Activate.ps1

# 4. Install dependencies
pip install -r requirements.txt
```

**Linux / macOS:**
```bash
cd PhishGuard
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

---

## 8. Running the Tests

```powershell
python -m unittest discover -s tests -v
```

All tests use `tempfile.mkdtemp()` and never touch the real `data/` directory.

---

## 9. Running the Application

```powershell
python main.py
```

---

## 10. Administrator Setup

On first launch, if no admin account exists, PhishGuard will prompt you to create one interactively:

```
FIRST-RUN SETUP
  › Admin username:   <type username>
  › Admin password:   <typed silently via getpass>
  › Confirm password: <typed silently via getpass>
```

Passwords are **never hardcoded, never printed, never stored in plain text**.

---

## 11. Usage

### Standard User Dashboard

| Option | Description |
|---|---|
| 1. Inspect URL | Paste a URL for static analysis |
| 2. Inspect Email | Enter subject, sender, body, attachments |
| 3. Inspect SMS | Paste SMS text |
| 4. Submit incident | Save latest inspection as a formal incident |
| 5. My incidents | View all incidents you have submitted |
| 6. Take quiz | Pre-test, post-test, or targeted category practice |
| 7. Quiz results | Scores, pre/post comparison, susceptibility profile |
| 8. Training | Read lessons; get personalised recommendation |
| 9. Feedback | Submit 1–5 ratings + optional comment |
| 10. Logout | End session |

### Administrator Dashboard

| Option | Description |
|---|---|
| 1. View all incidents | Full paginated list |
| 2. Inspect content | Same inspection as user menu |
| 3. Search | By ID or keyword |
| 4. Filter | By risk level, status, type, category |
| 5. Review details | Full incident card with indicators |
| 6. Update status | Move through 6-stage lifecycle |
| 7. Add notes | Append reviewer notes (timestamp + attribution) |
| 8. Assign | Assign incident to an admin |
| 9. View history | Full status-change audit trail |
| 10. Manage users | List, change role, delete, unlock |
| 11. Audit log | View all admin actions |
| 12. Analytics | Live dashboard (incidents + quiz) |
| 13. Reports | On-screen formatted reports |
| 14. Export CSV | 4 export types including anonymised research dataset |
| 15. Feedback summary | Aggregate usability ratings |
| 16. Demo data | Load / view / clear fictional demo incidents |
| 17. Logout | End session |

---

## 12. OOP Concepts Demonstrated

| Concept | Where |
|---|---|
| **Classes and objects** | All 14 service/model classes |
| **Encapsulation** | `AuthService` hides password hash; `RiskAssessmentEngine` hides weights; `CSVStorage` hides file I/O |
| **Composition** | `PhishGuardApp` owns all services; `PhishingInspector` owns `RiskAssessmentEngine`; `IncidentManager` owns `AuditLogger` |
| **Inheritance (justified)** | All domain repositories (`UserStorage`, `IncidentStorage`, etc.) inherit from `CSVStorage` base, removing real duplication |
| **Constructors** | All `__init__` methods wire dependencies |
| **Dataclasses** | `User`, `Incident`, `Indicator`, `InspectionResult`, `QuizResult`, `AuditEntry`, `FeedbackEntry` |
| **Static methods** | `UserStorage.to_row()`, `UserStorage.from_row()`, `RiskAssessmentEngine._classify()` |
| **Docstrings** | Every class and public method |

---

## 13. Risk Scoring Methodology

### Formula

```
group_score(g)  =  weight(g)  ×  max_severity_in_group(g)
total_score     =  min(100, round( Σ group_score(g) ))
```

- `severity` is a float 0.0–1.0 expressing how strong a signal is.
- Using `max` per group prevents a single group from exceeding its configured weight.
- URL sub-indicators are summed individually but their total is capped at the `url_structure` group weight.

### Default weights (sum = 100)

| Group | Default Weight |
|---|---|
| URL structure | 25 |
| Credential request | 25 |
| Urgency / threat / reward | 15 |
| Sender mismatch | 20 |
| Suspicious attachment | 15 |

### Classification thresholds (configurable)

| Score | Level |
|---|---|
| 0 – 24 | Low |
| 25 – 49 | Moderate |
| 50 – 74 | High |
| 75 – 100 | Critical |

> ⚠ **DISCLAIMER:** These are **initial design parameters, not scientifically validated** values. The score is a **heuristic estimate**, not a calibrated probability. A low score does not guarantee content is safe; a high score does not guarantee it is malicious.

---

## 14. Research Context

PhishGuard is a university-level research prototype exploring how **explainable AI-adjacent methods** can support phishing awareness training. The design draws on general phishing taxonomy literature but has not been evaluated against specific studies. Future work should:

- Compare indicator weights against published phishing datasets.
- Validate the pre/post quiz instrument against established security-awareness scales.
- Conduct a controlled study with student participants.
- Review any novelty claims against the literature before submission.

---

## 15. Limitations

- **Heuristic only.** No machine learning; detection quality depends on rule quality.
- **No network verification.** URLs are never fetched; domain reputation, certificate validity and WHOIS are not checked.
- **No email header parsing.** Only display name and address fields are analysed.
- **Single-user terminal.** No web interface, no concurrent sessions.
- **SHA-based KDF.** PBKDF2-HMAC-SHA256 is used for accessibility; bcrypt/Argon2 would be stronger.
- **CSV at scale.** CSV files are suitable for demonstration; production use would need a relational database.

---

## 16. Future Enhancements

| Enhancement | Benefit |
|---|---|
| SQLite / PostgreSQL backend | ACID compliance, concurrent access, full-text search |
| Flask / FastAPI web interface | Multi-user, mobile-friendly, REST API |
| Machine-learning classifier | Learned feature weights, improved recall |
| Email header / DKIM / SPF analysis | Richer sender authentication signals |
| VirusTotal / Google Safe Browsing (optional cloud mode) | Real-time URL reputation |
| Literature-validated quiz instrument | Psychometrically sound awareness measurement |
| Longitudinal user tracking | Long-term behaviour change measurement |
| Docker packaging | Reproducible deployment |

---

*PhishGuard v2.0 — Built for university demonstration and research. All examples are fictional. No real credentials are requested or stored.*
