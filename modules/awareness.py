"""
awareness.py — Phishing awareness quiz engine.

Provides a bank of ≥20 fictional multiple-choice questions across five
categories (URL, Sender, Credential, Urgency, Attachment).  Supports
pre-test, post-test and targeted (category-specific) attempt types.

All example domains use example.com / example.org / fictional names.
No real organisations are impersonated.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from modules.models import QuizResult
from modules.storage import QuizResultStorage

# ---------------------------------------------------------------------------
# Question bank (≥20 questions, ≥4 per category)
# ---------------------------------------------------------------------------

QUESTIONS: List[Dict] = [
    # ── URL (6 questions) ────────────────────────────────────────────────
    {
        "id": "URL-01",
        "category": "URL",
        "text": (
            "You receive a link: http://192.168.10.5/weblogin/secure?user=abc\n"
            "Which feature is MOST suspicious?"
        ),
        "options": [
            "A. The URL uses HTTP instead of HTTPS.",
            "B. The URL contains an IP address instead of a domain name.",
            "C. The URL has a query string.",
            "D. The URL is quite short.",
        ],
        "answer": "B",
        "explanation": (
            "Legitimate websites use recognisable domain names. An IP address "
            "as the host is a classic phishing technique to avoid domain scrutiny."
        ),
    },
    {
        "id": "URL-02",
        "category": "URL",
        "text": (
            "A link reads: https://secure-login.bank-verify.example.org/account\n"
            "What structural red flag is present?"
        ),
        "options": [
            "A. HTTPS is used, so the link is definitely safe.",
            "B. The domain has many hyphens and subdomains.",
            "C. 'account' appears in the path.",
            "D. No red flag — the link looks normal.",
        ],
        "answer": "B",
        "explanation": (
            "Excessive hyphens and subdomains (e.g. 'secure-login.bank-verify') "
            "are common in phishing domains designed to look official at a glance."
        ),
    },
    {
        "id": "URL-03",
        "category": "URL",
        "text": (
            "You hover over a link labelled 'Click here' and see:\n"
            "https://bit.ly/3xAbc12\n"
            "Why is this suspicious?"
        ),
        "options": [
            "A. HTTPS is used so it must be safe.",
            "B. URL shorteners hide the real destination.",
            "C. The label is 'Click here', which is unusual.",
            "D. It is not suspicious at all.",
        ],
        "answer": "B",
        "explanation": (
            "URL shorteners mask the final destination. A phisher can disguise "
            "a malicious URL behind a short link."
        ),
    },
    {
        "id": "URL-04",
        "category": "URL",
        "text": (
            "You see a link: https://www.example.com%2Flogin%40secure\n"
            "What technique does this use?"
        ),
        "options": [
            "A. HTTPS encryption.",
            "B. Standard URL parameters.",
            "C. Percent-encoding to disguise characters in the URL.",
            "D. A subdomain for security.",
        ],
        "answer": "C",
        "explanation": (
            "Phishers use percent-encoding (%2F = '/', %40 = '@') to obfuscate "
            "the true structure of a URL and confuse users and filters."
        ),
    },
    {
        "id": "URL-05",
        "category": "URL",
        "text": (
            "A link contains the domain: www.secure.examplebank.login.example.org\n"
            "How many subdomains does this host have?"
        ),
        "options": [
            "A. 1",
            "B. 2",
            "C. 3",
            "D. 4",
        ],
        "answer": "D",
        "explanation": (
            "The host 'www.secure.examplebank.login.example.org' has four "
            "subdomains: www, secure, examplebank, login — a hallmark of "
            "phishing domains designed to look like a legitimate bank."
        ),
    },
    {
        "id": "URL-06",
        "category": "URL",
        "text": "Which URL is LEAST likely to be a phishing attempt?",
        "options": [
            "A. http://192.0.2.1/update",
            "B. https://tinyurl.com/phish99",
            "C. https://www.example.org/help/faq",
            "D. https://login-verify.secure-example.example.com/account",
        ],
        "answer": "C",
        "explanation": (
            "https://www.example.org/help/faq uses HTTPS, a recognisable domain, "
            "and an ordinary path. The others use an IP, a shortener, or "
            "suspicious subdomains and hyphens."
        ),
    },

    # ── Sender (5 questions) ─────────────────────────────────────────────
    {
        "id": "SND-01",
        "category": "Sender",
        "text": (
            "An email shows:\n"
            "  From: ExampleBank Security <noreply@update-service.example.net>\n"
            "What is suspicious?"
        ),
        "options": [
            "A. 'noreply' in the address.",
            "B. The display name says 'ExampleBank' but the domain is 'update-service.example.net'.",
            "C. The email uses a .net domain.",
            "D. Nothing is suspicious.",
        ],
        "answer": "B",
        "explanation": (
            "Display-name spoofing: the visible name suggests a legitimate bank "
            "but the actual sending domain is unrelated."
        ),
    },
    {
        "id": "SND-02",
        "category": "Sender",
        "text": (
            "You receive an email that appears to be from 'IT Support'.\n"
            "The sender address is: support@it-helpdesk.example.xyz\n"
            "Your company domain is example.org. What should you do?"
        ),
        "options": [
            "A. Reply with your password because IT Support sent it.",
            "B. Click the link to avoid account suspension.",
            "C. Verify with IT Support via a known, trusted channel before acting.",
            "D. Forward to all colleagues.",
        ],
        "answer": "C",
        "explanation": (
            "The sender domain does not match the company domain. Always verify "
            "unexpected IT requests through a known phone number or internal channel."
        ),
    },
    {
        "id": "SND-03",
        "category": "Sender",
        "text": (
            "Which of the following sender addresses is MOST suspicious for an "
            "email claiming to be from 'ExampleShop'?"
        ),
        "options": [
            "A. noreply@exampleshop.example.com",
            "B. orders@exampleshop.example.org",
            "C. support@exampleshop-secure.example.net",
            "D. returns@exampleshop.example.com",
        ],
        "answer": "C",
        "explanation": (
            "'exampleshop-secure.example.net' uses a hyphenated variant of the "
            "legitimate domain — a common spoofing technique."
        ),
    },
    {
        "id": "SND-04",
        "category": "Sender",
        "text": (
            "An email arrives with display name 'Example Revenue Service' "
            "but the reply-to address is 'refund@example-claims.example.org'.\n"
            "What is this an example of?"
        ),
        "options": [
            "A. Normal email routing.",
            "B. Display-name spoofing combined with a lookalike domain.",
            "C. Secure government communication.",
            "D. Automated newsletter.",
        ],
        "answer": "B",
        "explanation": (
            "Claiming to be a revenue authority using a lookalike domain is a "
            "classic social-engineering / impersonation technique."
        ),
    },
    {
        "id": "SND-05",
        "category": "Sender",
        "text": (
            "True or False: If an email arrives with a padlock icon in your "
            "email client, the sender is definitely legitimate."
        ),
        "options": [
            "A. True — the padlock confirms legitimacy.",
            "B. False — the padlock shows the connection is encrypted, not that the sender is genuine.",
            "C. True — padlocks are only given to verified senders.",
            "D. False — padlocks are only decorative.",
        ],
        "answer": "B",
        "explanation": (
            "Encryption icons (TLS padlock) indicate the message was delivered "
            "securely, NOT that the sender's identity is genuine. Phishers can "
            "also send over TLS."
        ),
    },

    # ── Credential (5 questions) ─────────────────────────────────────────
    {
        "id": "CRD-01",
        "category": "Credential",
        "text": (
            "An SMS reads: 'EXAMPLE BANK: Unusual activity detected. "
            "Reply with your PIN to unlock your account.'\n"
            "What should you do?"
        ),
        "options": [
            "A. Reply with your PIN immediately.",
            "B. Never share your PIN via SMS; contact the bank directly.",
            "C. Ignore and do nothing.",
            "D. Forward the SMS to 10 friends.",
        ],
        "answer": "B",
        "explanation": (
            "Legitimate banks never ask for your PIN, password or OTP via SMS. "
            "Contact the bank using a number from their official website."
        ),
    },
    {
        "id": "CRD-02",
        "category": "Credential",
        "text": (
            "An email asks you to 'confirm your identity' by entering your "
            "username, password, and date of birth on a linked form.\n"
            "This is an example of:"
        ),
        "options": [
            "A. Normal account verification.",
            "B. Credential harvesting — a phishing technique.",
            "C. Two-factor authentication.",
            "D. Routine security audit.",
        ],
        "answer": "B",
        "explanation": (
            "Requesting multiple pieces of sensitive information via email and "
            "an external form is classic credential harvesting phishing."
        ),
    },
    {
        "id": "CRD-03",
        "category": "Credential",
        "text": (
            "Which of these is a legitimate request a real company would make?"
        ),
        "options": [
            "A. 'Reply with your password to verify your account.'",
            "B. 'Enter your CVV number to confirm your identity.'",
            "C. 'Visit our website and log in to manage your account.'",
            "D. 'Text us your OTP for account security.'",
        ],
        "answer": "C",
        "explanation": (
            "Directing you to their official website to log in is normal. "
            "Asking for passwords, CVVs or OTPs via email/SMS is always suspicious."
        ),
    },
    {
        "id": "CRD-04",
        "category": "Credential",
        "text": (
            "You land on a page asking for your email, password, and social "
            "security number 'to prevent account closure'. "
            "The URL is https://secure-example.example.net/verify\n"
            "What should you do?"
        ),
        "options": [
            "A. Fill in the form — HTTPS means it's safe.",
            "B. Close the page; HTTPS does not validate the site's intent.",
            "C. Enter only your email, not the rest.",
            "D. Submit and then change your password later.",
        ],
        "answer": "B",
        "explanation": (
            "HTTPS only encrypts the connection; it does not prove the site is "
            "legitimate. Never enter credentials on unexpected forms."
        ),
    },
    {
        "id": "CRD-05",
        "category": "Credential",
        "text": (
            "What is the BEST way to avoid credential phishing?"
        ),
        "options": [
            "A. Use the same password everywhere so you remember it.",
            "B. Click links in emails and check if the site looks real.",
            "C. Use unique passwords, a password manager, and MFA where possible.",
            "D. Never use online banking.",
        ],
        "answer": "C",
        "explanation": (
            "Unique passwords limit the damage if one is stolen. MFA means an "
            "attacker needs more than just your password."
        ),
    },

    # ── Urgency (4 questions) ────────────────────────────────────────────
    {
        "id": "URG-01",
        "category": "Urgency",
        "text": (
            "An email subject line reads: "
            "'URGENT: Your account will be CLOSED in 24 hours!'\n"
            "What social-engineering technique is being used?"
        ),
        "options": [
            "A. Personalisation.",
            "B. Creating a false sense of urgency to override careful thinking.",
            "C. Technical deception.",
            "D. Reward baiting.",
        ],
        "answer": "B",
        "explanation": (
            "Artificial urgency ('URGENT', '24 hours') is designed to bypass "
            "rational analysis and push the recipient into acting immediately."
        ),
    },
    {
        "id": "URG-02",
        "category": "Urgency",
        "text": (
            "You receive: 'Congratulations! You have been selected to receive "
            "a £500 gift card. Claim it NOW before it expires in 2 hours!'\n"
            "What TWO techniques are combined here?"
        ),
        "options": [
            "A. Personalisation and encryption.",
            "B. Reward baiting and artificial urgency.",
            "C. Sender spoofing and impersonation.",
            "D. URL obfuscation and attachment delivery.",
        ],
        "answer": "B",
        "explanation": (
            "Promising a reward (gift card) while creating urgency ('2 hours') "
            "are two classic social-engineering techniques used together."
        ),
    },
    {
        "id": "URG-03",
        "category": "Urgency",
        "text": (
            "A message threatens: 'Failure to respond within 48 hours will "
            "result in legal action against you.'\n"
            "How should you respond?"
        ),
        "options": [
            "A. Respond immediately to avoid legal trouble.",
            "B. Pause; legitimate legal notices come through official channels, not email threats.",
            "C. Call the number in the email.",
            "D. Click the link to view the legal document.",
        ],
        "answer": "B",
        "explanation": (
            "Fear of legal consequences is a classic pressure tactic. "
            "Real legal notices do not arrive as unsolicited emails demanding "
            "immediate online action."
        ),
    },
    {
        "id": "URG-04",
        "category": "Urgency",
        "text": (
            "Which of these subject lines is LEAST likely to be phishing?"
        ),
        "options": [
            "A. 'FINAL WARNING: Your account has been compromised!'",
            "B. 'Your monthly statement is ready to view.'",
            "C. 'You have 1 hour to claim your free prize!'",
            "D. 'Immediate action required: Verify your identity now.'",
        ],
        "answer": "B",
        "explanation": (
            "A routine notification ('monthly statement is ready') is mundane "
            "and does not apply pressure. The others all use urgency or reward tactics."
        ),
    },

    # ── Attachment (4 questions) ─────────────────────────────────────────
    {
        "id": "ATT-01",
        "category": "Attachment",
        "text": (
            "You receive an email with an attachment named "
            "'Invoice_2024.pdf.exe'. What is dangerous about this?"
        ),
        "options": [
            "A. PDF files are always dangerous.",
            "B. It uses a double extension to disguise an executable as a PDF.",
            "C. 'Invoice' is a suspicious word.",
            "D. Nothing — .exe files are safe.",
        ],
        "answer": "B",
        "explanation": (
            "Double extensions (file.pdf.exe) trick users into thinking the "
            "file is a PDF when it is actually an executable that could run "
            "malware."
        ),
    },
    {
        "id": "ATT-02",
        "category": "Attachment",
        "text": (
            "Which of these attachment types is MOST likely to be used to "
            "deliver malware via email?"
        ),
        "options": [
            "A. plain.txt",
            "B. report.xlsx.scr",
            "C. photo.jpg",
            "D. readme.md",
        ],
        "answer": "B",
        "explanation": (
            ".scr is a screensaver / executable format. 'report.xlsx.scr' "
            "uses a double extension to disguise it as a spreadsheet."
        ),
    },
    {
        "id": "ATT-03",
        "category": "Attachment",
        "text": (
            "An unexpected email from an unknown sender contains a .zip "
            "archive. What is the safest action?"
        ),
        "options": [
            "A. Open it — zip files are just compressed folders.",
            "B. Do not open it; report it to your IT/security team.",
            "C. Open it only if the zip is small.",
            "D. Forward it to colleagues to check.",
        ],
        "answer": "B",
        "explanation": (
            "Zip archives from unknown senders may contain malware. "
            "Report rather than open."
        ),
    },
    {
        "id": "ATT-04",
        "category": "Attachment",
        "text": (
            "A macro-enabled Office file (e.g. .xlsm, .docm) arrives in your "
            "inbox. The email urges you to 'Enable Macros to view the content'.\n"
            "What should you do?"
        ),
        "options": [
            "A. Enable macros — otherwise you can't read it.",
            "B. Do not enable macros; this is a common malware delivery method.",
            "C. Enable macros only if the email looks official.",
            "D. Save the file and open it later.",
        ],
        "answer": "B",
        "explanation": (
            "Enabling macros in an unexpected Office file is one of the most "
            "common ways malware is delivered via phishing emails."
        ),
    },
]

# Category labels (must match question category fields)
CATEGORIES = ["URL", "Sender", "Credential", "Urgency", "Attachment"]

# Performance levels
PERFORMANCE_LEVELS = [
    (90, "Expert"),
    (70, "Proficient"),
    (50, "Developing"),
    (0,  "Needs Improvement"),
]


def _performance_level(percentage: float) -> str:
    for threshold, label in PERFORMANCE_LEVELS:
        if percentage >= threshold:
            return label
    return "Needs Improvement"


class AwarenessQuiz:
    """Runs multiple-choice phishing-awareness quizzes and stores results.

    Parameters
    ----------
    result_storage : QuizResultStorage instance.
    """

    def __init__(self, result_storage: QuizResultStorage) -> None:
        self._store = result_storage

    def get_questions_for(
        self,
        attempt_type: str,
        category: Optional[str] = None,
    ) -> List[Dict]:
        """Return the question set for a given attempt type.

        Parameters
        ----------
        attempt_type : 'pre', 'post', or 'targeted'.
        category     : If 'targeted', restrict to this category.
        """
        if attempt_type == "targeted" and category:
            qs = [q for q in QUESTIONS if q["category"] == category]
        else:
            qs = list(QUESTIONS)  # full bank for pre / post
        return qs

    def score_attempt(
        self,
        username:     str,
        attempt_type: str,
        answers:      Dict[str, str],
        category:     Optional[str] = None,
    ) -> QuizResult:
        """Score a completed quiz and persist the result.

        Parameters
        ----------
        username     : Who took the quiz.
        attempt_type : 'pre', 'post', or 'targeted'.
        answers      : Dict mapping question ID → selected option letter.
        category     : For targeted attempts, the targeted category.

        Returns
        -------
        QuizResult with full scores.
        """
        questions    = self.get_questions_for(attempt_type, category)
        correct      = 0
        cat_scores: Dict[str, List[int]] = {c: [0, 0] for c in CATEGORIES}

        for q in questions:
            cat = q["category"]
            cat_scores.setdefault(cat, [0, 0])
            cat_scores[cat][1] += 1
            if answers.get(q["id"], "").upper() == q["answer"].upper():
                correct += 1
                cat_scores[cat][0] += 1

        total      = len(questions)
        percentage = round((correct / total) * 100, 2) if total else 0.0
        level      = _performance_level(percentage)

        result = QuizResult(
            result_id=uuid.uuid4().hex,
            username=username,
            attempt_type=attempt_type,
            timestamp=datetime.now(timezone.utc).isoformat(),
            score=correct,
            total=total,
            percentage=percentage,
            performance_level=level,
            scores_by_category=json.dumps(cat_scores),
        )
        self._store.append_row(QuizResultStorage.to_row(result))
        return result

    def get_results_for_user(self, username: str) -> List[QuizResult]:
        """Return all quiz attempts for a user (oldest first)."""
        rows = self._store.find_by("username", username)
        return [QuizResultStorage.from_row(r) for r in rows]

    def get_all_results(self) -> List[QuizResult]:
        """Return all quiz results."""
        return [QuizResultStorage.from_row(r) for r in self._store.read_all_rows()]

    def susceptibility_profile(self, username: str) -> Dict:
        """Compute a human susceptibility profile for a user.

        Returns a dict with:
          - category_accuracy : {category: percentage}
          - weakest_category  : str
          - overall_level     : str
          - best_attempt_type : str (pre/post/targeted)
        """
        results = self.get_results_for_user(username)
        if not results:
            return {"error": "No quiz results found for this user."}

        # Aggregate per-category across all attempts
        cat_correct: Dict[str, int] = {c: 0 for c in CATEGORIES}
        cat_total:   Dict[str, int] = {c: 0 for c in CATEGORIES}

        for res in results:
            try:
                cat_data = json.loads(res.scores_by_category)
            except (json.JSONDecodeError, TypeError):
                continue
            for cat, counts in cat_data.items():
                if isinstance(counts, list) and len(counts) == 2:
                    cat_correct[cat] = cat_correct.get(cat, 0) + counts[0]
                    cat_total[cat]   = cat_total.get(cat, 0)   + counts[1]

        accuracy: Dict[str, float] = {}
        for cat in CATEGORIES:
            if cat_total.get(cat, 0) > 0:
                accuracy[cat] = round(
                    (cat_correct[cat] / cat_total[cat]) * 100, 1
                )
            else:
                accuracy[cat] = None  # type: ignore[assignment]

        valid = {k: v for k, v in accuracy.items() if v is not None}
        weakest = min(valid, key=valid.get) if valid else "Unknown"
        overall_pct = (
            round((sum(cat_correct.values()) / sum(cat_total.values())) * 100, 1)
            if sum(cat_total.values()) > 0 else 0.0
        )
        return {
            "category_accuracy": accuracy,
            "weakest_category":  weakest,
            "overall_level":     _performance_level(overall_pct),
            "overall_pct":       overall_pct,
        }

    def pre_post_comparison(
        self, username: str
    ) -> Dict:
        """Compare the most recent pre-test with the most recent post-test.

        Returns a dict describing the improvement (or notes which is missing).
        """
        results = self.get_results_for_user(username)
        pre_attempts  = [r for r in results if r.attempt_type == "pre"]
        post_attempts = [r for r in results if r.attempt_type == "post"]

        pre  = pre_attempts[-1]  if pre_attempts  else None
        post = post_attempts[-1] if post_attempts else None

        if pre is None and post is None:
            return {"error": "No pre or post test results found."}
        if pre is None:
            return {
                "pre_score": None,
                "post_score": post.percentage,
                "improvement": None,
                "note": "Pre-test result not found — comparison unavailable.",
            }
        if post is None:
            return {
                "pre_score": pre.percentage,
                "post_score": None,
                "improvement": None,
                "note": "Post-test result not found — take the post-test to see improvement.",
            }

        improvement = round(post.percentage - pre.percentage, 2)
        return {
            "pre_score":    pre.percentage,
            "post_score":   post.percentage,
            "improvement":  improvement,
            "note":         (
                f"Improvement: +{improvement}%" if improvement >= 0
                else f"Change: {improvement}%"
            ),
            "pre_level":    pre.performance_level,
            "post_level":   post.performance_level,
        }
