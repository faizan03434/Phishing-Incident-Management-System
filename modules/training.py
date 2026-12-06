"""
training.py — Awareness training lesson content.

Short, self-contained lessons for each quiz category, designed to be
read between a pre-test and a post-test.  The TrainingModule also
provides adaptive recommendations based on a user's susceptibility
profile (weakest category).
"""

from __future__ import annotations

from typing import Dict, List, Optional

# ---------------------------------------------------------------------------
# Lesson content
# ---------------------------------------------------------------------------

LESSONS: Dict[str, Dict] = {
    "URL": {
        "title": "Recognising Suspicious URLs",
        "content": """
  LESSON: Recognising Suspicious URLs
  ═════════════════════════════════════════════════════
  Phishing websites often use deceptive URLs to look legitimate.
  Here is what to look for:

  1. IP ADDRESS INSTEAD OF DOMAIN
     • Legitimate sites use domain names (e.g. example.org).
     • A URL like http://192.168.10.5/login is immediately suspicious.

  2. HTTP INSTEAD OF HTTPS
     • HTTPS encrypts your connection. HTTP does not.
     • However, HTTPS alone does NOT prove a site is legitimate.

  3. LOOKALIKE DOMAINS
     • Attackers register domains like 'examp1e.org' (digit 1 instead of l)
       or 'example-secure-login.com'.
     • Always check the full domain carefully.

  4. EXCESSIVE SUBDOMAINS
     • 'secure.login.bank.update.example.org' — legitimate banks
       use simple domains like 'bank.example.org'.

  5. URL SHORTENERS
     • bit.ly, tinyurl.com, etc. hide the real destination.
     • Hover before clicking; expand short URLs using a safe tool.

  6. SUSPICIOUS KEYWORDS
     • 'login', 'verify', 'secure', 'update', 'confirm' in the URL path
       are common in phishing sites.

  7. PERCENT-ENCODING
     • %2F = '/', %40 = '@'. Phishers use encoding to confuse users.

  GOLDEN RULE: When in doubt, do NOT click. Navigate directly to the
  website by typing the known address.
""",
    },
    "Sender": {
        "title": "Identifying Sender Spoofing",
        "content": """
  LESSON: Identifying Sender Spoofing
  ═════════════════════════════════════════════════════
  Phishers manipulate the 'From' field to impersonate trusted senders.

  1. DISPLAY NAME VS ACTUAL ADDRESS
     • The display name can be ANYTHING — it is not verified.
     • 'ExampleBank <phisher@evil.example.net>' is spoofed.
     • Always click to expand the full sender address.

  2. LOOKALIKE DOMAINS
     • 'examplebank-security.com' is not 'examplebank.com'.
     • Look for extra words, hyphens, or unusual TLDs (.net, .xyz, .info).

  3. FREE EMAIL PROVIDERS
     • Legitimate businesses rarely use Gmail/Yahoo for official comms.
     • 'support@examplebank.gmail.com' is not from ExampleBank.

  4. REPLY-TO TRICKS
     • The 'Reply-To' address can differ from the 'From' address.
     • A reply may go to the attacker, not the apparent sender.

  5. BRAND IMPERSONATION
     • Phishers mimic banks, government agencies, IT support, etc.
     • No authority asks for passwords, PINs or OTPs via email.

  VERIFY: If an email requests urgent action, verify by calling the
  organisation using a number from their OFFICIAL website — never from
  the email itself.
""",
    },
    "Credential": {
        "title": "Protecting Your Credentials",
        "content": """
  LESSON: Protecting Your Credentials
  ═════════════════════════════════════════════════════
  Credential harvesting is the most common phishing goal.

  1. WHAT PHISHERS WANT
     • Passwords, PINs, OTPs, CVV numbers, social security numbers,
       date of birth, security question answers.

  2. WHAT LEGITIMATE ORGANISATIONS NEVER DO
     • Ask for your password via email or SMS.
     • Ask you to reply with your OTP or PIN.
     • Ask for your CVV, full card number or bank password by text.

  3. FAKE LOGIN PAGES
     • Phishing links often lead to pages that look identical to real sites.
     • Check the URL carefully. HTTPS does NOT mean the site is legitimate.

  4. DEFENDING YOURSELF
     • Use unique passwords for each account.
     • Use a reputable password manager.
     • Enable multi-factor authentication (MFA) everywhere possible.
     • Never enter credentials on a page you reached via an email link.
       Navigate to the site directly instead.

  5. IF YOU SUSPECT YOU HAVE BEEN PHISHED
     • Change your password immediately on the real site.
     • Notify your IT / security team.
     • Monitor for unusual account activity.
""",
    },
    "Urgency": {
        "title": "Resisting Urgency and Pressure Tactics",
        "content": """
  LESSON: Resisting Urgency and Pressure Tactics
  ═════════════════════════════════════════════════════
  Social engineers use urgency, fear and reward to override
  careful thinking.

  1. COMMON URGENCY TRIGGERS
     • 'Your account will be closed in 24 hours!'
     • 'Immediate action required!'
     • 'Unauthorised login detected — verify NOW!'

  2. COMMON FEAR TRIGGERS
     • Threats of legal action, fines, arrest, account suspension.
     • 'Failure to respond will result in legal proceedings.'

  3. COMMON REWARD TRIGGERS
     • 'You have won a prize!'
     • 'Exclusive offer — expires in 2 hours!'
     • 'Claim your free gift card before it's gone!'

  4. WHAT TO DO
     • PAUSE. Urgency is a manipulation technique.
     • A genuine emergency will still be genuine 10 minutes later.
     • Verify independently using official contact details.
     • Never call a phone number given in the suspicious message.

  5. WORKPLACE CONTEXT
     • CEO fraud / BEC: a fake executive demands urgent wire transfer.
     • Always verify financial requests through a known secondary channel.
     • A quick phone call can prevent significant loss.
""",
    },
    "Attachment": {
        "title": "Handling Suspicious Attachments",
        "content": """
  LESSON: Handling Suspicious Attachments
  ═════════════════════════════════════════════════════
  Email attachments are a primary malware delivery mechanism.

  1. DANGEROUS FILE TYPES
     • Executables:  .exe, .scr, .bat, .cmd, .ps1, .vbs, .js
     • Archives:     .zip, .rar, .7z, .iso (may contain above)
     • Office macros:.docm, .xlsm, .xlsb, .pptm
     • Double ext:   invoice.pdf.exe — disguised executable

  2. DOUBLE EXTENSIONS
     • Windows hides known extensions by default.
     • 'Invoice.pdf.exe' may appear as 'Invoice.pdf' in Explorer.
     • Always check file properties or enable 'show file extensions'.

  3. MACROS IN OFFICE FILES
     • 'Enable Macros to view the document' is almost always malicious
       when the file arrived unsolicited.
     • Macros can download and execute malware automatically.

  4. WHAT TO DO
     • Do not open unexpected attachments, even from known senders
       (their account may have been compromised).
     • Verify the sender separately before opening.
     • Report suspicious attachments to IT / security without opening.
     • Use an email gateway with attachment scanning if available.

  5. GENERAL PRINCIPLE
     • If you were not expecting an attachment, treat it as suspicious.
""",
    },
}


class TrainingModule:
    """Provides phishing-awareness lessons and adaptive recommendations.

    Parameters
    ----------
    quiz : AwarenessQuiz instance (used to fetch susceptibility profile).
    """

    def __init__(self, quiz) -> None:
        self._quiz = quiz

    def get_lesson(self, category: str) -> Optional[str]:
        """Return the lesson content for *category*, or None if not found."""
        lesson = LESSONS.get(category)
        return lesson["content"] if lesson else None

    def get_all_lessons(self) -> List[str]:
        """Return all lesson contents in order."""
        return [l["content"] for l in LESSONS.values()]

    def get_recommendation(self, username: str) -> str:
        """Return an adaptive training recommendation for the user.

        Uses the susceptibility profile to identify the weakest category
        and suggests targeted practice.
        """
        profile = self._quiz.susceptibility_profile(username)
        if "error" in profile:
            return (
                "Take the pre-test quiz first to generate a personalised "
                "recommendation."
            )
        weakest = profile.get("weakest_category", "Unknown")
        overall = profile.get("overall_level", "Unknown")
        pct     = profile.get("overall_pct", 0.0)
        cat_acc = profile.get("category_accuracy", {})

        lines = [
            f"  Overall level : {overall} ({pct}%)",
            f"  Weakest area  : {weakest}",
            "",
            f"  RECOMMENDATION:",
            f"  Read the '{weakest}' lesson, then take a targeted practice",
            f"  quiz on that category.",
            "",
            "  Category accuracy:",
        ]
        for cat in ["URL", "Sender", "Credential", "Urgency", "Attachment"]:
            acc = cat_acc.get(cat)
            acc_str = f"{acc}%" if acc is not None else "not attempted"
            marker = " ◄ weakest" if cat == weakest else ""
            lines.append(f"    {cat:<12}: {acc_str}{marker}")

        return "\n".join(lines)
