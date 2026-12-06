"""
PhishGuard modules package.

Exposes the primary service classes for convenient import by main.py.
"""

from modules.models          import (
    User, Incident, Indicator, InspectionResult,
    StatusHistory, QuizResult, AuditEntry, FeedbackEntry,
)
from modules.storage         import (
    CSVStorage, UserStorage, IncidentStorage, HistoryStorage,
    QuizResultStorage, SimulatedStorage, AuditStorage, FeedbackStorage,
)
from modules.validators      import (
    validate_username, validate_password, validate_url,
    require_non_empty, validate_rating, redact, make_preview,
)
from modules.auth            import AuthService
from modules.risk_engine     import RiskAssessmentEngine
from modules.inspector       import PhishingInspector
from modules.incident_manager import IncidentManager, VALID_STATUSES
from modules.awareness       import AwarenessQuiz, QUESTIONS, CATEGORIES
from modules.training        import TrainingModule, LESSONS
from modules.feedback        import FeedbackManager
from modules.reports         import ReportGenerator
from modules.audit           import AuditLogger

__all__ = [
    # models
    "User", "Incident", "Indicator", "InspectionResult",
    "StatusHistory", "QuizResult", "AuditEntry", "FeedbackEntry",
    # storage
    "CSVStorage", "UserStorage", "IncidentStorage", "HistoryStorage",
    "QuizResultStorage", "SimulatedStorage", "AuditStorage", "FeedbackStorage",
    # validators
    "validate_username", "validate_password", "validate_url",
    "require_non_empty", "validate_rating", "redact", "make_preview",
    # services
    "AuthService", "RiskAssessmentEngine", "PhishingInspector",
    "IncidentManager", "VALID_STATUSES",
    "AwarenessQuiz", "QUESTIONS", "CATEGORIES",
    "TrainingModule", "LESSONS",
    "FeedbackManager", "ReportGenerator", "AuditLogger",
]
