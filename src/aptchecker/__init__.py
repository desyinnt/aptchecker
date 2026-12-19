"""APTChecker: tool-augmented multi-agent LLM auditing of Solidity smart contracts."""

__version__ = "2.0.0"

from .models import AuditReport, CriticReview, Finding, RankedFinding  # noqa: E402
from .pipeline import AuditConfig, audit_contract  # noqa: E402

__all__ = ["AuditConfig", "AuditReport", "CriticReview", "Finding", "RankedFinding", "__version__", "audit_contract"]
