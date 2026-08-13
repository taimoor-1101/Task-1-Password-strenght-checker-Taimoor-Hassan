"""Password Strength Checker -- entropy-based, breach-aware password analysis."""

from .core import PasswordAnalysis, Strength, analyze_password, is_common_password
from .pwned import PwnedResult, check_pwned_password

__all__ = [
    "PasswordAnalysis",
    "Strength",
    "analyze_password",
    "is_common_password",
    "PwnedResult",
    "check_pwned_password",
]

__version__ = "1.0.0"
