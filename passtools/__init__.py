"""passtools: password strength verifier and secure generator.

Public API re-exports the core building blocks so callers can do
``from passtools import analyze, generate_password``.
"""

from .analyzer import AnalysisResult, analyze
from .generator import GeneratorError, generate_passphrase, generate_password
from .hibp import HibpClient, HibpError

__version__ = "0.1.0"

__all__ = [
    "AnalysisResult",
    "analyze",
    "GeneratorError",
    "generate_password",
    "generate_passphrase",
    "HibpClient",
    "HibpError",
    "__version__",
]
