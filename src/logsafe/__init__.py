"""Redact secrets from text before you paste it somewhere else.

The public result is redacted text plus a count per secret type. Matched
secrets are not returned, logged, or sent anywhere.
"""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version

from logsafe.engine import redact
from logsafe.model import Finding, RedactionResult

try:
    __version__ = version("logsafe-redact")
except PackageNotFoundError:
    __version__ = "0.4.0"

__all__ = ["Finding", "RedactionResult", "redact", "__version__"]
