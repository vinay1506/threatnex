"""THREATNEX Endpoint Agent — static analysis package.

Provides safe static file inspection (magic-byte file type identification,
bounded entropy calculation, suspicious indicators, deterministic risk scoring)
without ever executing files or uploading complete file contents.
"""

from app.analysis.models import (
    AnalysisFeatures,
    FileTypeResult,
    Indicator,
)

__all__ = [
    "AnalysisFeatures",
    "FileTypeResult",
    "Indicator",
]
