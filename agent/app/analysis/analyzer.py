"""THREATNEX Endpoint Agent — static analyzer.

Coordinates feature extraction and produces a structured analysis result for
submission to the backend. The backend performs authoritative rule evaluation;
this analyzer's score/classification are advisory and sent alongside the raw
features for backend verification.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from app.analysis.feature_extractor import FeatureExtractor
from app.analysis.models import AnalysisFeatures


class StaticAnalyzer:
    """Runs safe static analysis on a detected file.

    Responsibilities:
    - Extract features (magic-byte type, bounded entropy, indicators).
    - Compute an advisory risk score and classification.
    - Produce AnalysisFeatures ready for backend submission.

    Does NOT execute files, does NOT upload file contents, and does NOT
    perform network I/O.
    """

    def __init__(self, entropy_limit: int = 64 * 1024):
        self.extractor = FeatureExtractor(entropy_limit=entropy_limit)

    def analyze(
        self,
        *,
        path: Path,
        event_id: str,
        sha256: Optional[str] = None,
        file_size: Optional[int] = None,
    ) -> AnalysisFeatures:
        """Analyze the file at ``path`` and return its features.

        The returned AnalysisFeatures includes the advisory score and
        classification computed locally. The backend recalculates the
        authoritative values from the submitted features.
        """
        return self.extractor.extract(
            path=path,
            event_id=event_id,
            sha256=sha256,
            file_size=file_size,
        )
