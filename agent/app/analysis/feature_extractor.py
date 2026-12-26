"""THREATNEX Endpoint Agent — feature extraction for static analysis.

Orchestrates magic-byte file type identification, bounded entropy calculation,
and indicator evaluation into a structured set of analysis features. Files are
never executed; only bounded portions are read.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from app.analysis.entropy import entropy_of_file
from app.analysis.file_type import identify_file_type
from app.analysis.indicators import evaluate_indicators
from app.analysis.models import AnalysisFeatures, FileTypeResult
from app.analysis.scoring import apply_scoring


class FeatureExtractor:
    """Extracts static analysis features from a file without executing it.

    Reads only the file header (for magic bytes) and a bounded sample (for
    entropy). Never loads the entire file into memory.
    """

    def __init__(self, entropy_limit: int = 64 * 1024):
        self.entropy_limit = entropy_limit

    def extract(
        self,
        *,
        path: Path,
        event_id: str,
        sha256: Optional[str] = None,
        file_size: Optional[int] = None,
    ) -> AnalysisFeatures:
        """Extract all analysis features for the file at ``path``.

        Args:
            path: Path to the file to inspect.
            event_id: The file.detected.v1 event id this analysis references.
            sha256: Optional pre-computed SHA-256.
            file_size: Optional pre-computed file size (bytes). If not
                provided, it is read from the filesystem.

        Returns:
            An AnalysisFeatures instance with type, entropy, indicators,
            score, and classification populated.
        """
        # Resolve size if not provided.
        if file_size is None:
            try:
                file_size = path.stat().st_size
            except (FileNotFoundError, PermissionError, OSError):
                file_size = 0

        # Magic-byte file type identification (reads only the header).
        file_type_result: FileTypeResult = identify_file_type(path)

        # Bounded entropy calculation.
        entropy: Optional[float] = entropy_of_file(path, limit=self.entropy_limit)

        # Declared extension (lowercase, without leading dot).
        extension = path.suffix.lower()[1:] if path.suffix else ""

        # Evaluate detection rules.
        indicators = evaluate_indicators(
            file_type=file_type_result,
            file_name=path.name,
            file_path=str(path),
            extension=extension,
            entropy=entropy,
            file_size=file_size,
        )

        # Deterministic scoring.
        score, classification, explanation = apply_scoring(
            indicators,
            file_type_name=file_type_result.name,
            has_evidence=file_type_result.category != "unknown",
        )

        return AnalysisFeatures(
            event_id=event_id,
            sha256=sha256,
            file_type=file_type_result.name,
            file_type_mime=file_type_result.mime_type,
            file_type_category=file_type_result.category,
            file_size=file_size,
            extension=extension,
            entropy=entropy,
            file_name=path.name,
            file_path=str(path),
            indicators=indicators,
            score=score,
            classification=classification,
            explanation=explanation,
        )
