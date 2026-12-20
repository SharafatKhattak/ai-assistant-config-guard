"""AI Assistant Config Guard scanner package."""

from .reveal import Finding, RevealResult, reveal
from .segment import Segment, segment, with_context

__all__ = ["Finding", "RevealResult", "reveal", "Segment", "segment", "with_context"]
