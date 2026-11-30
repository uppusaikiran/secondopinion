"""secondopinion: a second opinion on antivirus detections."""

from secondopinion.reports import Detection, Report, parse
from secondopinion.verdict import Opinion, assess

__all__ = ["Detection", "Opinion", "Report", "assess", "parse"]
__version__ = "2.0.0"
