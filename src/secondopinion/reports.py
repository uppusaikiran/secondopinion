"""Read VirusTotal file reports (API v2 or v3 JSON) into one neutral shape."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass(frozen=True)
class Detection:
    engine: str
    label: str | None  # None when the engine did not flag the file
    category: str  # malicious | suspicious | undetected | harmless | unsupported | failure

    @property
    def flagged(self) -> bool:
        return self.category in {"malicious", "suspicious"}


@dataclass
class Report:
    sha256: str | None
    detections: list[Detection]
    first_seen: str | None = None
    last_analysis: str | None = None
    names: list[str] = field(default_factory=list)
    type_description: str | None = None

    @property
    def flagged(self) -> list[Detection]:
        return [d for d in self.detections if d.flagged]

    @property
    def engines(self) -> int:
        return sum(d.category not in {"unsupported", "failure"} for d in self.detections)


def parse(data: dict[str, Any]) -> Report:
    """Accept a v3 `/files/{id}` response (or its `data` / `attributes`), or a v2 report."""
    if "data" in data and isinstance(data["data"], dict):
        data = data["data"]
    attrs = data.get("attributes", data)
    if "last_analysis_results" in attrs:
        return _v3(attrs, data.get("id"))
    if "scans" in data:
        return _v2(data)
    raise ValueError("not a VirusTotal file report (no last_analysis_results or scans)")


def _v3(attrs: dict[str, Any], sha256: str | None) -> Report:
    detections = []
    for engine, r in sorted(attrs["last_analysis_results"].items()):
        category = r.get("category", "undetected")
        category = "unsupported" if category in {"type-unsupported", "timeout"} else category
        detections.append(Detection(r.get("engine_name", engine), r.get("result"), category))
    return Report(
        sha256=attrs.get("sha256", sha256),
        detections=detections,
        first_seen=_date(attrs.get("first_submission_date")),
        last_analysis=_date(attrs.get("last_analysis_date")),
        names=list(attrs.get("names", []))[:10],
        type_description=attrs.get("type_description"),
    )


def _v2(data: dict[str, Any]) -> Report:
    detections = [
        Detection(
            engine,
            r.get("result") if r.get("detected") else None,
            "malicious" if r.get("detected") else "undetected",
        )
        for engine, r in sorted(data["scans"].items())
    ]
    return Report(
        sha256=data.get("sha256"),
        detections=detections,
        first_seen=data.get("first_seen"),
        last_analysis=data.get("scan_date"),
    )


def _date(value: Any) -> str | None:
    if isinstance(value, int | float):
        return datetime.fromtimestamp(value, UTC).date().isoformat()
    return str(value) if value else None
