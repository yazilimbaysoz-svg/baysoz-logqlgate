"""Data model for LogQL parsing and findings.

Built by Baysöz Labs (baysozlabs@proton.me).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    ERROR = "error"
    WARNING = "warning"
    NOTE = "note"


@dataclass(frozen=True)
class Position:
    line: int
    column: int
    offset: int


@dataclass(frozen=True)
class Span:
    start: Position
    end: Position

    def to_dict(self) -> dict[str, Any]:
        return {
            "start": {"line": self.start.line, "column": self.start.column},
            "end": {"line": self.end.line, "column": self.end.column},
        }


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    message: str
    span: Span | None = None
    help: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "message": self.message,
        }
        if self.span is not None:
            out["span"] = self.span.to_dict()
        if self.help:
            out["help"] = self.help
        return out


@dataclass
class LogQLQuery:
    source: str
    kind: str = "unknown"  # log | metric | unknown
    selectors: list["StreamSelector"] = field(default_factory=list)
    pipelines: list["PipelineStage"] = field(default_factory=list)
    has_range: bool = False
    range_duration_seconds: float | None = None
    range_step_seconds: float | None = None
    aggregations: list[str] = field(default_factory=list)
    vector_matching: list[str] = field(default_factory=list)
    group_labels: list[str] = field(default_factory=list)
    unwrap_expr: str | None = None
    offset_seconds: float | None = None


@dataclass
class LabelMatcher:
    label: str
    op: str
    value: str
    span: Span | None = None


@dataclass
class StreamSelector:
    matchers: list[LabelMatcher] = field(default_factory=list)
    span: Span | None = None


@dataclass
class PipelineStage:
    # line_filter|label_filter|parser|format|unwrap|line_format|label_format|decolorize|drop|keep
    kind: str
    op: str = ""
    detail: str = ""
    span: Span | None = None
