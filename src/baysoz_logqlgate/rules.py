"""Deterministic static rules for LogQL queries.

Built by Baysöz Labs (baysozlabs@proton.me).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .model import Finding, LogQLQuery, Severity
from .parser import RANGE_AGGS, UNWRAP_AGGS, ParseError, parse_logql


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: Severity
    description: str


RULES: dict[str, Rule] = {
    "LGQ001": Rule("LGQ001", Severity.ERROR, "Query must parse as valid LogQL."),
    "LGQ002": Rule("LGQ002", Severity.ERROR, "Stream selector must not be empty."),
    "LGQ003": Rule(
        "LGQ003", Severity.WARNING, "Selector should include at least one positive equality matcher."
    ),
    "LGQ004": Rule(
        "LGQ004", Severity.WARNING, "Avoid regex-only selectors without an equality anchor."
    ),
    "LGQ005": Rule("LGQ005", Severity.WARNING, "Range vector duration is too small (< 1m) and may be noisy/expensive."),
    "LGQ006": Rule("LGQ006", Severity.WARNING, "Range vector duration is very large (> 24h) and may be expensive."),
    "LGQ007": Rule("LGQ007", Severity.ERROR, "Metric range aggregation requires a range vector."),
    "LGQ008": Rule(
        "LGQ008", Severity.ERROR, "unwrap is only valid with unwrap-capable range aggregations."
    ),
    "LGQ009": Rule(
        "LGQ009", Severity.WARNING, "unwrap used without numeric conversion; ensure numeric label."
    ),
    "LGQ010": Rule("LGQ010", Severity.ERROR, "Range vector selector must not be empty."),
    "LGQ011": Rule(
        "LGQ011", Severity.WARNING, "Line filter uses very broad empty or single-char pattern."
    ),
    "LGQ012": Rule(
        "LGQ012", Severity.ERROR, "Regex line/label filter contains invalid regular expression."
    ),
    "LGQ013": Rule(
        "LGQ013", Severity.WARNING, "High-cardinality label in grouping may explode series."
    ),
    "LGQ014": Rule(
        "LGQ014", Severity.WARNING, "Query has no line/label filters; may scan excessive volume."
    ),
    "LGQ015": Rule(
        "LGQ015", Severity.NOTE, "Prefer label filters over line regex for structured streams."
    ),
    "LGQ016": Rule("LGQ016", Severity.ERROR, "Duplicate identical matcher in selector."),
    "LGQ017": Rule(
        "LGQ017", Severity.WARNING, "Negative-only selector matchers can force broad scans."
    ),
    "LGQ018": Rule("LGQ018", Severity.WARNING, "Offset is very large (>7d) and may indicate unintended query window."),
    "LGQ019": Rule(
        "LGQ019", Severity.WARNING, "Nested/complex aggregation; verify semantics."
    ),
    "LGQ020": Rule(
        "LGQ020", Severity.WARNING, "Using __name__ in selector is unusual for LogQL streams."
    ),
}

HIGH_CARD_LABELS = {
    "request_id", "req_id", "trace_id", "traceid", "span_id", "spanid",
    "session_id", "sessionid", "user_id", "userid", "email", "ip", "client_ip",
    "path", "uri", "url", "query", "body", "uuid", "pod_ip",
}


def _rule(rule_id: str, message: str, *, span=None, help_text: str = "") -> Finding:
    rule = RULES[rule_id]
    return Finding(
        rule_id=rule.rule_id,
        severity=rule.severity,
        message=message,
        span=span,
        help=help_text or rule.description,
    )


def analyze_source(source: str) -> tuple[LogQLQuery | None, list[Finding]]:
    findings: list[Finding] = []
    try:
        query = parse_logql(source)
    except ParseError as e:
        # build a minimal span
        from .model import Position, Span

        pos = e.position
        end = Position(line=pos.line, column=pos.column + 1, offset=pos.offset + 1)
        span = Span(start=pos, end=end)
        findings.append(
            _rule(
                "LGQ001",
                f"Parse error: {e.message}",
                span=span,
                help_text="Fix the LogQL syntax.",
            )
        )
        return None, findings
    except Exception as e:  # defensive: parser should raise ParseError
        from .model import Position, Span

        span = Span(start=Position(1, 1, 0), end=Position(1, 2, 1))
        findings.append(_rule("LGQ001", f"Parse error: {e}", span=span))
        return None, findings

    findings.extend(_analyze_query(query))
    return query, findings


def _analyze_query(q: LogQLQuery) -> list[Finding]:
    out: list[Finding] = []

    # LGQ002/LGQ003/LGQ004/LGQ016/LGQ017/LGQ020/LGQ010
    for sel in q.selectors:
        if not sel.matchers:
            out.append(
                _rule(
                    "LGQ002",
                    "Empty selector '{}' matches all streams and is unsafe/costly.",
                    span=sel.span,
                    help_text='Add at least one stable stream label matcher, e.g. {app="api"}.',
                )
            )
            if q.has_range:
                out.append(
                    _rule(
                        "LGQ010",
                        "Range vector used with an empty selector.",
                        span=sel.span,
                        help_text="Add a non-empty stream selector before the range vector.",
                    )
                )
            continue
        seen: set[tuple[str, str, str]] = set()
        has_positive_eq = False
        has_positive = False
        all_negative = True
        for m in sel.matchers:
            key = (m.label, m.op, m.value)
            if key in seen:
                out.append(
                    _rule(
                        "LGQ016",
                        f"Duplicate matcher {m.label}{m.op}{m.value!r}.",
                        span=m.span,
                        help_text="Remove duplicate matchers.",
                    )
                )
            seen.add(key)
            if m.op == "=":
                has_positive_eq = True
                has_positive = True
                all_negative = False
            elif m.op == "=~":
                has_positive = True
                all_negative = False
            elif m.op in {"!=", "!~"}:
                pass
            if m.label == "__name__":
                out.append(
                    _rule(
                        "LGQ020",
                        "__name__ is not a normal Loki stream label.",
                        span=m.span,
                        help_text="Use stream labels such as app, job, namespace, service_name.",
                    )
                )
        if not has_positive_eq:
            out.append(
                _rule(
                    "LGQ003",
                    "Selector has no positive equality matcher (=).",
                    span=sel.span,
                    help_text='Add an equality matcher like {job="api"} to anchor the stream.',
                )
            )
        if has_positive and not has_positive_eq:
            out.append(
                _rule(
                    "LGQ004",
                    "Selector relies on regex matchers without an equality anchor.",
                    span=sel.span,
                    help_text="Prefer a stable '=' matcher plus optional regex filters.",
                )
            )
        if all_negative:
            out.append(
                _rule(
                    "LGQ017",
                    "Selector contains only negative matchers.",
                    span=sel.span,
                    help_text="Add at least one positive matcher to constrain the stream set.",
                )
            )

    # LGQ005/LGQ006
    if q.range_duration_seconds is not None:
        if q.range_duration_seconds < 60:
            out.append(
                _rule(
                    "LGQ005",
                    f"Range duration {q.range_duration_seconds:g}s is under 60s.",
                    help_text="Use >=1m unless you intentionally need very fine resolution.",
                )
            )
        if q.range_duration_seconds > 24 * 3600:
            out.append(
                _rule(
                    "LGQ006",
                    f"Range duration {q.range_duration_seconds:g}s exceeds 24h.",
                    help_text="Large ranges increase query cost; split or reduce window.",
                )
            )

    # LGQ007: range aggregation without range
    for agg in q.aggregations:
        if agg in RANGE_AGGS and not q.has_range:
            out.append(
                _rule(
                    "LGQ007",
                    f"Aggregation '{agg}' requires a range vector like [5m].",
                    help_text="Add a [<duration>] range selector to the log selector.",
                )
            )

    # LGQ008/LGQ009
    has_unwrap = any(p.kind == "unwrap" for p in q.pipelines)
    if has_unwrap:
        # valid only when an unwrap-capable range agg is present
        if not any(a in UNWRAP_AGGS for a in q.aggregations):
            out.append(
                _rule(
                    "LGQ008",
                    "unwrap used but no unwrap-capable range aggregation is present.",
                    help_text=(
                        "Use unwrap with avg_over_time/sum_over_time/min_over_time/"
                        "max_over_time/quantile_over_time/etc."
                    ),
                )
            )
        # LGQ009: no conversion
        has_conversion = any(
            p.kind == "unwrap" and p.op in {"bytes", "duration", "duration_seconds"}
            for p in q.pipelines
        )
        if not has_conversion:
            out.append(
                _rule(
                    "LGQ009",
                    "unwrap has no explicit numeric conversion.",
                    help_text=(
                        "Consider unwrap bytes(...) / duration(...) / duration_seconds(...) "
                        "when applicable."
                    ),
                )
            )

    # LGQ011
    for p in q.pipelines:
        if p.kind == "line_filter":
            if p.detail == "" or (len(p.detail) == 1 and p.detail not in {" ", "\t"}):
                out.append(
                    _rule(
                        "LGQ011",
                        f"Line filter {p.op} {p.detail!r} is too broad.",
                        span=p.span,
                        help_text="Use a selective filter string.",
                    )
                )
            # LGQ012 for regex filters
            if p.op in {"|~", "!~"}:
                try:
                    re.compile(p.detail)
                except re.error as e:
                    out.append(
                        _rule(
                            "LGQ012",
                            f"Invalid regex in line filter: {e}",
                            span=p.span,
                            help_text="Fix the regular expression.",
                        )
                    )
        if p.kind == "label_filter":
            # try to detect regex usage: =~ or !~
            for m in re.finditer(r"(=~|!~)\s*\"((?:\\.|[^\"])*)\"", p.detail):
                pat = m.group(2)
                try:
                    re.compile(pat)
                except re.error as e:
                    out.append(
                        _rule(
                            "LGQ012",
                            f"Invalid regex in label filter: {e}",
                            span=p.span,
                            help_text="Fix the regular expression.",
                        )
                    )
            # also backtick
            for m in re.finditer(r"(=~|!~)\s*`([^`]*)`", p.detail):
                pat = m.group(2)
                try:
                    re.compile(pat)
                except re.error as e:
                    out.append(
                        _rule(
                            "LGQ012",
                            f"Invalid regex in label filter: {e}",
                            span=p.span,
                            help_text="Fix the regular expression.",
                        )
                    )

    # LGQ013
    for label in q.group_labels:
        if label.lower() in HIGH_CARD_LABELS:
            out.append(
                _rule(
                    "LGQ013",
                    f"Grouping by high-cardinality label '{label}' may explode series.",
                    help_text=(
                        "Group by stable low-cardinality labels "
                        "(service, namespace, job, level)."
                    ),
                )
            )

    # LGQ014
    has_selector_anchor = any(any(m.op == "=" for m in s.matchers) for s in q.selectors)
    has_filters = any(p.kind in {"line_filter", "label_filter"} for p in q.pipelines)
    if has_selector_anchor and not has_filters and not q.has_range and q.kind == "log":
        out.append(
            _rule(
                "LGQ014",
                "Log query has no line/label filter and no range aggregation.",
                help_text="Add a line/label filter to limit scanned logs, or confirm intent.",
            )
        )

    # LGQ015
    regex_line_filters = [
        p
        for p in q.pipelines
        if p.kind == "line_filter" and p.op in {"|~", "!~"}
    ]
    has_parser = any(p.kind == "parser" for p in q.pipelines)
    if regex_line_filters and not has_parser:
        out.append(
            _rule(
                "LGQ015",
                "Regex line filter used without parser/structured label extraction.",
                help_text="For structured logs, prefer parser + label filter for clarity.",
            )
        )

    # LGQ018
    if q.offset_seconds is not None and q.offset_seconds > 7 * 24 * 3600:
        out.append(
            _rule(
                "LGQ018",
                f"Offset {q.offset_seconds:g}s is greater than 7 days.",
                help_text="Large offsets can be expensive/confusing; confirm intent.",
            )
        )

    # LGQ019
    if len(q.aggregations) > 2:
        out.append(
            _rule(
                "LGQ019",
                "Query contains multiple nested aggregations; verify semantics.",
                help_text="Simplify or confirm the aggregation nesting is intended.",
            )
        )

    return out


def analyze_paths(paths: list[str]) -> list[dict]:
    """Analyze files; each file may contain one query per line (ignoring blanks/comments)."""
    from pathlib import Path

    results: list[dict] = []
    for name in paths:
        p = Path(name)
        text = p.read_text(encoding="utf-8")
        queries = _split_queries(text)
        file_findings: list[dict] = []
        for idx, (line_no, qtext) in enumerate(queries, start=1):
            _, findings = analyze_source(qtext)
            for f in findings:
                d = f.to_dict()
                d["query_index"] = idx
                d["query_line"] = line_no
                d["query"] = qtext
                file_findings.append(d)
        results.append({
            "file": str(p),
            "queries": len(queries),
            "findings": file_findings,
            "ok": not any(x["severity"] == "error" for x in file_findings),
        })
    return results


def _split_queries(text: str) -> list[tuple[int, str]]:
    # Support: one query per line, or fenced blocks separated by blank lines.
    # Also support '---' separators.
    lines = text.splitlines()
    # if any line contains '{' or typical logql and there are '---' separators, split by separators
    if any(line.strip() == "---" for line in lines):
        blocks: list[tuple[int, str]] = []
        buf: list[str] = []
        start = 1
        for i, line in enumerate(lines, start=1):
            if line.strip() == "---":
                if buf:
                    blocks.append((start, "\n".join(buf).strip()))
                    buf = []
                start = i + 1
                continue
            if not buf and not line.strip():
                start = i + 1
                continue
            if not buf:
                start = i
            buf.append(line)
        if buf:
            blocks.append((start, "\n".join(buf).strip()))
        return [(ln, q) for ln, q in blocks if q and not q.lstrip().startswith("#")]
    # default: line-based
    out: list[tuple[int, str]] = []
    for i, line in enumerate(lines, start=1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        out.append((i, s))
    # if file is a single multi-line query (no blank-line separators but has newlines)
    if not out and text.strip():
        return [(1, text.strip())]
    # detect multi-line single query: if only one non-comment line found but file had many
    return out
