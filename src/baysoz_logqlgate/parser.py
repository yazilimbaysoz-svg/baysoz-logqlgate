"""A pragmatic, deterministic LogQL parser.

Covers the core LogQL surface used in production: stream selectors, line filters,
label filters, parsers, format/unwrap stages, range vectors, aggregations, and
binary vector matching clauses. Designed for static analysis (not query execution).

Built by Baysöz Labs (baysozlabs@proton.me).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .model import (
    LabelMatcher,
    LogQLQuery,
    PipelineStage,
    Position,
    Span,
    StreamSelector,
)

DURATION_RE = re.compile(
    r"^(?:(\d+)y)?(?:(\d+)w)?(?:(\d+)d)?(?:(\d+)h)?"
    r"(?:(\d+)m)?(?:(\d+)s)?(?:(\d+)ms)?$"
)
IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
NUMBER_RE = re.compile(r"(?:\d+\.\d*|\d*\.\d+|\d+)(?:[eE][+-]?\d+)?")

LOG_PARSERS = {
    "json", "logfmt", "regexp", "pattern", "unpack",
    "line_format", "label_format", "decolorize",
}
METRIC_AGGS = {
    "rate", "count_over_time", "bytes_rate", "bytes_over_time", "avg_over_time",
    "sum_over_time", "min_over_time", "max_over_time", "stdvar_over_time", "stddev_over_time",
    "quantile_over_time", "first_over_time", "last_over_time", "absent_over_time",
    "rate_counter", "sum", "avg", "min", "max", "count", "stddev", "stdvar", "topk", "bottomk",
    "sort", "sort_desc", "vector", "approx_topk",
}
RANGE_AGGS = {
    "rate", "count_over_time", "bytes_rate", "bytes_over_time", "avg_over_time",
    "sum_over_time", "min_over_time", "max_over_time", "stdvar_over_time", "stddev_over_time",
    "quantile_over_time", "first_over_time", "last_over_time", "absent_over_time", "rate_counter",
}
VECTOR_AGGS = {
    "sum", "avg", "min", "max", "count", "stddev", "stdvar",
    "topk", "bottomk", "sort", "sort_desc",
}
UNWRAP_AGGS = {
    "avg_over_time", "sum_over_time", "min_over_time", "max_over_time",
    "stdvar_over_time", "stddev_over_time", "quantile_over_time",
    "first_over_time", "last_over_time", "rate_counter",
}


class ParseError(ValueError):
    def __init__(self, message: str, position: Position):
        super().__init__(message)
        self.message = message
        self.position = position


@dataclass
class _Token:
    kind: str
    value: str
    pos: Position


def _pos(source: str, offset: int) -> Position:
    # 1-based line/column
    line = source.count("\n", 0, offset) + 1
    last_nl = source.rfind("\n", 0, offset)
    col = offset - (last_nl + 1) + 1
    return Position(line=line, column=col, offset=offset)


def _span(source: str, start: int, end: int) -> Span:
    return Span(start=_pos(source, start), end=_pos(source, max(end, start)))


def parse_duration_seconds(value: str) -> float:
    m = DURATION_RE.match(value)
    if not m or not any(m.groups()):
        raise ValueError(f"invalid duration: {value!r}")
    years, weeks, days, hours, minutes, seconds, millis = (int(g or 0) for g in m.groups())
    total = (
        years * 365 * 24 * 3600
        + weeks * 7 * 24 * 3600
        + days * 24 * 3600
        + hours * 3600
        + minutes * 60
        + seconds
        + millis / 1000.0
    )
    if total <= 0:
        raise ValueError(f"duration must be positive: {value!r}")
    return total


class _Lexer:
    def __init__(self, source: str):
        self.s = source
        self.i = 0
        self.n = len(source)

    def _peek(self, k: int = 0) -> str:
        j = self.i + k
        return self.s[j] if j < self.n else ""

    def _advance(self, count: int = 1) -> str:
        out = self.s[self.i : self.i + count]
        self.i += count
        return out

    def eof(self) -> bool:
        return self.i >= self.n

    def skip_ws(self) -> None:
        while not self.eof() and self.s[self.i] in " \t\r\n":
            self.i += 1

    def pos(self) -> Position:
        return _pos(self.s, self.i)

    def read_string(self, quote: str) -> str:
        start = self.i
        self._advance()  # opening quote
        buf: list[str] = []
        while not self.eof():
            ch = self._advance()
            if ch == quote:
                return "".join(buf)
            if ch == "\\":
                if self.eof():
                    raise ParseError("unterminated string escape", _pos(self.s, start))
                esc = self._advance()
                buf.append("\\" + esc)
                continue
            if ch == "\n":
                raise ParseError("unterminated string literal", _pos(self.s, start))
            buf.append(ch)
        raise ParseError("unterminated string literal", _pos(self.s, start))

    def read_backtick(self) -> str:
        start = self.i
        self._advance()
        buf: list[str] = []
        while not self.eof():
            ch = self._advance()
            if ch == "`":
                return "".join(buf)
            buf.append(ch)
        raise ParseError("unterminated backtick string", _pos(self.s, start))

    def read_duration(self) -> str | None:
        # duration like 5m, 1h30m, 24h, 500ms
        m = re.match(r"(?:\d+(?:ms|y|w|d|h|m|s))+", self.s[self.i :])
        if not m:
            return None
        val = m.group(0)
        # avoid consuming plain numbers that happen to be followed by non-duration ident
        # but allow pure duration tokens.
        self._advance(len(val))
        return val

    def read_ident(self) -> str:
        m = IDENT_RE.match(self.s[self.i :])
        if not m:
            raise ParseError(
            f"expected identifier at {self.s[self.i:self.i+10]!r}",
            self.pos(),
        )
        val = m.group(0)
        self._advance(len(val))
        return val

    def read_number(self) -> str:
        m = NUMBER_RE.match(self.s[self.i :])
        if not m:
            raise ParseError("expected number", self.pos())
        val = m.group(0)
        self._advance(len(val))
        return val


class LogQLParser:
    def __init__(self, source: str):
        self.source = source
        self.lex = _Lexer(source)
        self.query = LogQLQuery(source=source)

    def parse(self) -> LogQLQuery:
        self.lex.skip_ws()
        if self.lex.eof():
            raise ParseError("empty query", self.lex.pos())
        self._parse_expr()
        self.lex.skip_ws()
        if not self.lex.eof():
            raise ParseError(
                f"unexpected trailing input: {self.source[self.lex.i:self.lex.i+20]!r}",
                self.lex.pos(),
            )
        self._classify()
        return self.query

    def _classify(self) -> None:
        if self.query.aggregations or self.query.has_range:
            # metric if it has range aggregation or vector aggregation over range
            if any(
                a in RANGE_AGGS or a in VECTOR_AGGS or a == "vector"
                for a in self.query.aggregations
            ):
                self.query.kind = "metric"
            elif self.query.has_range:
                self.query.kind = "metric"
            else:
                self.query.kind = "log"
        else:
            self.query.kind = "log"

    def _parse_expr(self) -> None:
        self._parse_primary()
        self._maybe_parse_binary()

    def _parse_primary(self) -> None:
        self.lex.skip_ws()
        # aggregation / function call like sum by(...)(...)
        if self._looking_at_ident():
            ident = self._peek_ident()
            if ident in METRIC_AGGS or ident in {"label_replace", "vector"}:
                self._parse_aggregation()
                return
        # parenthesized expr
        if self.lex._peek() == "(":
            # could be paren expr or start of something else; treat as expr grouping
            self.lex._advance()
            self._parse_expr()
            self.lex.skip_ws()
            self._expect(")")
            self._parse_postfix()
            return
        # log query starting with selector
        if self.lex._peek() == "{":
            self._parse_log_query()
            return
        # number literal vector
        if re.match(r"[0-9.+-]", self.lex._peek() or ""):
            # scalar/vector literal
            if self.lex._peek() in "+-":
                self.lex._advance()
            self.lex.read_number()
            self.query.kind = "metric"
            return
        raise ParseError("expected LogQL selector '{' or aggregation", self.lex.pos())

    def _parse_log_query(self) -> None:
        selector = self._parse_selector()
        self.query.selectors.append(selector)
        self._parse_pipeline()

    def _parse_pipeline(self) -> None:
        while True:
            self.lex.skip_ws()
            if self.lex.eof():
                break
            # range selector [5m]
            if self.lex._peek() == "[":
                self._parse_range()
                # may be followed by unwrap/offset or aggregation postfix in some forms
                self._parse_post_range()
                continue
            # pipeline operator '|' (also handle |= and |~ which start with '|')
            if self.lex._peek() == "|":
                # line filters |= and |~
                if self.source.startswith("|=", self.lex.i) or self.source.startswith(
                    "|~", self.lex.i
                ):
                    self._parse_line_filter()
                    continue
                # but not || (not in LogQL, but be safe)
                self.lex._advance()
                self.lex.skip_ws()
                if self.lex.eof():
                    raise ParseError("unexpected end after '|'", self.lex.pos())
                # parser stage: json/logfmt/regexp/pattern/unpack/line_format/label_format/...
                if self._looking_at_ident():
                    ident = self._peek_ident()
                    parser_idents = {
                        "json", "logfmt", "regexp", "pattern", "unpack",
                        "line_format", "label_format", "decolorize", "drop", "keep",
                    }
                    if ident in parser_idents:
                        self._parse_parser_stage(ident)
                        continue
                    if ident == "unwrap":
                        self._parse_unwrap()
                        continue
                    # label filter: | foo="bar", | foo>1, | duration(x)>1s
                    self._parse_label_filter_stage()
                    continue
                raise ParseError("expected pipeline stage after '|'", self.lex.pos())
            # line filter operators: |=, !=, |~, !~
            if self._looking_at_line_filter():
                self._parse_line_filter()
                continue
            # offset after range
            if self._looking_at_keyword("offset"):
                self._parse_offset()
                continue
            break

    def _parse_post_range(self) -> None:
        while True:
            self.lex.skip_ws()
            if self._looking_at_keyword("offset"):
                self._parse_offset()
                continue
            if self.lex._peek() == "|":
                # Lookahead: allow '| unwrap' after range (rare).
                save = self.lex.i
                self.lex._advance()
                self.lex.skip_ws()
                if self._looking_at_ident() and self._peek_ident() == "unwrap":
                    self._parse_unwrap()
                    continue
                self.lex.i = save
                break
            break

    def _parse_selector(self) -> StreamSelector:
        start = self.lex.i
        self._expect("{")
        matchers: list[LabelMatcher] = []
        self.lex.skip_ws()
        if self.lex._peek() == "}":
            self.lex._advance()
            return StreamSelector(
            matchers=matchers, span=_span(self.source, start, self.lex.i)
        )
        while True:
            self.lex.skip_ws()
            mstart = self.lex.i
            label = self.lex.read_ident()
            self.lex.skip_ws()
            op = self._read_match_op()
            self.lex.skip_ws()
            value = self._read_string_any()
            matchers.append(
                LabelMatcher(
                    label=label, op=op, value=value, span=_span(self.source, mstart, self.lex.i)
                )
            )
            self.lex.skip_ws()
            ch = self.lex._peek()
            if ch == ",":
                self.lex._advance()
                self.lex.skip_ws()
                if self.lex._peek() == "}":
                    break
                continue
            if ch == "}":
                break
            raise ParseError("expected ',' or '}' in selector", self.lex.pos())
        self._expect("}")
        return StreamSelector(
            matchers=matchers, span=_span(self.source, start, self.lex.i)
        )

    def _read_match_op(self) -> str:
        for op in ("!~", "!=", "=~", "="):
            if self.source.startswith(op, self.lex.i):
                self.lex._advance(len(op))
                return op
        raise ParseError("expected matcher operator (=, !=, =~, !~)", self.lex.pos())

    def _read_string_any(self) -> str:
        ch = self.lex._peek()
        if ch == '"':
            return self.lex.read_string('"')
        if ch == "'":
            return self.lex.read_string("'")
        if ch == "`":
            return self.lex.read_backtick()
        raise ParseError("expected quoted string", self.lex.pos())

    def _looking_at_line_filter(self) -> bool:
        s = self.source[self.lex.i :]
        return s.startswith("|=") or s.startswith("!=") or s.startswith("|~") or s.startswith("!~")

    def _parse_line_filter(self) -> None:
        start = self.lex.i
        if self.source.startswith("|=", self.lex.i):
            op = "|="
            self.lex._advance(2)
        elif self.source.startswith("!=", self.lex.i):
            op = "!="
            self.lex._advance(2)
        elif self.source.startswith("|~", self.lex.i):
            op = "|~"
            self.lex._advance(2)
        elif self.source.startswith("!~", self.lex.i):
            op = "!~"
            self.lex._advance(2)
        else:
            raise ParseError("expected line filter operator", self.lex.pos())
        self.lex.skip_ws()
        val = self._read_string_any()
        self.query.pipelines.append(
            PipelineStage(
                kind="line_filter", op=op, detail=val, span=_span(self.source, start, self.lex.i)
            )
        )

    def _parse_parser_stage(self, ident: str) -> None:
        start = self.lex.i
        self.lex.read_ident()  # consume ident
        self.lex.skip_ws()
        detail = ""
        if ident in {"regexp", "pattern", "line_format", "label_format"}:
            if self.lex._peek() in ('"', "'", "`"):
                detail = self._read_string_any()
            else:
                # allow bare pattern until pipe/end
                detail = self._read_until_pipe().strip()
        elif ident in {"json", "logfmt", "unpack", "drop", "keep"}:
            detail = self._read_until_pipe().strip()
        elif ident == "decolorize":
            detail = ""
        else:
            detail = self._read_until_pipe().strip()
        self.query.pipelines.append(
            PipelineStage(
                kind="parser", op=ident, detail=detail, span=_span(self.source, start, self.lex.i)
            )
        )

    def _parse_label_filter_stage(self) -> None:
        start = self.lex.i
        expr = self._read_until_pipe().strip()
        if not expr:
            raise ParseError("expected label filter expression", self.lex.pos())
        self.query.pipelines.append(
            PipelineStage(
                kind="label_filter",
                op="filter",
                detail=expr,
                span=_span(self.source, start, self.lex.i),
            )
        )

    def _parse_unwrap(self) -> None:
        start = self.lex.i
        self.lex.read_ident()  # unwrap
        self.lex.skip_ws()
        # optional conversion: unwrap bytes(x) / duration(x) / duration_seconds(x)
        detail = ""
        if self._looking_at_ident():
            maybe = self._peek_ident()
            if maybe in {"bytes", "duration", "duration_seconds"}:
                self.lex.read_ident()
                self.lex.skip_ws()
                self._expect("(")
                self.lex.skip_ws()
                inner = self.lex.read_ident()
                self.lex.skip_ws()
                self._expect(")")
                detail = f"{maybe}({inner})"
                self.query.unwrap_expr = detail
                self.query.pipelines.append(
                    PipelineStage(
                        kind="unwrap",
                        op=maybe,
                        detail=inner,
                        span=_span(self.source, start, self.lex.i),
                    )
                )
                return
        # plain unwrap label
        label = self.lex.read_ident()
        self.query.unwrap_expr = label
        self.query.pipelines.append(
            PipelineStage(
                kind="unwrap",
                op="label",
                detail=label,
                span=_span(self.source, start, self.lex.i),
            )
        )

    def _read_until_pipe(self) -> str:
        # read until a top-level '|' that begins a stage/line filter or '[' or end or ')'
        start = self.lex.i
        depth_paren = 0
        depth_brace = 0
        depth_bracket = 0
        in_str: str | None = None
        escape = False
        while not self.lex.eof():
            ch = self.lex._peek()
            if in_str:
                if escape:
                    escape = False
                    self.lex._advance()
                    continue
                if ch == "\\":
                    escape = True
                    self.lex._advance()
                    continue
                if ch == in_str:
                    in_str = None
                self.lex._advance()
                continue
            if ch in ('"', "'", "`"):
                in_str = ch
                self.lex._advance()
                continue
            if ch == "(":
                depth_paren += 1
            elif ch == ")":
                if depth_paren == 0 and depth_brace == 0 and depth_bracket == 0:
                    break
                depth_paren -= 1
            elif ch == "{":
                depth_brace += 1
            elif ch == "}":
                depth_brace = max(0, depth_brace - 1)
            elif ch == "[":
                if depth_paren == 0 and depth_brace == 0 and depth_bracket == 0:
                    break
                depth_bracket += 1
            elif ch == "]":
                depth_bracket = max(0, depth_bracket - 1)
            elif ch == "|" and depth_paren == 0 and depth_brace == 0 and depth_bracket == 0:
                # could be line filter or stage separator; both delimit previous stage args
                break
            # also stop before offset keyword at top level
            at_top = depth_paren == 0 and depth_brace == 0 and depth_bracket == 0
            if at_top and self._looking_at_keyword("offset"):
                break
            self.lex._advance()
        return self.source[start:self.lex.i]

    def _parse_range(self) -> None:
        start = self.lex.i
        self._expect("[")
        self.lex.skip_ws()
        dur = self.lex.read_duration()
        if not dur:
            raise ParseError("expected range duration like 5m", self.lex.pos())
        try:
            self.query.range_duration_seconds = parse_duration_seconds(dur)
        except ValueError as e:
            raise ParseError(str(e), _pos(self.source, start + 1)) from e
        self.lex.skip_ws()
        # optional :step
        if self.lex._peek() == ":":
            self.lex._advance()
            self.lex.skip_ws()
            step = self.lex.read_duration()
            if not step:
                raise ParseError("expected step duration after ':'", self.lex.pos())
            try:
                self.query.range_step_seconds = parse_duration_seconds(step)
            except ValueError as e:
                raise ParseError(str(e), self.lex.pos()) from e
            self.lex.skip_ws()
        self._expect("]")
        self.query.has_range = True
        self.query.pipelines.append(
            PipelineStage(
                kind="range", op="range", detail=dur, span=_span(self.source, start, self.lex.i)
            )
        )

    def _parse_offset(self) -> None:
        start = self.lex.i
        self._consume_keyword("offset")
        self.lex.skip_ws()
        dur = self.lex.read_duration()
        if not dur:
            raise ParseError("expected duration after offset", self.lex.pos())
        try:
            self.query.offset_seconds = parse_duration_seconds(dur)
        except ValueError as e:
            raise ParseError(str(e), _pos(self.source, start)) from e

    def _parse_aggregation(self) -> None:
        name = self.lex.read_ident()
        self.query.aggregations.append(name)
        self.lex.skip_ws()
        # optional by/without(...)
        self._parse_grouping_clause()
        self.lex.skip_ws()
        self._expect("(")
        self.lex.skip_ws()
        # some aggs take params like quantile_over_time(0.95, ...) or topk(10,...)
        scalar_first_aggs = {
            "quantile_over_time", "topk", "bottomk", "approx_topk", "label_replace", "vector"
        }
        if name in scalar_first_aggs:
            # parse first arg(s) - can be number or expression; handle simple case
            self._parse_agg_params(name)
        else:
            self._parse_expr()
        self.lex.skip_ws()
        self._expect(")")
        # postfix: range may follow for range-vector-of-aggregation? (rare)
        self.lex.skip_ws()
        self._parse_grouping_clause()
        self._parse_postfix()

    def _parse_agg_params(self, name: str) -> None:
        # parse comma-separated args; last is usually expr
        if name == "vector":
            # vector(scalar)
            if self.lex._peek() in "+-0123456789.":
                if self.lex._peek() in "+-":
                    self.lex._advance()
                self.lex.read_number()
            else:
                self._parse_expr()
            return
        if name == "label_replace":
            # label_replace(expr, dst, repl, src, regex)
            self._parse_expr()
            for _ in range(4):
                self.lex.skip_ws()
                self._expect(",")
                self.lex.skip_ws()
                self._read_string_any()
            return
        # quantile_over_time(scalar, expr) or topk(k, expr)
        # first param scalar
        self.lex.skip_ws()
        if self.lex._peek() in "+-0123456789.":
            if self.lex._peek() in "+-":
                self.lex._advance()
            self.lex.read_number()
        else:
            # could be an expression
            self._parse_expr()
        self.lex.skip_ws()
        if self.lex._peek() == ",":
            self.lex._advance()
            self.lex.skip_ws()
            self._parse_expr()

    def _parse_grouping_clause(self) -> None:
        self.lex.skip_ws()
        if self._looking_at_keyword("by") or self._looking_at_keyword("without"):
            kw = self.lex.read_ident()
            self.lex.skip_ws()
            labels = self._parse_label_list()
            self.query.vector_matching.append(kw)
            self.query.group_labels.extend(labels)
            self.lex.skip_ws()

    def _parse_label_list(self) -> list[str]:
        self._expect("(")
        labels: list[str] = []
        self.lex.skip_ws()
        if self.lex._peek() == ")":
            self.lex._advance()
            return labels
        while True:
            self.lex.skip_ws()
            labels.append(self.lex.read_ident())
            self.lex.skip_ws()
            if self.lex._peek() == ",":
                self.lex._advance()
                self.lex.skip_ws()
                if self.lex._peek() == ")":
                    break
                continue
            break
        self._expect(")")
        return labels

    def _parse_postfix(self) -> None:
        # handle range after selector wrapped in agg e.g. sum(rate({a="b"}[5m]))
        while True:
            self.lex.skip_ws()
            if self.lex._peek() == "[":
                self._parse_range()
                self._parse_post_range()
                continue
            if self._looking_at_line_filter() or self.lex._peek() == "|":
                # allow pipeline after grouped expr? rare but parse
                if self.lex._peek() == "|":
                    # consume pipeline stages
                    save = self.lex.i
                    self.lex._advance()
                    self.lex.skip_ws()
                    if self._looking_at_ident():
                        ident = self._peek_ident()
                        parser_idents = {
                            "json", "logfmt", "regexp", "pattern", "unpack",
                            "line_format", "label_format", "decolorize", "drop", "keep",
                        }
                        if ident in parser_idents:
                            self._parse_parser_stage(ident)
                            continue
                        if ident == "unwrap":
                            self._parse_unwrap()
                            continue
                        self._parse_label_filter_stage()
                        continue
                    self.lex.i = save
                    break
                self._parse_line_filter()
                continue
            if self._looking_at_keyword("offset"):
                self._parse_offset()
                continue
            break

    def _maybe_parse_binary(self) -> None:
        # handle binary ops like expr + expr, and/or/unless
        while True:
            self.lex.skip_ws()
            if self.lex.eof():
                return
            op = None
            for candidate in ("and", "or", "unless", "+", "-", "*", "/", "%", "^"):
                if candidate.isalpha():
                    if self._looking_at_keyword(candidate):
                        op = candidate
                        break
                else:
                    if self.source.startswith(candidate, self.lex.i):
                        op = candidate
                        break
            if op is None:
                return
            if op.isalpha():
                self._consume_keyword(op)
            else:
                self.lex._advance(len(op))
            self.lex.skip_ws()
            # optional bool modifier for comparison ops (not common in logql but safe)
            if self._looking_at_keyword("bool"):
                self._consume_keyword("bool")
                self.lex.skip_ws()
            # optional on/ignoring(...)
            if self._looking_at_keyword("on") or self._looking_at_keyword("ignoring"):
                self.query.vector_matching.append(self.lex.read_ident())
                self.lex.skip_ws()
                labels = self._parse_label_list()
                self.query.group_labels.extend(labels)
                self.lex.skip_ws()
                if self._looking_at_keyword("group_left") or self._looking_at_keyword("group_right"):
                    self.query.vector_matching.append(self.lex.read_ident())
                    self.lex.skip_ws()
                    if self.lex._peek() == "(":
                        self._parse_label_list()
                        self.lex.skip_ws()
            self._parse_primary()

    def _expect(self, ch: str) -> None:
        self.lex.skip_ws()
        if not self.source.startswith(ch, self.lex.i):
            raise ParseError(f"expected {ch!r}", self.lex.pos())
        self.lex._advance(len(ch))

    def _looking_at_ident(self) -> bool:
        return bool(IDENT_RE.match(self.source[self.lex.i :]))

    def _peek_ident(self) -> str:
        m = IDENT_RE.match(self.source[self.lex.i :])
        return m.group(0) if m else ""

    def _looking_at_keyword(self, kw: str) -> bool:
        m = IDENT_RE.match(self.source[self.lex.i :])
        return bool(m and m.group(0) == kw)

    def _consume_keyword(self, kw: str) -> None:
        if not self._looking_at_keyword(kw):
            raise ParseError(f"expected keyword {kw!r}", self.lex.pos())
        self.lex._advance(len(kw))


def parse_logql(source: str) -> LogQLQuery:
    return LogQLParser(source).parse()
