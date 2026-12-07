# Architecture — baysoz-logqlgate

**Baysöz Labs** <baysozlabs@proton.me>

## Overview

`baysoz-logqlgate` is an offline static analysis CLI/library for LogQL. It parses LogQL queries into a small typed model and evaluates deterministic rules that catch syntax errors, semantic misuse, and cost-risk patterns. Output is emitted as human text, JSON, or SARIF 2.1.0 for CI systems.

## Design goals

- **Offline & deterministic:** no network, no telemetry, no background services.
- **Zero runtime dependencies:** Python stdlib only for the core library/CLI.
- **CI-first:** stable rule IDs, machine-readable JSON/SARIF, explicit exit codes.
- **Safe parser:** hand-rolled recursive-descent parser with bounded scanning; no `eval`.
- **Extensible rules:** rule engine operates on the parsed model and raw source.

## Components

```text
+--------------------+      +------------------+      +-------------------+
| CLI (argparse)     | ---> | Parser           | ---> | Rule Engine        |
| check/parse/rules  |      | lexer + AST-ish  |      | LGQ001..LGQ020     |
+--------------------+      | model objects    |      +-------------------+
           |                +------------------+               |
           |                                                   v
           +--------------------------------------------> Reporters
                                                         text / json / sarif
```

### 1. `model.py`
Defines the normalized data model: `LogQLQuery`, `StreamSelector`, `LabelMatcher`, `PipelineStage`, `Finding`, spans/positions, severity.

### 2. `parser.py`
A pragmatic recursive-descent parser for the LogQL subset most common in production:
- stream selectors with `= != =~ !~`
- line filters `|= != |~ !~`
- pipeline stages: parsers (`json`, `logfmt`, `regexp`, `pattern`, `unpack`), `label_format`, `line_format`, `decolorize`, `drop`, `keep`, label filters
- unwrap (`unwrap x`, `unwrap duration(x)`, etc.)
- range vectors `[5m]`, optional step `[5m:1m]`, offsets
- aggregations (`rate`, `count_over_time`, `sum`, `topk`, `quantile_over_time`, ...)
- grouping (`by/without`) and basic binary/vector matching

The parser is intentionally strict enough for static checks but tolerant of common formatting. Parse errors produce `LGQ001` with source positions.

### 3. `rules.py`
Deterministic rules over the model:

- `LGQ001` parse/syntax error
- `LGQ002` empty selector
- `LGQ003` missing positive equality matcher
- `LGQ004` regex-only selector anchor
- `LGQ005` very small range (<60s)
- `LGQ006` very large range (>24h)
- `LGQ007` range aggregation missing range vector
- `LGQ008` unwrap without unwrap-capable aggregation
- `LGQ009` unwrap without numeric conversion
- `LGQ010` empty range selector (defensive; parser/selector checks cover common cases)
- `LGQ011` overly broad line filter
- `LGQ012` invalid regex in line/label filter
- `LGQ013` high-cardinality grouping label
- `LGQ014` log query without filters
- `LGQ015` regex line filter without parser
- `LGQ016` duplicate matcher
- `LGQ017` negative-only selector
- `LGQ018` invalid offset duration
- `LGQ019` nested/complex aggregation warning
- `LGQ020` suspicious `__name__` selector

### 4. `report.py`
Renders findings as:
- **text:** human-readable CI log output
- **json:** stable machine format including tool metadata and summary
- **sarif:** SARIF 2.1.0 for GitHub code scanning / SARIF viewers

### 5. `cli.py`
Commands:
- `check <files...>` — analyze files; supports `--format text|json|sarif` and `--fail-on error|warning|never`
- `parse --expr '<query>'` — debug/inspection output for a single expression
- `rules` — list rule catalog

Exit codes: `0` success/no gating findings, `1` findings at/above fail threshold, `2` usage/input error.

## Data flow

1. Read query file(s) (one query per line, `#` comments, `---` blocks supported).
2. Parse each query into `LogQLQuery` or emit `LGQ001`.
3. Evaluate rule set and collect `Finding`s.
4. Aggregate per-file result + global summary.
5. Render selected format and exit by policy.

## Security posture

- No network calls, no file writes except stdout.
- No `eval`/`exec`, no shelling out.
- Regex validation uses Python `re.compile` only for validation; patterns come from analyzed queries (local input) and are not executed against untrusted streams by this tool.
- Dependencies: stdlib only.

## Testing strategy

- Parser unit tests for representative LogQL forms and parse errors.
- Rule tests per risk class (positive/negative cases).
- CLI tests for text/JSON/SARIF output, exit codes, and metadata attribution.
- Quality gates: pytest, ruff (E,F,W,S,B), semgrep (`p/default`).

## Future extensions

- Configurable rule severities/policy files.
- Promtail/Loki ruler YAML extraction mode.
- Deeper LogQL grammar coverage (IP filters, pattern parser details).
- Optional cost estimation profiles per backend.
