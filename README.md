# baysoz-logqlgate

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-logqlgate/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-logqlgate/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.13%2B-3776AB)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-0a7ea4)](https://sarifweb.azurewebsites.net/)

Offline **LogQL static conformance, cost-risk, and portability oracle** with deterministic text, JSON, and SARIF 2.1.0 CI gates.

Built by **Baysöz Labs** — <baysozlabs@proton.me> — https://github.com/yazilimbaysoz-svg

## Why

LogQL queries power Loki alerts, dashboards, runbooks, and incident tooling. Bad queries are easy to ship: missing range vectors, regex-only selectors, broad scans, invalid unwraps, or malformed regex filters. Most failures show up at runtime. `baysoz-logqlgate` catches them offline in CI before they hit production.

## Features

- **Deterministic static analysis** for LogQL selectors, pipelines, ranges, aggregations, unwraps, and grouping.
- **Cost-risk heuristics** for broad selectors, missing filters, tiny/huge ranges, and high-cardinality grouping.
- **CI-native outputs:** human text, JSON, and SARIF 2.1.0.
- **Offline & zero-runtime-deps:** Python stdlib only, no network, no telemetry, no LLMs.
- **Stable rule IDs** (`LGQ001`-`LGQ020`) for policy and suppression workflows.

## Install

```bash
# with uv (recommended)
uv venv
uv pip install -e .

# or with pip
pip install -e .
```

Requires Python 3.13+.

## Usage

```bash
# check files (one query per line; # comments and --- blocks supported)
baysoz-logqlgate check queries.logql

# machine-readable JSON
baysoz-logqlgate check --format json queries.logql

# SARIF for code scanning / CI gates
baysoz-logqlgate check --format sarif queries.logql > logql.sarif

# inspect a single expression
baysoz-logqlgate parse --expr 'sum by (job) (rate({job="api"} |= "error" [5m]))'

# list rules
baysoz-logqlgate rules
```

Exit codes: `0` clean (per `--fail-on`), `1` findings at/above threshold, `2` usage/input error.

## Real CLI output

```text
$ baysoz-logqlgate --version
baysoz-logqlgate 0.1.0 — by Baysöz Labs <baysozlabs@proton.me>
```

```text
$ cat queries.logql
sum(rate({job="api"} |= "error" [5m]))
rate({app="api"})
{app=~"api.*"} |= "err"
{}
sum by (request_id) (count_over_time({job="api"}[30s]))

$ baysoz-logqlgate check queries.logql
[FAIL] queries.logql (queries=5, findings=6)
  - ERROR LGQ007 q2 Aggregation 'rate' requires a range vector like [5m].
    help: Add a [<duration>] range selector to the log selector.
  - WARNING LGQ003 q3:1:1 Selector has no positive equality matcher (=).
    help: Add an equality matcher like {job="api"} to anchor the stream.
  - WARNING LGQ004 q3:1:1 Selector relies on regex matchers without an equality anchor.
    help: Prefer a stable '=' matcher plus optional regex filters.
  - ERROR LGQ002 q4:1:1 Empty selector '{}' matches all streams and is unsafe/costly.
    help: Add at least one stable stream label matcher, e.g. {app="api"}.
  - WARNING LGQ005 q5 Range duration 30s is under 60s.
    help: Use >=1m unless you intentionally need very fine resolution.
  - WARNING LGQ013 q5 Grouping by high-cardinality label 'request_id' may explode series.
    help: Group by stable low-cardinality labels (service, namespace, job, level).
Summary: files=1 queries=5 findings=6 errors=2 warnings=4 notes=0 ok=False
```

```text
$ baysoz-logqlgate parse --expr 'sum by (job) (rate({job="api", env="prod"} |= "timeout" [5m]))'
baysoz-logqlgate 0.1.0 — by Baysöz Labs <baysozlabs@proton.me>
kind: metric
selectors: 1
  selector[1]: {job="api", env="prod"}
has_range: True
range_seconds: 300.0
aggregations: ['sum', 'rate']
unwrap: None
group_labels: ['job']
findings: 0
```

```text
$ baysoz-logqlgate check --format sarif queries.logql | head -n 18
{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "baysoz-logqlgate",
          "version": "0.1.0",
          "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-logqlgate",
          "organization": "Baysöz Labs",
          "semanticVersion": "0.1.0",
          "properties": {
            "contact": "baysozlabs@proton.me"
          }
        }
      }
    }
  ]
}
```

## Rule catalog

| Rule | Severity | Description |
|---|---|---|
| LGQ001 | error | Query must parse as valid LogQL |
| LGQ002 | error | Stream selector must not be empty |
| LGQ003 | warning | Selector should include a positive equality matcher |
| LGQ004 | warning | Avoid regex-only selectors without equality anchor |
| LGQ005 | warning | Range duration too small (<1m) |
| LGQ006 | warning | Range duration very large (>24h) |
| LGQ007 | error | Range aggregation requires a range vector |
| LGQ008 | error | `unwrap` used without unwrap-capable aggregation |
| LGQ009 | warning | `unwrap` without explicit numeric conversion |
| LGQ010 | error | Range vector selector must not be empty |
| LGQ011 | warning | Line filter is too broad |
| LGQ012 | error | Invalid regex in line/label filter |
| LGQ013 | warning | High-cardinality grouping label |
| LGQ014 | warning | Log query has no filters |
| LGQ015 | note | Regex line filter without parser stage |
| LGQ016 | error | Duplicate matcher in selector |
| LGQ017 | warning | Negative-only selector |
| LGQ018 | warning | Offset is very large (>7d) |
| LGQ019 | warning | Nested/complex aggregation; verify semantics |
| LGQ020 | warning | Suspicious `__name__` selector |

## Architecture

```mermaid
flowchart LR
    A[LogQL files / --expr] --> B[Lexer + Parser]
    B --> C[Typed Query Model]
    C --> D[Rule Engine LGQ001-LGQ020]
    D --> E[Findings]
    E --> F[Text Reporter]
    E --> G[JSON Reporter]
    E --> H[SARIF 2.1.0 Reporter]
    F --> I[CI / Terminal]
    G --> I
    H --> J[GitHub Code Scanning]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/MARKET_RESEARCH.md](docs/MARKET_RESEARCH.md).

## Development

```bash
uv venv
uv pip install -e .
uv pip install pytest ruff
uv run pytest -q
uv run ruff check --select E,F,W,S,B .
uvx semgrep --config p/default --error .
```

## Security

See [SECURITY.md](SECURITY.md). Report vulnerabilities to **Baysöz Labs** at <baysozlabs@proton.me>.

## License

MIT © 2026 [Baysöz Labs](https://github.com/yazilimbaysoz-svg) <baysozlabs@proton.me>
