# Market Research — baysoz-logqlgate

**Author:** Baysöz Labs <baysozlabs@proton.me>  
**Date:** 2026-12-07  
**Status:** v0.1.0 release rationale

## Problem

LogQL (Grafana Loki's query language) is now a core production interface for SREs, platform teams, and observability pipelines. Teams store LogQL in dashboards, alert rules, runbooks, CI-managed config, incident bots, and migration scripts. Failures are common and costly:

- **Silent cost explosions:** selectors without stable equality anchors (`{app=~".+"}`) or missing line filters can scan massive stream sets in Loki/LogQL-compatible backends.
- **Invalid alert queries:** syntax and semantic mistakes (e.g. `rate()` without a range vector, malformed regex filters, bad unwrap usage) are often discovered only at runtime or after deploy.
- **Portability drift:** teams migrate between Loki, VictoriaLogs, qryn/Gigapipe, and other LogQL-speaking systems; queries that "kind of work" in one UI fail in another.
- **No offline CI gate:** existing tooling is mostly interactive (Grafana UI, LogQL Analyzer) or embedded in running services. There is a gap for a deterministic, offline, machine-readable CI gate that can block risky LogQL before merge.

## Ecosystem signals (live)

- `grafana/loki` remains the canonical LogQL implementation (high adoption) and exposes LogQL analyzer internals, but not as a standalone CI policy gate. Issue/usage patterns show ongoing confusion around query behavior and configuration.
- `VictoriaMetrics-Community/logql-to-logsql` (AGPL) exists for translation UX, not static policy enforcement.
- `pySigma-backend-loki` generates LogQL rules but does not lint arbitrary production queries for cost/risk.
- `grafana/loki` LogQL analyzer is educational/UI-oriented; it requires context and is not designed as a SARIF-emitting CI gate.
- Emerging LogQL-compatible systems (Gigapipe/qryn, oteldb, Loki-VL proxy) increase query portability pressure.
- VS Code extension "RuleLens" indicates demand for LogQL linting, but editor-only tooling does not solve CI policy enforcement or SARIF integration.

No existing lightweight, offline, OSS CLI was found that combines LogQL parse/semantic checks + cost-risk heuristics + SARIF 2.1.0 output for CI gates with zero runtime dependencies.

## Target users

- SRE/platform engineers managing Loki alert rules and dashboards as code
- Observability teams reviewing LogQL in pull requests
- Managed service providers validating customer queries before rollout
- Migration teams moving between LogQL-compatible backends

## Why this is non-trivial

- Implements a purpose-built LogQL lexer/parser covering selectors, line/label filters, parsers, unwrap, ranges, offsets, aggregations, grouping, and binary expressions.
- Encodes deterministic semantic/cost rules (not just regex linting) with stable rule IDs.
- Produces CI-native outputs (text/JSON/SARIF 2.1.0) for GitHub code scanning and policy pipelines.
- Runs fully offline with zero external services, zero telemetry, zero LLMs.

## Differentiation

| Tool | Offline | CI/SARIF | Cost-risk rules | LogQL semantics | License |
|---|---:|---:|---:|---:|---|
| Grafana LogQL Analyzer | Partial | No | No | Yes (UI) | AGPL |
| logql-to-logsql | Yes | No | No | Partial (translation) | AGPL |
| pySigma-backend-loki | Yes | No | No | Generation only | LGPL |
| RuleLens (VSCode) | Yes | No | Partial | Partial | Proprietary/Marketplace |
| **baysoz-logqlgate** | **Yes** | **Yes (SARIF)** | **Yes** | **Yes** | **MIT** |

## 2026-2027 relevance

As LLM-generated observability configs and agent-authored alert rules increase, deterministic offline gates become mandatory to prevent unsafe/expensive query rollouts. LogQL remains a lingua franca across Loki-compatible systems, making a portable static oracle a durable infrastructure primitive.

## Risk & scope control

v0.1.0 focuses on static, deterministic checks with no network/runtime dependency. It does not claim full Loki evaluator parity; it targets high-value syntax/semantic/cost mistakes that can be proven statically and safely.
