"""CLI for baysoz-logqlgate.

Built by Baysöz Labs (baysozlabs@proton.me).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __author__, __email__, __version__
from .report import render_json, render_sarif, render_text
from .rules import RULES, analyze_paths, analyze_source

BANNER = f"baysoz-logqlgate {__version__} — by {__author__} <{__email__}>"


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="baysoz-logqlgate",
        description=(
            "Offline LogQL static conformance, cost-risk and portability oracle. "
            f"Built by {__author__} <{__email__}>."
        ),
        epilog=(
            "Examples:\n"
            "  baysoz-logqlgate check queries.logql\n"
            "  baysoz-logqlgate check --format sarif queries.logql > report.sarif\n"
            "  baysoz-logqlgate parse --expr 'sum(rate({app=\"api\"}[5m]))'\n\n"
            f"Built by {__author__} <{__email__}>. "
            "https://github.com/yazilimbaysoz-svg/baysoz-logqlgate"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=BANNER)

    sub = p.add_subparsers(dest="command", required=True)

    check = sub.add_parser(
        "check",
        help="Check LogQL query files for conformance and cost-risk issues",
    )
    check.add_argument(
        "paths",
        nargs="+",
        help="Files containing LogQL queries (one per line, # comments, --- blocks)",
    )
    check.add_argument(
        "--format",
        choices=["text", "json", "sarif"],
        default="text",
        help="Output format (default: text)",
    )
    check.add_argument(
        "--fail-on",
        choices=["error", "warning", "never"],
        default="error",
        help="Exit non-zero threshold (default: error)",
    )
    check.add_argument("--list-rules", action="store_true", help="List rules and exit")

    parse = sub.add_parser(
        "parse",
        help="Parse a single LogQL expression and show normalized analysis",
    )
    parse.add_argument("--expr", required=True, help="LogQL expression to parse")
    parse.add_argument(
        "--format", choices=["text", "json"], default="text", help="Output format"
    )

    rules = sub.add_parser("rules", help="List available rules")
    rules.add_argument("--format", choices=["text", "json"], default="text")
    return p


def _list_rules_text() -> str:
    lines = [f"baysoz-logqlgate rules — by {__author__} <{__email__}>", ""]
    for rid, rule in sorted(RULES.items()):
        lines.append(f"{rid} [{rule.severity.value}] {rule.description}")
    return "\n".join(lines) + "\n"


def _list_rules_json() -> str:
    import json

    payload = {
        "tool": "baysoz-logqlgate",
        "version": __version__,
        "vendor": __author__,
        "contact": __email__,
        "rules": [
            {"id": r.rule_id, "severity": r.severity.value, "description": r.description}
            for r in sorted(RULES.values(), key=lambda x: x.rule_id)
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def _cmd_rules(args: argparse.Namespace) -> int:
    if args.format == "json":
        sys.stdout.write(_list_rules_json())
    else:
        sys.stdout.write(_list_rules_text())
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    if args.list_rules:
        sys.stdout.write(_list_rules_text())
        return 0

    missing = [p for p in args.paths if not Path(p).exists()]
    if missing:
        for p in missing:
            print(f"error: file not found: {p}", file=sys.stderr)
        return 2

    results = analyze_paths(args.paths)
    if args.format == "json":
        sys.stdout.write(render_json(results))
    elif args.format == "sarif":
        sys.stdout.write(render_sarif(results))
    else:
        sys.stdout.write(render_text(results))

    findings = [f for r in results for f in r["findings"]]
    has_error = any(f["severity"] == "error" for f in findings)
    has_warning = has_error or any(f["severity"] == "warning" for f in findings)
    if args.fail_on == "never":
        return 0
    if args.fail_on == "warning":
        return 1 if has_warning else 0
    return 1 if has_error else 0


def _cmd_parse(args: argparse.Namespace) -> int:
    q, findings = analyze_source(args.expr)
    if args.format == "json":
        import json

        payload = {
            "tool": "baysoz-logqlgate",
            "version": __version__,
            "vendor": __author__,
            "contact": __email__,
            "input": args.expr,
            "parsed": bool(q),
            "query": {
                "kind": q.kind,
                "selectors": [
                    {
                        "matchers": [
                            {"label": m.label, "op": m.op, "value": m.value}
                            for m in s.matchers
                        ]
                    }
                    for s in (q.selectors if q else [])
                ],
                "has_range": q.has_range if q else False,
                "range_duration_seconds": q.range_duration_seconds if q else None,
                "aggregations": q.aggregations if q else [],
                "unwrap_expr": q.unwrap_expr if q else None,
                "group_labels": q.group_labels if q else [],
            },
            "findings": [f.to_dict() for f in findings],
        }
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    else:
        if not q:
            print("PARSE ERROR")
            for f in findings:
                print(f"- {f.severity.value.upper()} {f.rule_id}: {f.message}")
            return 1
        print(BANNER)
        print(f"kind: {q.kind}")
        print(f"selectors: {len(q.selectors)}")
        for i, s in enumerate(q.selectors, start=1):
            inside = ", ".join(f'{m.label}{m.op}"{m.value}"' for m in s.matchers)
            print(f"  selector[{i}]: {{{inside}}}")
        print(f"has_range: {q.has_range}")
        print(f"range_seconds: {q.range_duration_seconds}")
        print(f"aggregations: {q.aggregations}")
        print(f"unwrap: {q.unwrap_expr}")
        print(f"group_labels: {q.group_labels}")
        print(f"findings: {len(findings)}")
        for f in findings:
            print(f"- {f.severity.value.upper()} {f.rule_id}: {f.message}")
    return 1 if any(f.severity.value == "error" for f in findings) else 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "check":
        return _cmd_check(args)
    if args.command == "parse":
        return _cmd_parse(args)
    if args.command == "rules":
        return _cmd_rules(args)
    parser.print_help()
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
