# Changelog

All notable changes to **baysoz-logqlgate** by Baysöz Labs <baysozlabs@proton.me> are documented here.

## [0.1.0] - 2026-12-07

### Added
- Initial release of `baysoz-logqlgate`, an offline LogQL static conformance, cost-risk, and portability oracle.
- Pragmatic LogQL parser/model for selectors, line/label filters, parsers, unwrap, ranges, offsets, aggregations, and grouping.
- 20 deterministic rules (`LGQ001`-`LGQ020`) covering parse errors, unsafe selectors, missing ranges, unwrap misuse, invalid regex, high-cardinality grouping, and cost-risk patterns.
- CLI commands: `check`, `parse`, `rules`.
- Report formats: text, JSON, SARIF 2.1.0.
- Test suite, CI workflow, and project documentation.
