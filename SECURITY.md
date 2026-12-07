# Security Policy — baysoz-logqlgate

**Maintained by Baysöz Labs** <baysozlabs@proton.me>

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Reporting a vulnerability

Report security issues privately to **Baysöz Labs** at **baysozlabs@proton.me**.
Please include:
- affected version (`baysoz-logqlgate --version`)
- reproduction input/query
- impact assessment
- suggested fix if available

We will acknowledge reports and work on a fix. Please do not open public issues for undisclosed vulnerabilities.

## Security model

- Offline by design: no network access, no telemetry.
- No command execution, no `eval`/`exec`, no deserialization of untrusted objects.
- Input is treated as untrusted text; parser errors are handled as findings/errors.
- Runtime dependencies: Python standard library only.

## Supply chain

- Releases are source-distributed via GitHub.
- CI runs tests, ruff security/style checks, and Semgrep (`p/default`).
