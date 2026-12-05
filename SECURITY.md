# Security Policy

## Scope and Design Guarantee

`rlsproof` is a **defensive, local-only** static analysis tool:

- It runs entirely on local files (`0` network requests, `0` telemetry, `0` database connections).
- It never connects to live databases, remote APIs, or production environments.
- Secret values matched during scanning—including matches inside `UNSUPPORTED` SQL snippets or parser diagnostics—are redacted before reports are emitted in Markdown, JSON, or SARIF.

## Supported Versions

Only the latest `1.x` release line is supported with security updates.

## Reporting a Vulnerability

If you discover a secret-redaction bypass, false-negative security defect, or parser/CLI vulnerability in `rlsproof`, please report it privately via **GitHub Security Advisories** on the `umut-dpc/rlsproof` repository rather than opening a public issue.

Please include:

1. A minimal synthetic reproduction (never real production credentials or private customer data).
2. Expected vs. observed behavior and output format (`md`, `json`, or `sarif`).
3. Node.js and `rlsproof` version (`rlsproof --version`).
