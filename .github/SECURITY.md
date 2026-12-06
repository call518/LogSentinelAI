# Security Policy

This is a research fork of [LogSentinelAI](https://github.com/call518/LogSentinelAI), hardened against prompt injection through log content. It is not a maintained release and is not published to PyPI.

## Reporting a vulnerability

- **In this fork's changes** (`core/sanitize.py`, `core/crosscheck.py`, or the prompt changes): report it privately through this repository's **Security** tab → **Report a vulnerability**. Please don't open a public issue.
- **In the upstream tool:** report it to the upstream maintainer, following the [upstream security policy](https://github.com/call518/LogSentinelAI/security/policy).

## Known limitations

The defenses reduce prompt injection but don't eliminate it. Known open cases (brute-force suppression on small models, poisoned free-text advice) are documented in `run-log.md`.
