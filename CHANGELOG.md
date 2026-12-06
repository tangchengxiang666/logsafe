# Changelog

## 0.1.0 - 2026-12-06

First release.

- Redact AWS access key IDs, labeled AWS secret access keys, GitHub tokens (including fine-grained personal access tokens), GitLab tokens, Slack tokens and webhooks, Stripe secret and restricted keys, Stripe webhook secrets, Google API keys, JWTs, PEM private keys, Postgres, MySQL, MongoDB, Redis, and generic URI passwords, bearer tokens, and conservative high-entropy assignments.
- Command line: `logsafe redact`, stdin, `--json`, `--list`, `--exit-zero`, `--quiet`, `--min-entropy`, `--allowlist`, `--allowlist-file`, and `--pattern`.
- Exit 0 when nothing is found, 1 when secrets are found, 2 on usage or input errors.
- Summaries report secret types and counts only.
