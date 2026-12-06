# Changelog

## 0.2.0 - 2026-12-06

- Redact Alibaba Cloud AccessKey IDs (`LTAI` plus 16 to 21 alphanumeric characters), npm access tokens (`npm_` plus 36 characters), and model API keys (`sk-proj-`, `sk-ant-`, and `sk-` plus at least 32 alphanumeric characters).
- Read UTF-16 input when a BOM is present or when NUL bytes show the endianness. Write stdout and stderr as UTF-8.
- Test on Python 3.9 through 3.12, on Ubuntu and Windows.
- Publish to PyPI from a GitHub Release with trusted publishing.

## 0.1.0 - 2026-12-06

First release.

- Redact AWS access key IDs, labeled AWS secret access keys, GitHub tokens (including fine-grained personal access tokens), GitLab tokens, Slack tokens and webhooks, Stripe secret and restricted keys, Stripe webhook secrets, Google API keys, JWTs, PEM private keys, Postgres, MySQL, MongoDB, Redis, and generic URI passwords, bearer tokens, and conservative high-entropy assignments.
- Command line: `logsafe redact`, stdin, `--json`, `--list`, `--exit-zero`, `--quiet`, `--min-entropy`, `--allowlist`, `--allowlist-file`, and `--pattern`.
- Exit 0 when nothing is found, 1 when secrets are found, 2 on usage or input errors.
- Summaries report secret types and counts only.
