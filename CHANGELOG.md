# Changelog

## Unreleased

- Add a static browser page under `web/`. Redaction runs locally in the browser.
- The browser page can open local log files and download the redacted text. The files are not uploaded.
- A long line stays inside its own pane and scrolls horizontally. It no longer squeezes the other pane.
- A labeled secret shorter than 12 characters can be redacted. Values of 8 to 11 characters need two character classes and entropy of at least 2.5 bits per character, so `secret: openIM123` is caught. Values shorter than 8 characters, and single-class passphrases, stay unflagged.
- An all-digit value on a credential label is redacted from 6 digits, as in `password: 123456`. Numbers that are not on such a label, and digit strings shorter than 6, stay.
- The browser page reloads the redaction engine on each visit instead of keeping a cached copy.
- The browser findings list shows a Chinese name for each built-in type, beside the type id and count. A custom pattern name is shown as entered.
- The browser page lines up the original text with the redacted text, highlights redacted lines in red, and jumps between those lines. The summary lists each type's line numbers and still omits the secret text.
- The comparison is a split diff: removed text is red on the left, replacement markers are green on the right, and the up/down control between the two editors jumps between change hunks.

## 0.4.0 - 2026-12-06

- The PyPI project name is `logsafe-redact`. The command and the import name stay `logsafe`.
- `logsafe redact --clipboard` reads the local clipboard and writes the redacted text back. It does not open a network connection.
- Redact Volcengine AccessKey IDs (`AKLT`, 20 to 32 characters). The secret is not matched by this rule.
- Redact the `sig` value on an Azure Storage shared access signature. The rest of the URL stays.

## 0.3.0 - 2026-12-06

- Drop ANSI color sequences before redacting, including from the pasted text.
- Treat camel-case `accessKeySecret` and `secretAccessKey` as credential labels.
- Accept more than one file in one command. Each file is counted on its own. Directories are still rejected.
- Redact Tencent Cloud SecretIds (`AKID` plus 32 alphanumeric characters, 36 total). The SecretKey is not matched by this rule.
- Redact Azure Storage `AccountKey=` values that are 88-character base64 keys.
- Redact the password in HTTP Basic credentials and leave the username visible.
- Read `min_entropy`, `allowlist`, and `pattern` from a small TOML file via `--config`.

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
