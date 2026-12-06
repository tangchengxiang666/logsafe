# logsafe

[中文说明](README.zh-CN.md)

logsafe redacts secrets from logs, config snippets, and command output before you paste them into a chat, issue, or ticket. You pipe text in, or pass a file, and get the text back with secrets replaced by typed markers. A summary reports how many of each kind were found. The summary never includes the secret itself.

It runs entirely on your machine. It does not open a network connection, send telemetry, or require an account.

This is v0.4. It is a small, local filter, not a hosted scanner and not a wrapper around another product.

## What it is not

- It is not a substitute for secret scanning in a git repository or CI history. It looks at the text you give it, once.
- It does not check whether a credential is live, revoked, or correctly signed.
- It does not decrypt anything, and it does not talk to AWS, GitHub, Stripe, or anyone else.
- It will miss secrets that do not match a detector below. A clean run means "nothing in this text matched", not "this text is safe to post".

## Install

Python 3.9 or newer. From a checkout of this repository:

```bash
pip install -e .
```

To run the tests and the linter as well:

```bash
pip install -e ".[dev]"
```

After the first GitHub Release is on PyPI:

```bash
pip install logsafe-redact
```

The command remains `logsafe`, and the library is still imported as `logsafe`. The PyPI project is named `logsafe-redact` because `logsafe` is the same name as the existing `log-safe` project. There is no background service. `pip install` only puts the `logsafe` command and the library on your Python path.

### Publish to PyPI

`.github/workflows/release.yml` publishes with [trusted publishing](https://docs.pypi.org/trusted-publishers/) when a GitHub Release is published. Before the first release:

1. On PyPI, add a pending publisher for the project name `logsafe-redact`, repository `tangchengxiang666/logsafe`, workflow `release.yml`, and the GitHub environment named `pypi`.
2. In this GitHub repository, create an environment named `pypi`.
3. Publish a GitHub Release. The workflow uploads the built distribution. Do not put a token in the repository.

### Browser

`web/` is a static page. Redaction runs in the browser with the same Python library. You can paste text or open a log file on this computer, then download the redacted file. Nothing is uploaded. Each built-in finding type is shown with a Chinese name, a count, and line numbers. The original and redacted text are a split diff: removed text is red on the left, replacements are green on the right, and the up/down control jumps between change hunks. After GitHub Pages is set to deploy with GitHub Actions, the page is at <https://tangchengxiang666.github.io/logsafe/>.

## Usage

```bash
logsafe redact path/to/app.log
cat app.log | logsafe redact
logsafe redact --json path/to/app.log
logsafe redact --list path/to/app.log
```

On Windows PowerShell 5.1, pass the file path. A pipe from `Get-Content` is often UTF-16, which logsafe accepts, but the path is the reliable form. stdout and stderr are UTF-8. If Chinese text looks wrong in the console, run `chcp 65001` or use PowerShell 7.

```powershell
logsafe redact .\app.log
```

`logsafe redact` writes the redacted text to stdout and a short summary to stderr. `logsafe --help` and `logsafe redact --help` list every flag and the exit codes.

A log that contained a Postgres URL with an embedded password, a GitHub personal access token, and a value assigned to `api_key` comes out like this:

```text
2026-12-06T00:00:00Z db postgres://app:[REDACTED:postgres_uri]@db.internal:5432/app
2026-12-06T00:00:01Z auth [REDACTED:github_token]
2026-12-06T00:00:02Z api_key=[REDACTED:high_entropy_assignment]
```

stderr:

```text
logsafe: 3 secrets redacted
  github_token: 1
  high_entropy_assignment: 1
  postgres_uri: 1
  total: 3
```

The marker names the detector. The original secret is not printed on either stream.

JSON (`--json`) is one object on stdout. stderr stays empty so the object can be piped. With `--list`, the redacted text is omitted and only the summary is printed. `--list --json` is the summary as JSON.

```json
{
  "redacted": "auth [REDACTED:github_token]\n",
  "findings": [
    {
      "type": "github_token",
      "count": 1
    }
  ],
  "total": 1
}
```

### Flags

| Flag | Effect |
| --- | --- |
| `--json` | JSON on stdout: redacted text, findings, total. No secret values. |
| `--list` | Summary only. Combined with `--json`, the `redacted` field is left out. |
| `--exit-zero` | Exit 0 even when secrets were found. Use this when you only want the redacted text. |
| `--quiet` | Do not print the stderr summary. |
| `--min-entropy BITS` | Shannon threshold for the labeled high-entropy detector. Default `3.5`, range 0 to 8. Other detectors ignore it. |
| `--allowlist TEXT` | If a match contains this literal, leave it. At least 8 characters. Repeatable. The literal is not written to the output. |
| `--allowlist-file PATH` | One literal per line. Blank lines and `#` comments are ignored. |
| `--pattern NAME=REGEX` | Extra detector. `NAME` is a lowercase identifier used in the marker. The whole match is redacted. Repeatable. The regex runs locally. |
| `--config PATH` | Read `min_entropy`, `allowlist`, and `pattern` from a small TOML file. Repeatable flags are added to the file. `--min-entropy` replaces the file's number. |
| `--clipboard` | Read the local clipboard and write the redacted text back. Do not combine with file paths. |

Pass more than one file to redact each of them. Output starts each file with `--- path`. A directory is rejected. The command does not rewrite files in place.

```toml
min_entropy = 3.5
allowlist = ["distinct-literal"]
pattern = ["widget_key=widget_[0-9]{16}"]
```

Pass `-` or omit the path to read stdin. If stdin is a terminal and you did not pass a file, logsafe exits 2 instead of waiting.

Input larger than 32 MiB is rejected. A NUL byte is treated as binary and rejected. The rejection message does not include the file contents.

### Library

```python
from logsafe import redact

result = redact(text)
result.redacted   # text with secrets replaced
result.findings   # tuple of Finding(type, count)
result.total
```

`Finding` has two fields, `type` and `count`. It does not store the matched text.

## Detectors

Prefix shapes follow vendor documentation. The regular expressions are written for this project. They are not copied from another scanner's rule file. Sources are cited in `src/logsafe/detectors/tokens.py` and below.

| Type | What matches |
| --- | --- |
| `aws_access_key_id` | `AKIA` or `ASIA` plus 16 uppercase letters or digits (20 characters total). |
| `aws_secret_access_key` | A 40-character secret only when it is labeled `aws_secret_access_key`. |
| `github_token` | `ghp_`, `gho_`, `ghu_`, `ghs_`, or `ghr_` plus 36 alphanumeric characters. |
| `github_fine_grained_pat` | `github_pat_`, 22 alphanumeric characters, `_`, 59 more. |
| `gitlab_token` | GitLab prefixes such as `glpat-`, `gldt-`, `glrt-`, `glcbt-`, `glptt-`, `gloas-`, `glft-`, `glimt-`, `glffct-`, `glsoat-`, `glagent-`, and the legacy `GR1348941` runner registration prefix. At least 20 characters follow the hyphen. |
| `slack_token` | `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `xoxs-` with numeric segments, and app-level `xapp-` tokens. |
| `slack_webhook` | `https://hooks.slack.com/services/...` webhook URLs. |
| `stripe_secret_key` | `sk_live_`, `sk_test_`, `rk_live_`, `rk_test_` plus at least 24 alphanumeric characters. |
| `stripe_webhook_secret` | `whsec_` plus at least 24 alphanumeric characters. |
| `google_api_key` | `AIza` plus 35 characters from the API-key alphabet (39 total). |
| `aliyun_access_key_id` | `LTAI` plus 16 to 21 letters or digits (20 to 25 characters total). Documented masks are 20 and 23 characters; 25 covers the longer IDs in the usual length check. The AccessKey secret is not matched by this rule. |
| `tencent_secret_id` | `AKID` plus 32 letters or digits (36 characters total). The SecretKey is not matched by this rule. |
| `volcengine_access_key_id` | `AKLT` plus 16 to 28 letters, digits, `_`, or `-` (20 to 32 characters total). The secret is not matched by this rule. |
| `azure_sas_signature` | The `sig` query value on an Azure Storage shared access signature: 43 Base64 characters plus up to two `=` marks. The rest of the URL stays. |
| `azure_account_key` | The base64 value after `AccountKey=` when it is 86 alphabet characters plus up to two `=` padding marks. |
| `basic_auth` | The password inside an `Authorization: Basic` token. The username stays in the output. |
| `npm_token` | `npm_` plus 36 alphanumeric characters. The checksum is not verified. |
| `model_api_key` | `sk-proj-` or `sk-ant-` plus at least 24 token characters, or `sk-` plus at least 32 alphanumeric characters. |
| `jwt` | Three base64url segments whose header is JSON containing `alg` and whose payload is a JSON object. The signature is not checked. |
| `pem_private_key` | `BEGIN ... PRIVATE KEY` through the matching `END` line, including RSA, EC, DSA, OPENSSH, and ENCRYPTED labels. |
| `postgres_uri`, `mysql_uri`, `mongodb_uri`, `redis_uri` | `scheme://user:password@host`, including `postgresql+driver`, `mysql+driver`, `mongodb+srv`, `redis`, and `rediss`. Only the password is replaced. |
| `uri_password` | Any other `scheme://user:password@host` URL. |
| `bearer_token` | The token after `Bearer `, when it is not itself a JWT. |
| `high_entropy_assignment` | A value assigned to `password`, `passwd`, `pwd`, `secret`, `token`, `api_key`, `access_key`, `client_secret`, `private_key`, and close variants, including after a prefix such as `db_password`. Chinese labels `密码`, `口令`, `密钥`, `秘钥`, and `令牌` are included. A mixed value must be at least 8 characters and use two character classes. At 12 characters or more it must clear the entropy threshold (default 3.5 bits per character). From 8 to 11 characters the bar is `min(threshold, 2.5)`, so `secret: openIM123` is redacted. An all-digit value on one of these keys is redacted from 6 digits, as in `password: 123456`. |

When two detectors cover the same characters, the more specific one is kept. A GitHub token assigned to `api_key` is reported as `github_token`, not as a generic assignment. A JWT after `Bearer` is reported as `jwt`. `accessKeySecret` and `secretAccessKey` count as credential labels, including the camel-case form.

The sample access key ID and sample secret access key published in the AWS documentation, and the sample secret key published in older Stripe documentation, are ignored. They show up in tutorials constantly and are not live credentials. Anything else with those shapes is still redacted.

Stripe publishable keys (`pk_live_`, `pk_test_`) are not redacted. Stripe documents them as safe to embed in client-side code.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No secrets were found, or `--exit-zero` was set and redaction succeeded. |
| 1 | One or more secrets were found. This is the useful code in CI: fail the job when a log still contains secrets, or gate a paste. |
| 2 | The command was used incorrectly, the path could not be read, the input looks binary, or the input is larger than 32 MiB. |

`--exit-zero` is for the case where you always want the redacted text and you do not want a finding to fail the process. The findings are still reported.

```bash
# Fail the job if the file contained secrets.
logsafe redact build.log

# Always succeed after redacting, and keep the summary.
logsafe redact --exit-zero build.log
```

## Limitations

These are deliberate, so a normal log does not turn into a wall of false alarms.

- A bare 40-character string is not treated as an AWS secret access key. Hashes look the same. The key has to be labeled.
- GitHub's token checksum is not verified. A string with the right prefix and length is redacted, including a made-up one. That is the right bias for a paste filter, and it is still uncommon in ordinary logs.
- GitLab tokens without a documented prefix, and older GitHub tokens that are plain 40-character hex, are not detected by the prefix rules. A labeled high-entropy assignment can still catch the hex form.
- Mixed values shorter than 8 characters, all-lowercase passphrases (`correcthorsebatterystaple` and similar), and the literal word `password` are not flagged. From 8 to 11 characters the value needs two character classes and entropy of at least 2.5 bits per character. At 12 or more the default threshold is 3.5. An all-digit password on a credential key is redacted from 6 digits (`password: 123456`). Fewer than 6 digits, and numbers that are not on a credential key, stay.
- `tokenizer=...` and `mytoken=...` are not treated as token assignments. The key has to be a whole word, or a suffix after `_` or `-` (`db_password`, `my_token`).
- Placeholder values are skipped: `password`, `changeme`, `${VAR}`, `<token>`, masks of `x` or `*`, and the same kind of obvious filler.
- URI passwords shorter than 6 characters, or whose value is one of those placeholders, are left alone. An `@` inside a password cuts the match short unless it is percent-encoded. The username and host are kept on purpose. A URL assigned to a key such as `token` is not removed as a whole; a credential-like query parameter (`api_key`, `token`, and the same list) is still checked.
- Public PEM keys and PGP blocks are not detected. Private keys that are not in PEM armor are not detected.
- Secrets split across lines are missed. ANSI color sequences are removed before matching, and they are not left in the output. UTF-16 with a BOM is read as text. UTF-16 without a BOM is read as text when NUL bytes show the endianness, which is how PowerShell 5.1 pipes ASCII and how a file that contains an ASCII secret looks. A NUL that is not part of UTF-16 is still rejected as binary.
- JWTs are recognized by structure, not by signature. `alg` is not checked against a trust list. A JWT broken across two lines is missed.
- Huawei Cloud access keys have no published prefix, so a bare key is missed unless it sits on a credential label such as `secret`.
- Custom formats are missed unless they hit the assignment rule or you pass `--pattern`.
- `--allowlist` is a literal substring. A short, common fragment would hide unrelated secrets, so entries shorter than 8 characters are rejected. Prefer a long, distinctive literal.
- The CLI reads the whole input into memory, up to 32 MiB, and does not rewrite files in place.

## Development

```bash
pip install -e ".[dev]"
ruff check src tests
pytest
```

The test suite includes a true positive for each detector, near misses, several secrets in one file, empty and binary input, and checks that sample secrets do not appear in JSON, stderr, or these documents.

## Later

Editor plugins and a custom YAML ruleset stay out of scope. `--config` only stores the flags that already exist. A one-off shape still uses `--pattern`.

## License

MIT. Copyright 2026 Chengxiang Tang (唐承翔). See [LICENSE](LICENSE).

Author: Chengxiang Tang (唐承翔). GitHub: [tangchengxiang666](https://github.com/tangchengxiang666).
