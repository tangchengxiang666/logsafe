"""Prefix detectors for vendor credentials.

Patterns follow formats the vendors document. They are not copied from another
scanner's rule pack.

Sources:

- AWS access key IDs: AKIA (long-term IAM) and ASIA (temporary STS), 20
  characters total. AWS General Reference, "IAM identifiers", and the STS API
  reference. Secret access keys are 40-character strings and are matched only
  when the text labels them ``aws_secret_access_key``, because a bare 40-character
  string is also the shape of a SHA-1 digest.
- GitHub: prefixes ``ghp_``, ``gho_``, ``ghu_``, ``ghs_``, ``ghr_`` plus 36
  alphanumeric characters, from "Behind GitHub's new authentication token
  formats" (GitHub Blog, 2021-04-05). Fine-grained personal access tokens use
  ``github_pat_``, 22 alphanumeric characters, an underscore, and 59 more.
  The CRC32 checksum GitHub describes is not verified: a string with the right
  shape is redacted, which favors catching a pasted token over ignoring one.
- GitLab token prefixes: GitLab's token overview (personal ``glpat-``, deploy
  ``gldt-``, runner ``glrt-``, CI job ``glcbt-``, trigger ``glptt-``, feed
  ``glft-``, incoming mail ``glimt-``, OAuth application secret ``gloas-``,
  feature-flag client ``glffct-``, SCIM ``glsoat-``, Kubernetes agent
  ``glagent-``, and the legacy runner registration prefix ``GR1348941``).
- Slack token types: ``xoxb-``, ``xoxp-``, ``xoxa-``, ``xoxr-``, ``xoxs-``, and
  app-level ``xapp-``. Webhook URLs under ``hooks.slack.com/services/`` are
  treated as secrets.
- Stripe API keys: secret ``sk_live_`` / ``sk_test_`` and restricted
  ``rk_live_`` / ``rk_test_``. Publishable ``pk_`` keys are intentionally not
  matched; Stripe documents them as safe to embed in client code. Webhook
  signing secrets use ``whsec_``.
- Google API keys: the ``AIza`` prefix and 39-character form documented for
  Google API keys.
- Volcengine AccessKey IDs are 20 to 32 characters and match
  ``AKLT[A-Za-z0-9-_]+``. BytePlus documents that length and pattern on the
  AccessKey data type. The secret is a separate 68-character value and is
  not matched here.
- Tencent Cloud SecretId is 36 characters and starts with ``AKID``.
  COS "Obtaining Security Credentials" states the 36-character length, and
  the API signature example uses the ``AKID`` prefix. The 32-character
  SecretKey is not matched here.
- Alibaba Cloud AccessKey IDs start with ``LTAI``. Security Center, "Best
  practices for preventing AccessKey and credential leaks", and the SLS
  built-in ``ACCESSKEY`` mask. The docs do not publish a single length.
  Masked examples are ``LTAI`` plus 16 marks (20 total) in OSS error
  0002-00000222, and ``LTAI`` plus 19 marks (23 total) in RAM
  ``ListAccessKeys``. This rule accepts 16 to 21 more alphanumeric
  characters (20 to 25 total): the documented masks, plus the longer IDs
  covered by the usual ``LTAI`` plus 17 to 21 check. The AccessKey secret
  is not matched here.
- npm access tokens: ``npm_`` plus 36 alphanumeric characters. npm registry
  API (the delete-token parameter) and "Announcing npm's new access token
  format" (GitHub Blog, 2021-09-23). The CRC32 checksum is not verified.
- Model API keys: Anthropic documents Developer API keys as ``sk-ant-...``
  ("Get your Claude API key"). OpenAI's cookbook and CLI docs show project
  keys as ``sk-proj-...`` and other secret keys as ``sk-...``. A bare ``sk-``
  matches only when at least 32 alphanumeric characters follow, so a short
  word such as ``sk-projection`` is left alone.
"""

from __future__ import annotations

import re

from logsafe.model import PRIORITY_PREFIX, Span

_KIND_PRIORITY = PRIORITY_PREFIX


def _bounded(body: str) -> str:
    """Match ``body`` only when it is not glued to more ASCII letters or digits.

    Word boundaries from ``\\b`` treat CJK characters as word characters, so a
    token written next to Chinese text would be missed. These lookarounds are
    ASCII-only on purpose.
    """

    return rf"(?<![A-Za-z0-9])(?:{body})(?![A-Za-z0-9])"


_GITHUB = re.compile(_bounded(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}"))
_GITHUB_FINE = re.compile(_bounded(r"github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}"))
_GITLAB = re.compile(
    _bounded(
        r"(?:glpat|gldt|glrt|glcbt|glptt|gloas|glft|glimt|glffct|glsoat|glagent)"
        r"-[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9_-]{2,})?"
    )
)
_GITLAB_LEGACY = re.compile(_bounded(r"GR1348941[A-Za-z0-9]{20}"))
_AWS_ID = re.compile(_bounded(r"(?:AKIA|ASIA)[A-Z0-9]{16}"))
_AWS_SECRET = re.compile(
    r"(?i)(?<![A-Za-z0-9])aws_secret_access_key(?![A-Za-z0-9])"
    r"['\"]?\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})"
)
_SLACK = re.compile(_bounded(r"xox[baprs]-(?:\d{8,15}-){1,3}[A-Za-z0-9]{16,32}"))
_SLACK_APP = re.compile(_bounded(r"xapp-\d-[A-Z0-9]{8,24}-\d{8,20}-[a-fA-F0-9]{32,64}"))
_SLACK_WEBHOOK = re.compile(
    r"(?<![A-Za-z0-9/])https://hooks\.slack\.com/services/"
    r"T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{16,}"
)
_STRIPE = re.compile(_bounded(r"(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{24,}"))
_STRIPE_WEBHOOK = re.compile(_bounded(r"whsec_[0-9A-Za-z]{24,}"))
_GOOGLE = re.compile(_bounded(r"AIza[0-9A-Za-z_-]{35}"))
_ALIYUN = re.compile(_bounded(r"LTAI[A-Za-z0-9]{16,21}"))
_TENCENT = re.compile(_bounded(r"AKID[A-Za-z0-9]{32}"))
_VOLCENGINE = re.compile(_bounded(r"AKLT[A-Za-z0-9_-]{16,28}"))
_NPM = re.compile(_bounded(r"npm_[A-Za-z0-9]{36}"))
_MODEL = re.compile(
    _bounded(r"sk-(?:proj-|ant-)[A-Za-z0-9_-]{24,}|sk-[A-Za-z0-9]{32,}")
)


def _spans(pattern: re.Pattern[str], text: str, kind: str, group: int = 0) -> list[Span]:
    found: list[Span] = []
    for match in pattern.finditer(text):
        start = match.start(group)
        end = match.end(group)
        if end > start:
            found.append(Span(start, end, kind, _KIND_PRIORITY))
    return found


def find_token_spans(text: str) -> list[Span]:
    found: list[Span] = []
    found.extend(_spans(_GITHUB_FINE, text, "github_fine_grained_pat"))
    found.extend(_spans(_GITHUB, text, "github_token"))
    found.extend(_spans(_GITLAB, text, "gitlab_token"))
    found.extend(_spans(_GITLAB_LEGACY, text, "gitlab_token"))
    found.extend(_spans(_AWS_ID, text, "aws_access_key_id"))
    found.extend(_spans(_AWS_SECRET, text, "aws_secret_access_key", group=1))
    found.extend(_spans(_SLACK, text, "slack_token"))
    found.extend(_spans(_SLACK_APP, text, "slack_token"))
    found.extend(_spans(_SLACK_WEBHOOK, text, "slack_webhook"))
    found.extend(_spans(_STRIPE, text, "stripe_secret_key"))
    found.extend(_spans(_STRIPE_WEBHOOK, text, "stripe_webhook_secret"))
    found.extend(_spans(_GOOGLE, text, "google_api_key"))
    found.extend(_spans(_ALIYUN, text, "aliyun_access_key_id"))
    found.extend(_spans(_TENCENT, text, "tencent_secret_id"))
    found.extend(_spans(_VOLCENGINE, text, "volcengine_access_key_id"))
    found.extend(_spans(_NPM, text, "npm_token"))
    found.extend(_spans(_MODEL, text, "model_api_key"))
    return found
