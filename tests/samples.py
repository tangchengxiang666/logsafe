"""Obviously fake secrets used by the tests.

They match the documented shapes, and they are still treated as sensitive:
assertions must not print them when a check fails.
"""

from __future__ import annotations

import base64

AWS_ACCESS_KEY_ID = "AKIA" + "A" * 16
AWS_TEMP_KEY_ID = "ASIA" + "B" * 16
AWS_SECRET = "A" * 40
GITHUB = "ghp_" + "A" * 36
GITHUB_OAUTH = "gho_" + "B" * 36
GITHUB_FINE = "github_pat_" + ("A" * 22) + "_" + ("B" * 59)
GITHUB_MIXED = "ghp_" + "aA1bB2cC3dD4eE5fF6gG7hH8iI9jJ0kKlL1m"
GITLAB = "glpat-" + "C" * 20
GITLAB_ROUTED = "glpat-" + "C" * 20 + ".01"
GITLAB_LEGACY = "GR1348941" + "D" * 20
SLACK = "xoxb-123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx"
SLACK_APP = "xapp-1-A0B1C2D3E4F5-123456789012-" + ("ab" * 32)
SLACK_WEBHOOK = "https://hooks.slack.com/services/T00000000/B00000000/" + ("X" * 20)
STRIPE = "sk_live_" + "d" * 24
STRIPE_RESTRICTED = "rk_test_" + "e" * 24
STRIPE_WEBHOOK = "whsec_" + "f" * 32
STRIPE_PUBLISHABLE = "pk_live_" + "d" * 24
GOOGLE = "AIza" + "A" * 35
ALIYUN_ACCESS_KEY_ID = "LTAI" + "A" * 16
ALIYUN_ACCESS_KEY_ID_MID = "LTAI" + "B" * 19
ALIYUN_ACCESS_KEY_ID_LONG = "LTAI" + "C" * 21
TENCENT_SECRET_ID = "AKID" + "T" * 32
VOLCENGINE_ACCESS_KEY_ID = "AKLT" + "V" * 16
VOLCENGINE_ACCESS_KEY_ID_LONG = "AKLT" + "W" * 28
AZURE_ACCOUNT_KEY = "A" * 86 + "=="
AZURE_SAS_SIGNATURE = "S" * 43
NPM_TOKEN = "npm_" + "N" * 36
MODEL_PROJECT = "sk-proj-" + "P" * 24
MODEL_ANTHROPIC = "sk-ant-" + "M" * 24
MODEL_PLAIN = "sk-" + "K" * 32
PASSWORD = "N0t-A-Real-S3cret!xQ"
LOW_ENTROPY = "a1b2c3d4a1b2c3d4"
BEARER = "ZmFrZS1iZWFyZXItdG9rZW4tMTIz"
BARE_HIGH = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


JWT = ".".join(
    (
        _b64(b'{"alg":"none","typ":"JWT"}'),
        _b64(b'{"sub":"not-a-real-user"}'),
        "notarealsignature",
    )
)
JWT_NEAR = "eyJhbGciOiJIUzI1NiJ9." + _b64(b"not-json") + ".signaturexx"

PEM = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "QUFBQUFBQUFBQUFBQUFBQQ==\n"
    "-----END RSA PRIVATE KEY-----\n"
)
PUBLIC_PEM = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n"
    "-----END PUBLIC KEY-----\n"
)

# Published documentation samples. These are ignored on purpose.
AWS_DOC_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
AWS_DOC_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
STRIPE_DOC_SECRET = "sk_test_4eC39HqLyjWDarjtT1zdp7dc"

ALL_SAMPLES = (
    AWS_ACCESS_KEY_ID,
    AWS_TEMP_KEY_ID,
    AWS_SECRET,
    GITHUB,
    GITHUB_OAUTH,
    GITHUB_FINE,
    GITHUB_MIXED,
    GITLAB,
    GITLAB_ROUTED,
    GITLAB_LEGACY,
    SLACK,
    SLACK_APP,
    SLACK_WEBHOOK,
    STRIPE,
    STRIPE_RESTRICTED,
    STRIPE_WEBHOOK,
    GOOGLE,
    ALIYUN_ACCESS_KEY_ID,
    ALIYUN_ACCESS_KEY_ID_MID,
    ALIYUN_ACCESS_KEY_ID_LONG,
    TENCENT_SECRET_ID,
    VOLCENGINE_ACCESS_KEY_ID,
    VOLCENGINE_ACCESS_KEY_ID_LONG,
    AZURE_ACCOUNT_KEY,
    AZURE_SAS_SIGNATURE,
    NPM_TOKEN,
    MODEL_PROJECT,
    MODEL_ANTHROPIC,
    MODEL_PLAIN,
    PASSWORD,
    BEARER,
    JWT,
    PEM,
)
