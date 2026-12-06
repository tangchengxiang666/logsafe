"""True positives and near misses for each detector."""

from __future__ import annotations

import base64

from logsafe import redact
from tests.helpers import assert_absent, assert_len, assert_redacted
from tests.samples import (
    ALIYUN_ACCESS_KEY_ID,
    ALIYUN_ACCESS_KEY_ID_LONG,
    ALIYUN_ACCESS_KEY_ID_MID,
    AWS_ACCESS_KEY_ID,
    AWS_DOC_ACCESS_KEY,
    AWS_DOC_SECRET,
    AWS_SECRET,
    AWS_TEMP_KEY_ID,
    AZURE_ACCOUNT_KEY,
    AZURE_SAS_SIGNATURE,
    BARE_HIGH,
    BEARER,
    GITHUB,
    GITHUB_FINE,
    GITHUB_MIXED,
    GITHUB_OAUTH,
    GITLAB,
    GITLAB_LEGACY,
    GITLAB_ROUTED,
    GOOGLE,
    JWT,
    JWT_NEAR,
    LOW_ENTROPY,
    MODEL_ANTHROPIC,
    MODEL_PLAIN,
    MODEL_PROJECT,
    NPM_TOKEN,
    PASSWORD,
    PEM,
    PUBLIC_PEM,
    SLACK,
    SLACK_APP,
    SLACK_WEBHOOK,
    STRIPE,
    STRIPE_DOC_SECRET,
    STRIPE_PUBLISHABLE,
    STRIPE_RESTRICTED,
    STRIPE_WEBHOOK,
    TENCENT_SECRET_ID,
    VOLCENGINE_ACCESS_KEY_ID,
    VOLCENGINE_ACCESS_KEY_ID_LONG,
)


def _kinds(text: str) -> dict[str, int]:
    result = redact(text)
    return {item.type: item.count for item in result.findings}


def test_sample_shapes() -> None:
    assert_len(AWS_ACCESS_KEY_ID, 20)
    assert_len(AWS_TEMP_KEY_ID, 20)
    assert_len(AWS_SECRET, 40)
    assert_len(AWS_DOC_SECRET, 40)
    assert_len(GITHUB, 40)
    assert_len(GITHUB_MIXED, 40)
    assert_len(GITHUB_FINE, len("github_pat_") + 22 + 1 + 59)
    assert_len(GOOGLE, 39)
    assert_len(STRIPE, len("sk_live_") + 24)
    assert_len(ALIYUN_ACCESS_KEY_ID, 20)
    assert_len(ALIYUN_ACCESS_KEY_ID_MID, 23)
    assert_len(ALIYUN_ACCESS_KEY_ID_LONG, 25)
    assert_len(TENCENT_SECRET_ID, 36)
    assert_len(AZURE_ACCOUNT_KEY, 88)
    assert_len(VOLCENGINE_ACCESS_KEY_ID, 20)
    assert_len(VOLCENGINE_ACCESS_KEY_ID_LONG, 32)
    assert_len(AZURE_SAS_SIGNATURE, 43)
    assert_len(NPM_TOKEN, 40)
    assert_len(MODEL_PROJECT, len("sk-proj-") + 24)
    assert_len(MODEL_PLAIN, len("sk-") + 32)


def test_aws_access_key_ids() -> None:
    text = f"id={AWS_ACCESS_KEY_ID} temp={AWS_TEMP_KEY_ID}"
    result = redact(text)
    assert_redacted(result.redacted, AWS_ACCESS_KEY_ID, "aws_access_key_id")
    assert_redacted(result.redacted, AWS_TEMP_KEY_ID, "aws_access_key_id")
    assert _kinds(text) == {"aws_access_key_id": 2}


def test_aws_secret_requires_a_label() -> None:
    labeled = f"aws_secret_access_key={AWS_SECRET}"
    result = redact(labeled)
    assert_redacted(result.redacted, AWS_SECRET, "aws_secret_access_key")
    assert _kinds(labeled) == {"aws_secret_access_key": 1}

    bare = redact(f"digest {AWS_SECRET} end")
    if bare.total != 0:
        raise AssertionError("bare 40-character string was treated as a secret")
    quoted = redact(f'"aws_secret_access_key": "{AWS_SECRET}"')
    assert_redacted(quoted.redacted, AWS_SECRET, "aws_secret_access_key")


def test_aws_documentation_samples_are_ignored() -> None:
    text = (
        f"aws_access_key_id={AWS_DOC_ACCESS_KEY}\n"
        f"aws_secret_access_key={AWS_DOC_SECRET}\n"
    )
    result = redact(text)
    if result.total != 0:
        raise AssertionError("published AWS samples were flagged")


def test_github_tokens() -> None:
    for secret, kind in (
        (GITHUB, "github_token"),
        (GITHUB_OAUTH, "github_token"),
        (GITHUB_FINE, "github_fine_grained_pat"),
    ):
        result = redact(f"token {secret} end")
        assert_redacted(result.redacted, secret, kind)
        assert _kinds(f"token {secret} end") == {kind: 1}


def test_github_token_glued_to_cjk_text() -> None:
    result = redact(f"令牌{GITHUB}已停用")
    assert_redacted(result.redacted, GITHUB, "github_token")


def test_github_near_misses() -> None:
    short = "ghp_" + "A" * 35
    long = "ghp_" + "A" * 37
    for value in (short, long, "ghp_not-a-token"):
        result = redact(f"see {value} here")
        if result.total != 0:
            raise AssertionError("github near miss was flagged")


def test_gitlab_tokens() -> None:
    for secret in (GITLAB, GITLAB_ROUTED, GITLAB_LEGACY, "gldt-" + "E" * 20, "glrt-" + "F" * 20):
        result = redact(f"ci {secret} ok")
        assert_redacted(result.redacted, secret, "gitlab_token")
    short = redact("ci glpat-short ok")
    if short.total != 0:
        raise AssertionError("short gitlab token was flagged")


def test_slack_tokens_and_webhook() -> None:
    for secret in (SLACK, SLACK_APP):
        result = redact(f"slack {secret}")
        assert_redacted(result.redacted, secret, "slack_token")
    hook = redact(f"hook {SLACK_WEBHOOK} done")
    assert_redacted(hook.redacted, SLACK_WEBHOOK, "slack_webhook")
    miss = redact("slack xoxb-not-a-token")
    if miss.total != 0:
        raise AssertionError("slack near miss was flagged")


def test_stripe_secret_keys_skip_publishable_keys() -> None:
    for secret in (STRIPE, STRIPE_RESTRICTED):
        result = redact(f"stripe {secret}")
        assert_redacted(result.redacted, secret, "stripe_secret_key")
    hook = redact(f"wh {STRIPE_WEBHOOK}")
    assert_redacted(hook.redacted, STRIPE_WEBHOOK, "stripe_webhook_secret")
    publishable = redact(f"client {STRIPE_PUBLISHABLE}")
    if publishable.total != 0:
        raise AssertionError("publishable stripe key was flagged")
    sample = redact(f"docs {STRIPE_DOC_SECRET}")
    if sample.total != 0:
        raise AssertionError("stripe documentation sample was flagged")
    short = redact("stripe sk_live_short")
    if short.total != 0:
        raise AssertionError("short stripe key was flagged")


def test_aliyun_npm_and_model_keys() -> None:
    cases = (
        (ALIYUN_ACCESS_KEY_ID, "aliyun_access_key_id"),
        (ALIYUN_ACCESS_KEY_ID_MID, "aliyun_access_key_id"),
        (ALIYUN_ACCESS_KEY_ID_LONG, "aliyun_access_key_id"),
        (NPM_TOKEN, "npm_token"),
        (MODEL_PROJECT, "model_api_key"),
        (MODEL_ANTHROPIC, "model_api_key"),
        (MODEL_PLAIN, "model_api_key"),
    )
    for secret, kind in cases:
        result = redact(f"token {secret} end")
        assert_redacted(result.redacted, secret, kind)
        assert _kinds(f"token {secret} end") == {kind: 1}
    glued = redact(f"令牌{ALIYUN_ACCESS_KEY_ID}已停用")
    assert_redacted(glued.redacted, ALIYUN_ACCESS_KEY_ID, "aliyun_access_key_id")
    labeled = redact(f"api_key={MODEL_PROJECT}")
    assert_redacted(labeled.redacted, MODEL_PROJECT, "model_api_key")
    if _kinds(f"api_key={MODEL_PROJECT}") != {"model_api_key": 1}:
        raise AssertionError("model key was reported as a generic assignment")
    for value in (
        "LTAI" + "A" * 15,
        "LTAI" + "A" * 22,
        "npm_" + "N" * 35,
        "npm_" + "N" * 37,
        "sk-proj-" + "P" * 23,
        "sk-" + "K" * 31,
        "sk-tooshort",
    ):
        missed = redact(f"see {value} here")
        if missed.total != 0:
            raise AssertionError("vendor-prefix near miss was flagged")


def test_camel_case_secret_names() -> None:
    for text in (f"AccessKeySecret={PASSWORD}", f'"accessKeySecret": "{PASSWORD}"'):
        result = redact(text)
        assert_redacted(result.redacted, PASSWORD, "high_entropy_assignment")


def test_tencent_secret_id_is_thirty_six_characters() -> None:
    result = redact(f"id {TENCENT_SECRET_ID} end")
    assert_redacted(result.redacted, TENCENT_SECRET_ID, "tencent_secret_id")
    labeled = f"api_key={TENCENT_SECRET_ID}"
    if _kinds(labeled) != {"tencent_secret_id": 1}:
        raise AssertionError("tencent id was reported as a generic assignment")
    for extra in (31, 33):
        missed = redact("see " + "AKID" + ("T" * extra))
        if missed.total != 0:
            raise AssertionError("tencent near miss was flagged")


def test_volcengine_access_key_id_length() -> None:
    for secret in (VOLCENGINE_ACCESS_KEY_ID, VOLCENGINE_ACCESS_KEY_ID_LONG):
        result = redact(f"id {secret} end")
        assert_redacted(result.redacted, secret, "volcengine_access_key_id")
    for extra in (15, 29):
        missed = redact("see AKLT" + ("V" * extra))
        if missed.total != 0:
            raise AssertionError("volcengine near miss was flagged")


def test_azure_sas_signature_keeps_the_url() -> None:
    sig = AZURE_SAS_SIGNATURE
    text = f"https://acct.blob.core.windows.net/c/b?sp=r&sig={sig}&se=1"
    result = redact(text)
    assert_redacted(result.redacted, sig, "azure_sas_signature")
    if "acct.blob.core.windows.net" not in result.redacted or "sp=r" not in result.redacted:
        raise AssertionError("sas url around the signature was removed")
    encoded = redact("https://acct.blob.core.windows.net/c/b?sig=" + sig + "%3D&se=1")
    assert_redacted(encoded.redacted, sig + "%3D", "azure_sas_signature")
    short = redact("https://acct.blob.core.windows.net/c/b?sig=" + ("S" * 42))
    if short.total != 0:
        raise AssertionError("short sas signature was flagged")


def test_azure_account_key_requires_the_label() -> None:
    result = redact(f"AccountKey={AZURE_ACCOUNT_KEY};")
    assert_redacted(result.redacted, AZURE_ACCOUNT_KEY, "azure_account_key")
    bare = redact(f"blob {AZURE_ACCOUNT_KEY} end")
    if bare.total != 0:
        raise AssertionError("unlabeled account key was flagged")
    short = redact("AccountKey=" + ("A" * 20))
    if short.total != 0:
        raise AssertionError("short account key was flagged")


def test_basic_auth_keeps_the_username() -> None:
    token = base64.b64encode(f"app:{PASSWORD}".encode()).decode("ascii")
    result = redact(f"Authorization: Basic {token}")
    assert_absent(result.redacted, PASSWORD)
    assert_absent(result.redacted, token)
    if "app:[REDACTED:basic_auth]" not in result.redacted:
        raise AssertionError("basic auth did not keep only the username")
    if _kinds(f"Authorization: Basic {token}") != {"basic_auth": 1}:
        raise AssertionError("basic auth finding was wrong")
    not_a_pair = base64.b64encode(b"notavalidpair").decode("ascii")
    missed = redact(f"Authorization: Basic {not_a_pair}")
    if missed.total != 0:
        raise AssertionError("basic token without a colon was flagged")


def test_ansi_sequences_are_removed() -> None:
    text = f"\x1b[31m{GITHUB}\x1b[0m"
    result = redact(text)
    assert_redacted(result.redacted, GITHUB, "github_token")
    if "\x1b" in result.redacted:
        raise AssertionError("ansi sequence was left in the output")


def test_google_api_key() -> None:
    result = redact(f"key {GOOGLE} end")
    assert_redacted(result.redacted, GOOGLE, "google_api_key")
    miss = redact("key AIzaTooShortToBeReal end")
    if miss.total != 0:
        raise AssertionError("short google key was flagged")


def test_jwt_and_near_miss() -> None:
    result = redact(f"session {JWT} end")
    assert_redacted(result.redacted, JWT, "jwt")
    miss = redact(f"session {JWT_NEAR} end")
    if miss.total != 0:
        raise AssertionError("jwt near miss was flagged")
    two = redact("header.payload.only")
    if two.total != 0:
        raise AssertionError("two-segment token was flagged")


def test_pem_private_key_ignores_public_key() -> None:
    result = redact(f"key material\n{PEM}")
    assert_redacted(result.redacted, "QUFBQUFBQUFBQUFBQUFBQQ==", "pem_private_key")
    if "BEGIN RSA PRIVATE KEY" in result.redacted:
        raise AssertionError("pem header was left in place")
    public = redact(PUBLIC_PEM)
    if public.total != 0:
        raise AssertionError("public key was flagged")
    if "BEGIN PUBLIC KEY" not in public.redacted:
        raise AssertionError("public key was modified")


def test_connection_strings() -> None:
    cases = (
        (f"postgres://app:{PASSWORD}@db.internal:5432/app", "postgres_uri"),
        (f"postgresql+psycopg2://app:{PASSWORD}@db/app", "postgres_uri"),
        (f"mysql+pymysql://app:{PASSWORD}@db:3306/app", "mysql_uri"),
        (f"mongodb+srv://app:{PASSWORD}@cluster.example/app", "mongodb_uri"),
        (f"redis://:{PASSWORD}@localhost:6379/0", "redis_uri"),
        (f"rediss://:{PASSWORD}@cache.internal:6380/0", "redis_uri"),
        (f"https://deploy:{PASSWORD}@artifacts.example/v1", "uri_password"),
    )
    for text, kind in cases:
        result = redact(text)
        assert_redacted(result.redacted, PASSWORD, kind)
        if "app:" in text and "app:" not in result.redacted and "deploy:" not in result.redacted:
            raise AssertionError("username was removed along with the password")


def test_connection_string_near_misses() -> None:
    samples = (
        "postgres://app@db.internal/app",
        "postgres://app:password@db.internal/app",
        "mysql://app:pass@db/app",
        "https://example.com/path?q=1",
        "redis://localhost:6379/0",
    )
    for text in samples:
        result = redact(text)
        if result.total != 0:
            summary = ", ".join(f"{item.type}={item.count}" for item in result.findings)
            raise AssertionError(f"uri near miss was flagged: {summary}")


def test_query_string_assignment_and_url_password() -> None:
    query = redact(f"https://example.com/path?api_key={PASSWORD}")
    assert_redacted(query.redacted, PASSWORD, "high_entropy_assignment")
    url = redact(f"token=https://user:{PASSWORD}@example.com/cb")
    assert_redacted(url.redacted, PASSWORD, "uri_password")
    if "https://user:" not in url.redacted:
        raise AssertionError("url assigned to token was removed wholesale")


def test_bearer_token() -> None:
    result = redact(f"Authorization: Bearer {BEARER}")
    assert_redacted(result.redacted, BEARER, "bearer_token")
    if not result.redacted.startswith("Authorization: Bearer "):
        raise AssertionError("bearer label was removed")
    miss = redact("Authorization: Bearer short")
    if miss.total != 0:
        raise AssertionError("short bearer token was flagged")


def test_bearer_jwt_is_reported_as_jwt() -> None:
    result = redact(f"Authorization: Bearer {JWT}")
    assert_redacted(result.redacted, JWT, "jwt")
    if _kinds(f"Authorization: Bearer {JWT}") != {"jwt": 1}:
        raise AssertionError("bearer jwt was double counted")


def test_high_entropy_assignment() -> None:
    samples = (
        f"db_password={PASSWORD}",
        f"api_key: {PASSWORD}",
        f'{{"api_key": "{PASSWORD}"}}',
        f"token='{PASSWORD}'",
        f"密码={PASSWORD}",
        f"client_secret={PASSWORD}",
    )
    for text in samples:
        result = redact(text)
        assert_redacted(result.redacted, PASSWORD, "high_entropy_assignment")


def test_numeric_password_is_redacted() -> None:
    for text in ("password: 123456", "secret: 1780308145111702593", "密码=123456"):
        result = redact(text)
        value = text.split()[-1].split("=", 1)[-1]
        assert_redacted(result.redacted, value, "high_entropy_assignment")
    missed = (
        "password: 12345",
        "im-official-user-id: 1780308145111702593",
        "port: 9500",
    )
    for text in missed:
        result = redact(text)
        if result.total != 0:
            raise AssertionError("numeric near miss was flagged")


def test_short_mixed_assignment_is_redacted() -> None:
    for text in ("secret: openIM123", "password=Admin123", "token=abcd1234"):
        result = redact(text)
        value = text.split()[-1].split("=", 1)[-1]
        assert_redacted(result.redacted, value, "high_entropy_assignment")


def test_assignment_near_misses() -> None:
    samples = (
        "password=password",
        "password=correcthorse",
        "password=short",
        "token=null",
        "api_key=${API_KEY}",
        "api_key=<token>",
        f"tokenizer={PASSWORD}",
        f"mytoken={PASSWORD}",
        f"public_key={PASSWORD}",
        "private_key=/etc/ssl/private.pem",
        "token=https://example.com/callback",
        "token=https://user:password@example.com/cb",
        f"see {BARE_HIGH} in a sentence",
        f"password={LOW_ENTROPY}",
    )
    for text in samples:
        result = redact(text)
        if result.total != 0:
            summary = ", ".join(f"{item.type}={item.count}" for item in result.findings)
            raise AssertionError(f"assignment near miss was flagged: {summary}")
    kept = redact(f"tokenizer={PASSWORD}")
    if PASSWORD not in kept.redacted:
        raise AssertionError("unlabeled lookalike was modified")


def test_specific_token_wins_over_assignment() -> None:
    text = f"api_key={GITHUB_MIXED}"
    result = redact(text)
    assert_redacted(result.redacted, GITHUB_MIXED, "github_token")
    if _kinds(text) != {"github_token": 1}:
        raise AssertionError("overlapping assignment was also reported")


def test_several_secrets_on_one_line() -> None:
    text = f"a={GITHUB} b={AWS_ACCESS_KEY_ID} c={GOOGLE}"
    result = redact(text)
    assert_redacted(result.redacted, GITHUB, "github_token")
    assert_redacted(result.redacted, AWS_ACCESS_KEY_ID, "aws_access_key_id")
    assert_redacted(result.redacted, GOOGLE, "google_api_key")
    assert result.total == 3
