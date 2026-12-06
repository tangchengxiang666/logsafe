# logsafe

[English](README.md)

logsafe 用来在你把日志、配置片段或命令输出贴到聊天、Issue 或工单之前，把里面的密钥打掉。你可以传一个文件，也可以从管道读入文本。输出是打码后的文本，外加一份汇总：发现了哪些类型、各有多少。汇总数的是类型和次数，不会带上密钥原文。

它只在本机运行。核心路径不会发起网络请求，没有遥测，也不需要账号。

这是 0.4 版。它是一个小而完整的本地过滤器，不是托管扫描服务，也不是套在别的产品外面的壳。

## 它不是什么

- 它不能代替仓库历史或 CI 里的密钥扫描。它只看你这次交给它的文本。
- 它不判断凭据是否仍然有效、是否已被吊销、签名是否正确。
- 它不解密，也不会去连 AWS、GitHub、Stripe 或任何其他服务。
- 没被探测器命中，只说明这段文字没对上规则，不说明这段文字可以安全公开。

## 安装

需要 Python 3.9 或更新版本。在本仓库的检出目录里：

```bash
pip install -e .
```

连测试和 lint 一起装：

```bash
pip install -e ".[dev]"
```

第一个 GitHub Release 出现在 PyPI 上之后：

```bash
pip install logsafe-redact
```

命令仍然是 `logsafe`，库仍然用 `import logsafe`。PyPI 上的项目名是 `logsafe-redact`，因为 `logsafe` 和已经存在的 `log-safe` 被看成同一个名字。安装只是把 `logsafe` 命令和库放到当前 Python 环境里，没有后台服务。

### 发布到 PyPI

`.github/workflows/release.yml` 在 GitHub Release 发布时，用[可信发布](https://docs.pypi.org/trusted-publishers/)上传。第一次发布之前：

1. 在 PyPI 上为项目名 `logsafe-redact` 添加 pending publisher：仓库 `tangchengxiang666/logsafe`、workflow 文件 `release.yml`、GitHub 环境名 `pypi`。
2. 在这个 GitHub 仓库里创建名为 `pypi` 的环境。
3. 发布一个 GitHub Release。workflow 会上传构建好的包。不要把 token 放进仓库。

### 网页

`web/` 是一个静态页面。打码在浏览器里完成，用的是同一套 Python 库。可以贴文本，也可以打开本机日志，再把打码结果下载下来。文件不会上传。汇总里每种内置类型会显示中文名、次数和行号。原文和打码结果按 git diff 对照：左边红底是删掉的，右边绿底是换上的，上下箭头在变动之间跳。仓库的 Pages 设为用 GitHub Actions 部署之后，页面在 <https://tangchengxiang666.github.io/logsafe/>。

## 用法

```bash
logsafe redact path/to/app.log
cat app.log | logsafe redact
logsafe redact --json path/to/app.log
logsafe redact --list path/to/app.log
```

在 Windows PowerShell 5.1 里，把文件路径直接传给命令。`Get-Content` 的管道经常是 UTF-16，logsafe 可以读，但传路径更稳妥。标准输出和标准错误是 UTF-8。控制台里的中文如果乱码，先执行 `chcp 65001`，或改用 PowerShell 7。

```powershell
logsafe redact .\app.log
```

`logsafe redact` 把打码后的文本写到标准输出，把简短汇总写到标准错误。`logsafe --help` 和 `logsafe redact --help` 会列出全部参数和退出码。

假如日志里有一条带密码的 Postgres URL、一枚 GitHub personal access token，以及一处赋给 `api_key` 的值，输出类似这样：

```text
2026-12-06T00:00:00Z db postgres://app:[REDACTED:postgres_uri]@db.internal:5432/app
2026-12-06T00:00:01Z auth [REDACTED:github_token]
2026-12-06T00:00:02Z api_key=[REDACTED:high_entropy_assignment]
```

标准错误：

```text
logsafe: 3 secrets redacted
  github_token: 1
  high_entropy_assignment: 1
  postgres_uri: 1
  total: 3
```

标记里写的是探测器名字。密钥原文不会出现在任何一个输出流里。

`--json` 在标准输出写一个 JSON 对象，标准错误保持为空，方便继续管道处理。`--list` 只打印汇总。`--list --json` 是只有汇总的 JSON，不包含打码后的正文。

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

### 参数

| 参数 | 作用 |
| --- | --- |
| `--json` | 标准输出为 JSON：打码文本、发现项、总数。不含密钥原文。 |
| `--list` | 只输出汇总。和 `--json` 一起用时，不写 `redacted` 字段。 |
| `--exit-zero` | 即使发现了密钥也退出 0。只想要打码结果时用这个。 |
| `--quiet` | 不打印标准错误上的汇总。 |
| `--min-entropy BITS` | 高熵赋值探测器的香农熵阈值。默认 `3.5`，范围 0 到 8。其他探测器不受影响。 |
| `--allowlist TEXT` | 匹配内容如果包含这段字面量，就保留不打码。至少 8 个字符，可重复。这段字面量本身不会被写进输出。 |
| `--allowlist-file PATH` | 从文件读取允许列表，一行一条。空行和 `#` 注释会跳过。 |
| `--pattern NAME=REGEX` | 额外探测器。`NAME` 是小写标识符，会出现在打码标记里。正则匹配到的整段都会被替换。可重复。正则只在本地执行。 |
| `--config PATH` | 从一份小的 TOML 里读 `min_entropy`、`allowlist` 和 `pattern`。可重复的开关会加到文件内容后面。`--min-entropy` 替换文件里的数字。 |
| `--clipboard` | 读取本机剪贴板，把打码后的文本写回去。不要和文件路径一起用。 |

可以一次传入多个文件，每个文件单独打码、单独计数。输出用 `--- 路径` 分开。目录会被拒绝。命令不会改原文件。

```toml
min_entropy = 3.5
allowlist = ["distinct-literal"]
pattern = ["widget_key=widget_[0-9]{16}"]
```

路径写成 `-`，或者不写路径，就从标准输入读。如果标准输入是终端，又没有给文件，logsafe 会以退出码 2 结束，而不是干等。

超过 32 MiB 的输入会被拒绝。出现 NUL 字节会当成二进制并拒绝。拒绝信息里不会带上文件内容。

### 库

```python
from logsafe import redact

result = redact(text)
result.redacted   # 打码后的文本
result.findings   # Finding(type, count) 的元组
result.total
```

`Finding` 只有 `type` 和 `count` 两个字段，不保存匹配到的原文。

## 探测器

前缀形状以各厂商自己的文档为准。正则是为本项目写的，没有从别的扫描器规则文件里拷贝。出处写在 `src/logsafe/detectors/tokens.py` 里，下面是对照表。

| 类型 | 命中什么 |
| --- | --- |
| `aws_access_key_id` | `AKIA` 或 `ASIA` 再加 16 位大写字母或数字（一共 20 位）。 |
| `aws_secret_access_key` | 只有标成 `aws_secret_access_key` 的 40 位 secret 才会命中。 |
| `github_token` | `ghp_`、`gho_`、`ghu_`、`ghs_`、`ghr_` 再加 36 位字母数字。 |
| `github_fine_grained_pat` | `github_pat_`、22 位字母数字、`_`、再加 59 位。 |
| `gitlab_token` | GitLab 前缀，例如 `glpat-`、`gldt-`、`glrt-`、`glcbt-`、`glptt-`、`gloas-`、`glft-`、`glimt-`、`glffct-`、`glsoat-`、`glagent-`，以及旧的 runner 注册前缀 `GR1348941`。连字符后面至少 20 位。 |
| `slack_token` | 带数字段的 `xoxb-`、`xoxp-`、`xoxa-`、`xoxr-`、`xoxs-`，以及应用级 `xapp-`。 |
| `slack_webhook` | `https://hooks.slack.com/services/...` 这种 webhook URL。 |
| `stripe_secret_key` | `sk_live_`、`sk_test_`、`rk_live_`、`rk_test_` 再加至少 24 位字母数字。 |
| `stripe_webhook_secret` | `whsec_` 再加至少 24 位字母数字。 |
| `google_api_key` | `AIza` 再加 35 位 API key 字母表中的字符（一共 39 位）。 |
| `aliyun_access_key_id` | `LTAI` 再加 16 到 21 位字母或数字（一共 20 到 25 位）。文档里的掩码示例是 20 位和 23 位；25 位用来盖住常见长度检查里更长的那一档。这条规则不匹配 AccessKey Secret。 |
| `tencent_secret_id` | `AKID` 再加 32 位字母或数字（一共 36 位）。这条规则不匹配 SecretKey。 |
| `volcengine_access_key_id` | `AKLT` 再加 16 到 28 位字母、数字、`_` 或 `-`（一共 20 到 32 位）。这条规则不匹配 Secret。 |
| `azure_sas_signature` | Azure Storage 共享访问签名里的 `sig`。43 位 Base64 字符，最多再加两个 `=`。URL 的其余部分保留。 |
| `azure_account_key` | `AccountKey=` 后面的 base64。主体 86 位，末尾最多两个 `=`。 |
| `basic_auth` | `Authorization: Basic` 里的密码。用户名留在输出里。 |
| `npm_token` | `npm_` 再加 36 位字母数字。不校验校验和。 |
| `model_api_key` | `sk-proj-` 或 `sk-ant-` 再加至少 24 位令牌字符，或者 `sk-` 再加至少 32 位字母数字。 |
| `jwt` | 三段 base64url。头部要能解成带 `alg` 的 JSON，载荷要是 JSON 对象。不校验签名。 |
| `pem_private_key` | 从 `BEGIN ... PRIVATE KEY` 到对应的 `END`，包括 RSA、EC、DSA、OPENSSH 和 ENCRYPTED。 |
| `postgres_uri`、`mysql_uri`、`mongodb_uri`、`redis_uri` | `scheme://user:password@host`。包括 `postgresql+driver`、`mysql+driver`、`mongodb+srv`、`redis` 和 `rediss`。只替换密码。 |
| `uri_password` | 其他带用户名和密码的 `scheme://user:password@host`。 |
| `bearer_token` | `Bearer ` 后面的令牌。如果它本身是 JWT，则记成 `jwt`。 |
| `high_entropy_assignment` | 赋给 `password`、`passwd`、`pwd`、`secret`、`token`、`api_key`、`access_key`、`client_secret`、`private_key` 及相近写法的值。`db_password` 这类前缀也算。中文标签 `密码`、`口令`、`密钥`、`秘钥`、`令牌` 也算。混合值至少 8 位、至少两类字符。12 位及以上用熵阈值（默认每字符 3.5 比特）。8 到 11 位用 `min(阈值, 2.5)`，所以 `secret: openIM123` 会命中。写在这些字段上的纯数字从 6 位起也打码，例如 `password: 123456`。 |

两处探测器盖住同一段字符时，保留更具体的那个。赋给 `api_key` 的 GitHub token 记为 `github_token`，不记成普通赋值。`Bearer` 后面的 JWT 记为 `jwt`。`accessKeySecret` 和 `secretAccessKey` 也算凭据字段名，包括驼峰写法。

AWS 文档里公开的示例 access key ID 和示例 secret access key，以及较早 Stripe 文档里的示例 secret key，会被忽略。它们在教程里到处都是，并不是正在使用的凭据。其他符合形状的字符串仍会打码。

Stripe 的可公开密钥（`pk_live_`、`pk_test_`）不打码。Stripe 的文档把它们定义成可以放进客户端代码的值。

## 退出码

| 退出码 | 含义 |
| --- | --- |
| 0 | 没有发现密钥；或者设置了 `--exit-zero`，并且打码成功。 |
| 1 | 发现了一处或多处密钥。在 CI 里可以用这个码让任务失败，例如拦住一份还带着密钥的日志。 |
| 2 | 用法不对、路径读不了、输入像二进制，或输入超过 32 MiB。 |

`--exit-zero` 用于你只要打码结果、不希望发现密钥就让进程失败的场合。汇总仍然会给出。

```bash
# 文件里有密钥就让任务失败
logsafe redact build.log

# 打码之后总是成功，汇总照常打印
logsafe redact --exit-zero build.log
```

## 局限

这些限制是故意的，免得一份普通日志被误报淹没。

- 单独出现的 40 位字符串不会当成 AWS secret access key。哈希也是这个形状。必须带上字段名。
- 不校验 GitHub token 的校验和。前缀和长度对得上就会打码，包括编出来的字符串。对“粘贴前过滤”来说，这个偏向是对的，普通日志里也很少撞上。
- 没有公开前缀的 GitLab token，以及旧式 40 位十六进制 GitHub token，不会被前缀规则命中。如果它写在 `api_key=` 这类字段后面，高熵赋值规则仍可能打中。
- 短于 8 位的混合值、全小写口令（例如一长串单词拼起来的 passphrase），以及字面量 `password`，都不会命中。8 到 11 位要混用至少两类字符，并且熵不低于每字符 2.5 比特。12 位及以上默认不低于 3.5 比特。纯数字不看熵：写在密钥字段上、至少 6 位就会打码，例如 `password: 123456`。短于 6 位的数字，以及没有写在密钥字段上的数字（用户 ID、端口），仍然留下。
- `tokenizer=...` 和 `mytoken=...` 不会当成 token 赋值。键名必须是完整单词，或者 `_`、`-` 后面的后缀（`db_password`、`my_token`）。
- 占位符会跳过：`password`、`changeme`、`${VAR}`、`<token>`、由 `x` 或 `*` 组成的掩码，以及同类的明显填充值。
- URI 里短于 6 位的密码，或密码本身是上述占位符的，会留着。密码里如果有未编码的 `@`，匹配会在那里截断。用户名和主机是有意保留的，方便你还认得这条日志。赋给 `token` 这类键的整段 URL 不会被整段删掉；查询参数本身如果叫 `api_key`、`token` 等，仍会按赋值规则检查。
- 公钥 PEM 和 PGP 块不检测。没有 PEM 装甲的私钥不检测。
- 被断行拆开的密钥会漏掉。ANSI 颜色序列会在匹配前去掉，输出里也不保留。带 BOM 的 UTF-16 会按文本读取。不带 BOM 的 UTF-16，在 NUL 能表明字节序时也会按文本读取。PowerShell 5.1 的管道，以及文件里夹着 ASCII 密钥时，就是这个形状。不属于 UTF-16 的 NUL 仍会当成二进制拒绝。
- JWT 只认结构，不认签名，也不检查 `alg` 是否在信任列表里。断成两行的 JWT 会漏掉。
- 华为云访问密钥没有公开的固定前缀，所以单独出现时不会命中，除非它写在 `secret` 这类凭据字段后面。
- 自定义格式默认检测不到，除非它撞上赋值规则，或者你自己传了 `--pattern`。
- `--allowlist` 是字面量子串。太短、太常见的片段会把不相干的密钥也放过去，所以短于 8 个字符的条目会被拒绝。请用足够长、足够独特的字面量。
- 命令行会把输入整段读进内存，上限 32 MiB，并且不会直接改原文件。

## 开发

```bash
pip install -e ".[dev]"
ruff check src tests
pytest
```

测试覆盖每个探测器的正例、容易误报的反例、一个文件里多条密钥、空输入和二进制输入，并确认示例密钥不会出现在 JSON、标准错误或这两份说明里。

## 以后

编辑器插件和自定义 YAML 规则集仍然不做。`--config` 只保存已经存在的那些开关。一次性的额外形状继续用 `--pattern`。

## 许可证

MIT。Copyright 2026 Chengxiang Tang（唐承翔）。见 [LICENSE](LICENSE)。

作者：Chengxiang Tang（唐承翔）。GitHub：[tangchengxiang666](https://github.com/tangchengxiang666)。
