# Contributing

logsafe is maintained by Chengxiang Tang (唐承翔). Issues and patches are welcome once the repository is published under [tangchengxiang666](https://github.com/tangchengxiang666).

## Setup

Python 3.9 or newer.

```bash
pip install -e ".[dev]"
ruff check src tests
pytest
```

GitHub Actions runs the same lint and test commands on push and on pull requests, on Python 3.9, 3.10, 3.11, and 3.12, and on Ubuntu and Windows.

Publishing to PyPI is a GitHub Release. The workflow `.github/workflows/release.yml` uses trusted publishing and the GitHub environment named `pypi`. Before the first release, add a PyPI pending publisher for the project name `logsafe-redact`, this repository, the workflow file, and that environment, and create the `pypi` environment on GitHub. Do not store a PyPI token in the repository.

## What a change should keep true

- The core path stays local. Do not add network calls, telemetry, or an account.
- A finding is a type and a count. Do not put the matched secret, or the line that held it, into results, logs, error messages, or assertion text.
- New detectors should prefer a documented vendor prefix over a broad entropy rule. If you add one, cite the public format in the detector module and in both READMEs, and add a true positive plus a near miss.
- README.md and README.zh-CN.md should stay in step: what the tool is, what it is not, install, examples, detectors, exit codes, and limitations.
- Examples in the docs must not contain secret material, including the dummy values in `tests/samples.py`. The test suite checks this.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/) in Chinese, for example `fix: 避免把文档示例密钥当成真实命中`.

## 中文

logsafe 由唐承翔维护。改代码时请保持：核心路径不联网；发现项只有类型和次数；文档示例和错误信息里不出现密钥原文。两份 README 要一起改。提交说明使用中文 Conventional Commits。
