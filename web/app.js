const statusNode = document.querySelector("#status");
const sourceNode = document.querySelector("#source");
const outputNode = document.querySelector("#output");
const findingsNode = document.querySelector("#findings");
const totalNode = document.querySelector("#total");
const runButton = document.querySelector("#run");
const copyButton = document.querySelector("#copy");
const clearButton = document.querySelector("#clear");

let pyodide = null;

const TYPE_LABELS = {
  aws_access_key_id: "AWS 访问密钥 ID",
  aws_secret_access_key: "AWS 秘密访问密钥",
  github_token: "GitHub 令牌",
  github_fine_grained_pat: "GitHub 细粒度个人访问令牌",
  gitlab_token: "GitLab 令牌",
  slack_token: "Slack 令牌",
  slack_webhook: "Slack Webhook",
  stripe_secret_key: "Stripe 秘密密钥",
  stripe_webhook_secret: "Stripe Webhook 密钥",
  google_api_key: "Google API 密钥",
  aliyun_access_key_id: "阿里云 AccessKey ID",
  tencent_secret_id: "腾讯云 SecretId",
  volcengine_access_key_id: "火山引擎 AccessKey ID",
  azure_account_key: "Azure 存储账户密钥",
  azure_sas_signature: "Azure 共享访问签名",
  basic_auth: "HTTP Basic 密码",
  npm_token: "npm 访问令牌",
  model_api_key: "模型 API 密钥",
  jwt: "JWT",
  pem_private_key: "PEM 私钥",
  postgres_uri: "Postgres 连接密码",
  mysql_uri: "MySQL 连接密码",
  mongodb_uri: "MongoDB 连接密码",
  redis_uri: "Redis 连接密码",
  uri_password: "URI 密码",
  bearer_token: "Bearer 令牌",
  high_entropy_assignment: "高熵赋值",
};

function findingLabel(type) {
  return TYPE_LABELS[type] || type;
}

function setStatus(message, isError) {
  statusNode.textContent = message;
  statusNode.classList.toggle("error", Boolean(isError));
}

function showFindings(findings, total) {
  findingsNode.replaceChildren();
  if (!findings.length) {
    const item = document.createElement("li");
    item.className = "empty";
    item.textContent = total === 0 ? "没有命中。" : "没有可显示的类型。";
    findingsNode.append(item);
  } else {
    for (const finding of findings) {
      const item = document.createElement("li");
      const name = document.createElement("span");
      name.className = "name";
      name.textContent = findingLabel(finding.type);
      const count = document.createElement("span");
      count.className = "count";
      count.textContent = String(finding.count);
      item.append(name, count);
      if (TYPE_LABELS[finding.type]) {
        const id = document.createElement("span");
        id.className = "type-id";
        id.textContent = finding.type;
        item.append(id);
      }
      findingsNode.append(item);
    }
  }
  totalNode.textContent = `共 ${total} 处`;
}

async function installPackage() {
  const manifest = await (await fetch("pkg/manifest.json")).json();
  for (const path of manifest) {
    const source = await (await fetch(path)).text();
    const full = `/${path}`;
    const directory = full.slice(0, full.lastIndexOf("/"));
    pyodide.FS.mkdirTree(directory);
    pyodide.FS.writeFile(full, source);
  }
  pyodide.runPython(`
import sys
sys.path.insert(0, "/pkg")
from logsafe import redact
`);
}

function redactLocally(text) {
  pyodide.globals.set("logsafe_input", text);
  try {
    const encoded = pyodide.runPython(`
import json
from logsafe import redact
result = redact(logsafe_input)
json.dumps({
    "redacted": result.redacted,
    "findings": [{"type": item.type, "count": item.count} for item in result.findings],
    "total": result.total,
})
`);
    return JSON.parse(encoded);
  } finally {
    pyodide.globals.delete("logsafe_input");
  }
}

async function boot() {
  pyodide = await loadPyodide({
    indexURL: "https://cdn.jsdelivr.net/pyodide/v0.27.1/full/",
  });
  await installPackage();
  sourceNode.disabled = false;
  runButton.disabled = false;
  clearButton.disabled = false;
  setStatus("引擎已在浏览器里就绪。点击打码不会把原文发送出去。");
}

runButton.addEventListener("click", () => {
  try {
    const result = redactLocally(sourceNode.value);
    outputNode.value = result.redacted;
    copyButton.disabled = result.redacted.length === 0;
    showFindings(result.findings, result.total);
  } catch (error) {
    setStatus("打码失败。原文仍只留在这个页面里。", true);
    console.error(error);
  }
});

copyButton.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(outputNode.value);
    setStatus("打码结果已复制。");
  } catch (error) {
    outputNode.focus();
    outputNode.select();
    setStatus("浏览器没有允许写入剪贴板。结果已选中，可以手动复制。", true);
  }
});

clearButton.addEventListener("click", () => {
  sourceNode.value = "";
  outputNode.value = "";
  copyButton.disabled = true;
  totalNode.textContent = "";
  findingsNode.replaceChildren();
  const item = document.createElement("li");
  item.className = "empty";
  item.textContent = "还没有结果。汇总里只有类型和次数。";
  findingsNode.append(item);
  sourceNode.focus();
});

boot().catch((error) => {
  setStatus("打码引擎没有加载成功。可以改用本机命令 logsafe。", true);
  console.error(error);
});
