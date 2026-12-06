const statusNode = document.querySelector("#status");
const sourceNode = document.querySelector("#source");
const outputNode = document.querySelector("#output");
const findingsNode = document.querySelector("#findings");
const totalNode = document.querySelector("#total");
const runButton = document.querySelector("#run");
const copyButton = document.querySelector("#copy");
const clearButton = document.querySelector("#clear");

let pyodide = null;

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
      item.textContent = `${finding.type}：${finding.count}`;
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
