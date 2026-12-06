const statusNode = document.querySelector("#status");
const sourceNode = document.querySelector("#source");
const outputNode = document.querySelector("#output");
const findingsNode = document.querySelector("#findings");
const totalNode = document.querySelector("#total");
const runButton = document.querySelector("#run");
const copyButton = document.querySelector("#copy");
const downloadButton = document.querySelector("#download");
const openButton = document.querySelector("#open");
const fileInput = document.querySelector("#file");
const clearButton = document.querySelector("#clear");
const prevButton = document.querySelector("#prev");
const nextButton = document.querySelector("#next");
const jumpNode = document.querySelector("#jump");
const sourceScroller = document.querySelector("#source-scroller");
const outputScroller = document.querySelector("#output-scroller");
const sourceGutter = document.querySelector("#source-gutter");
const outputGutter = document.querySelector("#output-gutter");
const sourceLayer = document.querySelector("#source-layer");
const outputLayer = document.querySelector("#output-layer");
const outputPlaceholder = document.querySelector("#output-placeholder");
const sourceMeta = document.querySelector("#source-meta");
const outputMeta = document.querySelector("#output-meta");
const editButton = document.querySelector("#edit");
const panesNode = document.querySelector(".panes");
const diffNav = document.querySelector("#diff-nav");

const ROW = 22;

let pyodide = null;
let applying = false;
let syncing = false;
let linked = false;
let hits = [];
let hunks = [];
let cursor = -1;
let scannedText = "";
let redactedText = "";
let sourceNames = [];

const MAX_LOG_BYTES = 32 * 1024 * 1024;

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

function lineStarts(text) {
  const starts = [0];
  for (let index = 0; index < text.length; index += 1) {
    if (text.charCodeAt(index) === 10) starts.push(index + 1);
  }
  return starts;
}

function lineAt(text, offset) {
  const capped = Math.max(0, Math.min(offset, text.length));
  let line = 1;
  for (let index = 0; index < capped; index += 1) {
    if (text.charCodeAt(index) === 10) line += 1;
  }
  return line;
}

function buildRows(scanned, redacted, ranges) {
  const rows = [];

  function closeRow() {
    if (rows.length) rows[rows.length - 1].open = false;
  }

  function current() {
    if (!rows.length || !rows[rows.length - 1].open) {
      rows.push({
        orig: [],
        red: [],
        origPad: false,
        redPad: false,
        open: true,
        hits: [],
      });
    }
    return rows[rows.length - 1];
  }

  function appendShared(text) {
    if (!text) return;
    const parts = text.split("\n");
    parts.forEach((part, index) => {
      const row = current();
      if (part) {
        row.orig.push({ text: part, hit: null });
        row.red.push({ text: part, hit: null });
      }
      if (index < parts.length - 1) closeRow();
    });
  }

  function appendHit(origText, redText, index) {
    const origParts = origText.split("\n");
    const redParts = redText.split("\n");
    const count = Math.max(origParts.length, redParts.length);
    for (let part = 0; part < count; part += 1) {
      const row = part === 0 ? current() : (closeRow(), current());
      if (part < origParts.length) {
        if (origParts[part]) row.orig.push({ text: origParts[part], hit: index });
      } else {
        row.origPad = true;
      }
      if (part < redParts.length) {
        if (redParts[part]) row.red.push({ text: redParts[part], hit: index });
      } else {
        row.redPad = true;
      }
      row.hits.push(index);
      if (part < count - 1) closeRow();
    }
  }

  let origCursor = 0;
  for (const hit of ranges) {
    appendShared(scanned.slice(origCursor, hit.origStart));
    appendHit(
      scanned.slice(hit.origStart, hit.origEnd),
      redacted.slice(hit.redStart, hit.redEnd),
      hit.index,
    );
    origCursor = hit.origEnd;
  }
  appendShared(scanned.slice(origCursor));
  if (!rows.length) current();

  let origLine = 1;
  let redLine = 1;
  rows.forEach((row, index) => {
    row.row = index;
    if (row.origPad) row.origLine = null;
    else {
      row.origLine = origLine;
      origLine += 1;
    }
    if (row.redPad) row.redLine = null;
    else {
      row.redLine = redLine;
      redLine += 1;
    }
  });
  return rows;
}

function showFindings(findings, total) {
  findingsNode.replaceChildren();
  if (!findings.length) {
    const item = document.createElement("li");
    item.className = "empty";
    item.textContent = total === 0 ? "没有命中。" : "没有可显示的类型。";
    findingsNode.append(item);
    totalNode.textContent = total === 0 ? "" : `共 ${total} 处`;
    return;
  }

  const max = Math.max(...findings.map((item) => item.count), 1);
  for (const finding of findings) {
    const item = document.createElement("li");
    item.className = "finding";
    item.dataset.type = finding.type;
    const main = document.createElement("button");
    main.type = "button";
    main.className = "finding-main";
    const owned = hits.filter((hit) => hit.type === finding.type);
    main.addEventListener("click", () => {
      if (owned.length) setCursor(hunkForHit(owned[0].index), true);
    });

    const name = document.createElement("span");
    name.className = "name";
    name.textContent = findingLabel(finding.type);
    main.append(name);
    if (TYPE_LABELS[finding.type]) {
      const id = document.createElement("span");
      id.className = "type-id";
      id.textContent = finding.type;
      main.append(id);
    }
    const count = document.createElement("span");
    count.className = "count";
    count.textContent = `${finding.count} 处`;
    main.append(count);
    const meter = document.createElement("span");
    meter.className = "meter";
    const bar = document.createElement("span");
    bar.style.width = `${Math.round((finding.count / max) * 100)}%`;
    meter.append(bar);
    main.append(meter);

    const lines = document.createElement("div");
    lines.className = "lines";
    const seen = new Map();
    for (const hit of owned) {
      const base = hit.origLine === hit.origEndLine
        ? `第 ${hit.origLine} 行`
        : `第 ${hit.origLine}–${hit.origEndLine} 行`;
      const used = (seen.get(base) || 0) + 1;
      seen.set(base, used);
      const button = document.createElement("button");
      button.type = "button";
      button.className = "line-jump";
      button.dataset.hunk = String(hunkForHit(hit.index));
      button.textContent = used > 1 || owned.filter((item) => {
        const label = item.origLine === item.origEndLine
          ? `第 ${item.origLine} 行`
          : `第 ${item.origLine}–${item.origEndLine} 行`;
        return label === base;
      }).length > 1
        ? `${base} · ${used}`
        : base;
      button.addEventListener("click", () => setCursor(hunkForHit(hit.index), true));
      lines.append(button);
    }
    item.append(main, lines);
    findingsNode.append(item);
  }
  const covered = new Set();
  for (const hit of hits) {
    for (let line = hit.origLine; line <= hit.origEndLine; line += 1) covered.add(line);
  }
  totalNode.textContent = `共 ${total} 处 · ${covered.size} 行`;
}

function hunkForHit(index) {
  return hunks.findIndex((hunk) => hunk.hits.includes(index));
}

function paintSegments(rowNode, segments, side) {
  for (const segment of segments) {
    if (segment.hit === null) {
      rowNode.append(document.createTextNode(segment.text));
      continue;
    }
    const mark = document.createElement("mark");
    mark.className = side === "orig" ? "token del" : "token add";
    mark.title = findingLabel(hits[segment.hit].type);
    mark.textContent = segment.text;
    rowNode.append(mark);
  }
}

function paintSide(gutter, layer, rows, side) {
  gutter.replaceChildren();
  layer.replaceChildren();
  const numbers = rows.map((row) => (side === "orig" ? row.origLine : row.redLine)).filter(Boolean);
  const widest = numbers.length ? String(Math.max(...numbers)).length : 1;
  gutter.style.minWidth = `${widest + 1}ch`;
  for (const row of rows) {
    const lineNo = side === "orig" ? row.origLine : row.redLine;
    const pad = side === "orig" ? row.origPad : row.redPad;
    const changed = row.hits.length > 0;
    const cell = document.createElement("span");
    const sign = document.createElement("i");
    if (changed && !pad) {
      cell.classList.add(side === "orig" ? "del" : "add");
      sign.textContent = side === "orig" ? "−" : "+";
    }
    cell.append(sign, document.createTextNode(lineNo ? String(lineNo) : ""));
    if (changed) cell.dataset.hunks = row.hits.map((index) => hunkForHit(index)).join(",");
    gutter.append(cell);

    const line = document.createElement("div");
    line.className = "ln";
    line.dataset.row = String(row.row);
    if (lineNo) line.dataset.line = String(lineNo);
    if (changed) {
      line.classList.add(pad ? "pad" : side === "orig" ? "del" : "add");
      line.dataset.hunks = row.hits.map((index) => hunkForHit(index)).join(",");
    }
    paintSegments(line, side === "orig" ? row.orig : row.red, side);
    layer.append(line);
  }
}

function buildHunks(rows) {
  const grouped = new Map();
  for (const row of rows) {
    for (const index of row.hits) {
      let hunk = grouped.get(index);
      if (!hunk) {
        hunk = {
          start: row.row,
          end: row.row,
          hits: [index],
          origStart: row.origLine,
          origEnd: row.origLine,
        };
        grouped.set(index, hunk);
      }
      hunk.end = row.row;
      if (row.origLine) {
        if (!hunk.origStart) hunk.origStart = row.origLine;
        hunk.origEnd = row.origLine;
      }
    }
  }
  return [...grouped.values()].sort((left, right) => left.start - right.start || left.hits[0] - right.hits[0]);
}

function fillPlain(text) {
  const starts = lineStarts(text);
  sourceGutter.replaceChildren();
  sourceLayer.replaceChildren();
  sourceGutter.style.minWidth = `${String(starts.length).length + 1}ch`;
  for (let index = 0; index < starts.length; index += 1) {
    const cell = document.createElement("span");
    cell.textContent = String(index + 1);
    sourceGutter.append(cell);
    const start = starts[index];
    const end = index + 1 < starts.length ? starts[index + 1] - 1 : text.length;
    const line = document.createElement("div");
    line.className = "ln";
    line.dataset.line = String(index + 1);
    line.textContent = text.slice(start, end);
    sourceLayer.append(line);
  }
}

function paintCurrent() {
  const active = cursor >= 0 ? String(cursor) : "";
  const hunk = cursor >= 0 ? hunks[cursor] : null;
  for (const node of document.querySelectorAll(".ln, .gutter span")) {
    const ids = (node.dataset.hunks || "").split(",").filter(Boolean);
    const on = Boolean(active) && ids.includes(active);
    node.classList.toggle("current", on);
    node.classList.toggle("hunk-start", on && hunk && node.dataset.row === String(hunk.start));
    node.classList.toggle("hunk-end", on && hunk && node.dataset.row === String(hunk.end));
  }
  for (const button of document.querySelectorAll(".line-jump")) {
    const on = button.dataset.hunk === active;
    if (on) button.setAttribute("aria-current", "true");
    else button.removeAttribute("aria-current");
  }
  const activeTypes = hunk ? new Set(hunk.hits.map((index) => hits[index].type)) : new Set();
  for (const card of document.querySelectorAll(".finding")) {
    card.classList.toggle("is-current", activeTypes.has(card.dataset.type));
  }
  diffNav.hidden = hunks.length === 0;
  if (!hunk) {
    jumpNode.textContent = "0/0";
  } else {
    const where = hunk.origStart === hunk.origEnd
      ? `${hunk.origStart}`
      : `${hunk.origStart}–${hunk.origEnd}`;
    jumpNode.textContent = `${cursor + 1}/${hunks.length}\n${where}`;
  }
  prevButton.disabled = cursor <= 0;
  nextButton.disabled = cursor < 0 || cursor >= hunks.length - 1;
}

function scrollToHunk(hunk) {
  const top = Math.max(0, 12 + hunk.start * ROW - ROW * 2);
  sourceScroller.scrollTop = top;
  outputScroller.scrollTop = top;
}

function setCursor(index, scroll) {
  if (!hunks.length) cursor = -1;
  else cursor = Math.max(0, Math.min(hunks.length - 1, index));
  paintCurrent();
  if (!scroll || cursor < 0) return;
  syncing = true;
  scrollToHunk(hunks[cursor]);
  syncing = false;
}

function sourceLabel(lineCount, extra) {
  const parts = [];
  if (sourceNames.length === 1) parts.push(sourceNames[0]);
  else if (sourceNames.length > 1) parts.push(`${sourceNames.length} 个文件`);
  parts.push(`${lineCount} 行`);
  if (extra) parts.push(extra);
  return parts.join(" · ");
}

function decodeUtf16(bytes) {
  if (bytes.length < 8 || bytes.length % 2) return null;
  let nulLe = 0;
  let nulBe = 0;
  for (let index = 1; index < bytes.length; index += 2) {
    if (bytes[index] === 0) nulLe += 1;
  }
  for (let index = 0; index < bytes.length; index += 2) {
    if (bytes[index] === 0) nulBe += 1;
  }
  let encoding = "";
  if (nulLe >= 4 && nulLe >= nulBe * 4) encoding = "utf-16le";
  else if (nulBe >= 4 && nulBe >= nulLe * 4) encoding = "utf-16be";
  else return null;
  let text = "";
  try {
    text = new TextDecoder(encoding, { fatal: true }).decode(bytes);
  } catch (error) {
    return null;
  }
  let controls = 0;
  for (const char of text) {
    const code = char.charCodeAt(0);
    if (code < 32 && char !== "\t" && char !== "\n" && char !== "\r") controls += 1;
  }
  if (text && controls * 20 > text.length) return null;
  return text;
}

function decodeLogBytes(data, name) {
  if (data.byteLength > MAX_LOG_BYTES) {
    throw new Error(`${name} 超过 32 MiB，没有读入。`);
  }
  const bytes = new Uint8Array(data);
  const hasBom = bytes.length >= 2 && (
    (bytes[0] === 0xff && bytes[1] === 0xfe) || (bytes[0] === 0xfe && bytes[1] === 0xff)
  );
  if (hasBom) {
    try {
      return new TextDecoder("utf-16", { fatal: true }).decode(bytes);
    } catch (error) {
      throw new Error(`${name} 像是二进制文件，没有读入。`);
    }
  }
  if (!bytes.includes(0)) {
    const utf8 = bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf
      ? bytes.subarray(3)
      : bytes;
    return new TextDecoder("utf-8").decode(utf8);
  }
  const text = decodeUtf16(bytes);
  if (text == null) throw new Error(`${name} 像是二进制文件，没有读入。`);
  return text;
}

function downloadName() {
  if (sourceNames.length !== 1) return "logsafe-redacted.txt";
  const name = sourceNames[0];
  const dot = name.lastIndexOf(".");
  if (dot <= 0) return `${name}.redacted.txt`;
  return `${name.slice(0, dot)}.redacted${name.slice(dot)}`;
}

async function loadLogFiles(files) {
  const parts = [];
  for (const file of files) {
    const text = decodeLogBytes(await file.arrayBuffer(), file.name);
    parts.push(files.length > 1 ? `--- ${file.name}\n${text}` : text);
  }
  sourceNames = files.map((file) => file.name);
  applying = true;
  sourceNode.value = parts.join("\n");
  applying = false;
  renderPlain(sourceNode.value);
  const label = files.length === 1 ? files[0].name : `${files.length} 个文件`;
  setStatus(`已在本机读入 ${label}。文件没有上传。`);
}

function renderPlain(text) {
  scannedText = text;
  redactedText = "";
  hits = [];
  cursor = -1;
  linked = false;
  hunks = [];
  panesNode.classList.remove("is-linked");
  editButton.hidden = true;
  diffNav.hidden = true;
  fillPlain(text);
  outputGutter.replaceChildren();
  outputLayer.replaceChildren();
  outputPlaceholder.hidden = false;
  outputNode.value = "";
  copyButton.disabled = true;
  downloadButton.disabled = true;
  sourceMeta.textContent = sourceLabel(lineStarts(text).length, "可编辑");
  outputMeta.textContent = "等待打码";
  paintCurrent();
}

function annotateHits(payload) {
  return payload.hits.map((hit, index) => ({
    ...hit,
    index,
    origLine: lineAt(payload.scanned, hit.origStart),
    origEndLine: lineAt(payload.scanned, Math.max(hit.origStart, hit.origEnd - 1)),
    redLine: lineAt(payload.redacted, hit.redStart),
    redEndLine: lineAt(payload.redacted, Math.max(hit.redStart, hit.redEnd - 1)),
  }));
}

function applyResult(payload) {
  applying = true;
  sourceNode.value = payload.scanned;
  applying = false;
  scannedText = payload.scanned;
  redactedText = payload.redacted;
  hits = annotateHits(payload);
  linked = true;
  outputNode.value = payload.redacted;
  copyButton.disabled = payload.redacted.length === 0;
  downloadButton.disabled = payload.redacted.length === 0;
  outputPlaceholder.hidden = true;
  const rows = buildRows(payload.scanned, payload.redacted, hits);
  hunks = buildHunks(rows);
  for (const hit of hits) hit.row = rows.findIndex((row) => row.hits.includes(hit.index));
  panesNode.classList.add("is-linked");
  editButton.hidden = false;
  paintSide(sourceGutter, sourceLayer, rows, "orig");
  paintSide(outputGutter, outputLayer, rows, "red");
  const covered = new Set();
  for (const hit of hits) {
    for (let line = hit.origLine; line <= hit.origEndLine; line += 1) covered.add(line);
  }
  sourceMeta.textContent = sourceLabel(lineStarts(payload.scanned).length);
  outputMeta.textContent = hits.length
    ? `${lineStarts(payload.redacted).length} 行 · ${covered.size} 行有打码`
    : `${lineStarts(payload.redacted).length} 行 · 没有打码`;
  showFindings(payload.findings, payload.total);
  setCursor(hunks.length ? 0 : -1, true);
}

function invalidate() {
  const text = sourceNode.value;
  renderPlain(text);
  findingsNode.replaceChildren();
  const item = document.createElement("li");
  item.className = "empty";
  item.textContent = "原文已改。再点一次打码后，对照和汇总会更新。";
  findingsNode.append(item);
  totalNode.textContent = "";
  setStatus("原文已改。再点一次打码。");
}

async function installPackage() {
  const manifest = await (await fetch("pkg/manifest.json", { cache: "reload" })).json();
  for (const path of manifest) {
    const source = await (await fetch(path, { cache: "reload" })).text();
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
from logsafe.detectors import find_builtin_spans
from logsafe.detectors.assignment import DEFAULT_MIN_ENTROPY
from logsafe.engine import _ANSI, _keep, _select

raw = logsafe_input
text = _ANSI.sub("", raw)
spans = find_builtin_spans(text, min_entropy=DEFAULT_MIN_ENTROPY)
chosen = _select([span for span in spans if _keep(text, span, ())])
chosen.sort(key=lambda span: span.start)
delta = 0
hits = []
for span in chosen:
    marker = span.marker if span.marker is not None else "[REDACTED:%s]" % span.kind
    red_start = span.start + delta
    red_end = red_start + len(marker)
    delta += len(marker) - (span.end - span.start)
    hits.append({
        "type": span.kind,
        "origStart": span.start,
        "origEnd": span.end,
        "redStart": red_start,
        "redEnd": red_end,
    })
built = text
for span in reversed(chosen):
    marker = span.marker if span.marker is not None else "[REDACTED:%s]" % span.kind
    built = built[:span.start] + marker + built[span.end:]
result = redact(raw)
if built != result.redacted:
    hits = []
logsafe_payload = json.dumps({
    "scanned": text,
    "redacted": result.redacted,
    "findings": [{"type": item.type, "count": item.count} for item in result.findings],
    "total": result.total,
    "hits": hits,
})
logsafe_payload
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

function bindScroll(scroller) {
  scroller.addEventListener("scroll", () => {
    if (syncing || !linked) return;
    const other = scroller === sourceScroller ? outputScroller : sourceScroller;
    syncing = true;
    other.scrollTop = scroller.scrollTop;
    other.scrollLeft = scroller.scrollLeft;
    syncing = false;
  });
}

function jumpBy(step) {
  if (!hits.length) return;
  setCursor(cursor + step, true);
}

runButton.addEventListener("click", () => {
  try {
    const before = sourceNode.value;
    const result = redactLocally(before);
    applyResult(result);
    const removedColor = before !== result.scanned;
    if (!result.hits.length && result.total > 0) {
      setStatus("结果已经打码，但这边没能标出对应行。", true);
    } else if (result.total === 0) {
      setStatus(removedColor
        ? "没有命中。终端颜色码已去掉，两边仍会一起滚动。"
        : "没有命中。两边仍会一起滚动。");
    } else {
      setStatus(removedColor
        ? `已标出 ${result.total} 处。终端颜色码已去掉。左边红底是删掉的，右边绿底是换上的。`
        : `已标出 ${result.total} 处。左边红底是删掉的，右边绿底是换上的，中间箭头可以上下跳。`);
    }
  } catch (error) {
    setStatus("打码失败。原文仍只留在这个页面里。", true);
    console.error(error);
  }
});

openButton.addEventListener("click", () => fileInput.click());

fileInput.addEventListener("change", () => {
  const files = [...fileInput.files];
  fileInput.value = "";
  if (!files.length) return;
  loadLogFiles(files).catch((error) => {
    setStatus(error.message || "文件没有读入。", true);
  });
});

sourceScroller.addEventListener("dragover", (event) => {
  event.preventDefault();
});

sourceScroller.addEventListener("drop", (event) => {
  event.preventDefault();
  const files = [...event.dataTransfer.files];
  if (!files.length) return;
  loadLogFiles(files).catch((error) => {
    setStatus(error.message || "文件没有读入。", true);
  });
});

downloadButton.addEventListener("click", () => {
  const blob = new Blob([outputNode.value], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = downloadName();
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
  setStatus(`已开始下载 ${link.download}。这个文件只在这台电脑上生成。`);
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
  sourceNames = [];
  applying = true;
  sourceNode.value = "";
  applying = false;
  renderPlain("");
  findingsNode.replaceChildren();
  const item = document.createElement("li");
  item.className = "empty";
  item.textContent = "还没有结果。打码后这里列出类型、次数和行号，不会列出密钥原文。";
  findingsNode.append(item);
  totalNode.textContent = "";
  setStatus("已清空。文本没有离开这台电脑。");
  sourceNode.focus();
});

prevButton.addEventListener("click", () => jumpBy(-1));
nextButton.addEventListener("click", () => jumpBy(1));

sourceNode.addEventListener("input", () => {
  if (applying) return;
  invalidate();
});

sourceNode.addEventListener("click", () => {
  if (!linked) return;
  const line = lineAt(sourceNode.value, sourceNode.selectionStart);
  const index = hits.findIndex((hit) => line >= hit.origLine && line <= hit.origEndLine);
  if (index >= 0) setCursor(hunkForHit(index), false);
});

sourceNode.addEventListener("keyup", () => {
  const line = lineAt(sourceNode.value, sourceNode.selectionStart);
  const top = (line - 1) * ROW;
  if (top < sourceScroller.scrollTop) sourceScroller.scrollTop = top;
  else if (top + ROW > sourceScroller.scrollTop + sourceScroller.clientHeight) {
    sourceScroller.scrollTop = top - sourceScroller.clientHeight + ROW + 12;
  }
});

function jumpFromRow(event) {
  const row = event.target.closest(".ln");
  if (!row || !linked || !row.dataset.hunks) return;
  setCursor(Number(row.dataset.hunks.split(",")[0]), true);
}

outputLayer.addEventListener("click", jumpFromRow);
sourceLayer.addEventListener("click", jumpFromRow);

editButton.addEventListener("click", () => {
  const text = sourceNode.value;
  renderPlain(text);
  findingsNode.replaceChildren();
  const item = document.createElement("li");
  item.className = "empty";
  item.textContent = "可以改原文。改完再点一次打码，对照和汇总会更新。";
  findingsNode.append(item);
  totalNode.textContent = "";
  setStatus("可以改原文。改完再点一次打码。");
  sourceNode.focus();
});

function bindGutter(gutter) {
  gutter.addEventListener("click", (event) => {
    const cell = event.target.closest("span");
    if (!cell || !linked || !cell.dataset.hunks) return;
    setCursor(Number(cell.dataset.hunks.split(",")[0]), true);
  });
}

bindGutter(sourceGutter);
bindGutter(outputGutter);

document.addEventListener("keydown", (event) => {
  if (!event.altKey || event.shiftKey || event.ctrlKey || event.metaKey) return;
  if (event.key !== "ArrowUp" && event.key !== "ArrowDown") return;
  event.preventDefault();
  jumpBy(event.key === "ArrowUp" ? -1 : 1);
});

bindScroll(sourceScroller);
bindScroll(outputScroller);
renderPlain("");

if (typeof loadPyodide === "function") {
  boot().catch((error) => {
    setStatus("打码引擎没有加载成功。可以改用本机命令 logsafe。", true);
    console.error(error);
  });
}
