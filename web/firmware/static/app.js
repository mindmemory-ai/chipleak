const chips = document.getElementById("chips");
const keyEl = document.getElementById("key");
const keyHint = document.getElementById("key-hint");
const pubkeyEl = document.getElementById("pubkey");
const opEl = document.getElementById("op");
const opHint = document.getElementById("op-hint");
const inputEl = document.getElementById("input");
const statusEl = document.getElementById("status");
const outputEl = document.getElementById("output");
const metaEl = document.getElementById("meta");
const scopeMeta = document.getElementById("scope-meta");
const canvas = document.getElementById("scope");
const saveBtn = document.getElementById("save-trace");
const buttons = {
  exampleKey: document.getElementById("example-key"),
  load: document.getElementById("load-key"),
  exampleInput: document.getElementById("example-input"),
  cont: document.getElementById("continue-op"),
  run: document.getElementById("run"),
};

let catalog = null;
let examples = null;
let algo = null;
let publicKey = "";
let last = null;
let loadedKey = "";
let canSave = false;

function allowSave(on) {
  canSave = on;
  saveBtn.disabled = !on;
}

function setBusy(busy) {
  Object.values(buttons).forEach((button) => {
    button.disabled = busy;
  });
  saveBtn.disabled = busy || !canSave;
}

async function post(url, body) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "请求失败");
  return data;
}

function currentAlgo() {
  return catalog.algorithms.find((item) => item.id === algo);
}

function currentOp() {
  return currentAlgo().ops.find((item) => String(item.cmd) === opEl.value);
}

function renderAlgos() {
  chips.innerHTML = "";
  catalog.algorithms.forEach((item) => {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = item.name;
    button.setAttribute("aria-pressed", item.id === algo ? "true" : "false");
    button.addEventListener("click", () => selectAlgo(item.id));
    chips.appendChild(button);
  });
}

function exampleInput(cmd) {
  const inputs = (examples[algo] && examples[algo].inputs) || {};
  return inputs[String(cmd)] || "";
}

function normalizeHex(text) {
  return (text || "").replace(/\s+/g, "").toLowerCase();
}

function applyExamples() {
  const sample = examples[algo] || {};
  const inputs = sample.inputs || {};
  keyEl.value = sample.key || "";
  const preferred = currentAlgo().ops.find((op) => inputs[String(op.cmd)]);
  if (preferred) opEl.value = String(preferred.cmd);
  inputEl.value = exampleInput(opEl.value);
  showOpHint();
}

function showFailure(message) {
  statusEl.textContent = message;
  outputEl.textContent = message;
  metaEl.textContent = "没有结果";
  draw([]);
  allowSave(false);
  scopeMeta.textContent = "没有轨迹";
}

function selectAlgo(id) {
  algo = id;
  publicKey = "";
  last = null;
  loadedKey = "";
  pubkeyEl.hidden = true;
  const spec = currentAlgo();
  const slowKey = algo === "ecc" || algo === "sm2" ? " 装载时要做点乘，可能要几十秒。" : "";
  keyHint.textContent = spec.key_hint + slowKey;
  opEl.innerHTML = "";
  spec.ops.forEach((op) => {
    const option = document.createElement("option");
    option.value = String(op.cmd);
    option.textContent = op.name;
    opEl.appendChild(option);
  });
  renderAlgos();
  applyExamples();
  outputEl.textContent = "—";
  metaEl.textContent = `${spec.name} 的示例已填入`;
  draw([]);
  allowSave(false);
  scopeMeta.textContent = "执行后在这里画功耗";
}

function showOpHint() {
  const spec = currentAlgo();
  const op = currentOp();
  opHint.textContent = op.hint + (spec.slow ? " 点运算或私钥运算会比较久。" : "");
}

function hexSeed(id) {
  const text = document.getElementById(id).value.trim() || "0";
  return Number.parseInt(text.replace(/^0x/i, ""), 16);
}

function readTraceCount() {
  const count = Number(document.getElementById("trace-count").value);
  if (!Number.isInteger(count) || count < 1 || count > 1024) {
    throw new Error("轨迹条数是 1 到 1024 的整数");
  }
  return count;
}

function traceBody() {
  return {
    mode: document.getElementById("mode").checked ? 1 : 0,
    mask: document.getElementById("mask").checked,
    mask_order: Number(document.getElementById("mask-order").value),
    shuffle: document.getElementById("shuffle").checked,
    hide: document.getElementById("hide").checked,
    noise_model: Number(document.getElementById("noise").value),
    noise_std_x10: Number(document.getElementById("noise-std").value),
    chip_preset: Number(document.getElementById("preset").value),
    prot_clock: document.getElementById("prot-clock").checked,
    prot_power: document.getElementById("prot-power").checked,
    prot_dvfs: document.getElementById("prot-dvfs").checked,
    mask_seed: hexSeed("mask-seed"),
    noise_seed: hexSeed("noise-seed"),
  };
}

function draw(values) {
  const dpr = window.devicePixelRatio || 1;
  const width = canvas.clientWidth || 640;
  const height = canvas.clientHeight || 280;
  canvas.width = Math.floor(width * dpr);
  canvas.height = Math.floor(height * dpr);
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, width, height);
  if (!values.length) return;
  let min = Math.min(...values);
  let max = Math.max(...values);
  if (min === max) {
    min -= 1;
    max += 1;
  }
  ctx.beginPath();
  ctx.strokeStyle = "#f0a35e";
  ctx.lineWidth = 1.4;
  values.forEach((value, index) => {
    const x = (index / Math.max(values.length - 1, 1)) * (width - 16) + 8;
    const y = height - 12 - ((value - min) / (max - min)) * (height - 24);
    if (index === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  });
  ctx.stroke();
}

function traceNote(result) {
  const count = result.count || 1;
  const frames = result.frames ? result.frames.length : 0;
  if (!frames) return "无轨迹";
  if (count > 1 && frames > 1) return `共 ${count} 条，每条 ${frames} 帧，波形是第 1 条的第 1 帧`;
  if (count > 1) return `共 ${count} 条，波形只画第 1 条`;
  if (frames > 1) return `共 1 条，含 ${frames} 帧，波形是第 1 帧`;
  return "共 1 条";
}

function showFrames(frames, count) {
  if (!frames || !frames.length) {
    draw([]);
    allowSave(false);
    scopeMeta.textContent = "这条命令没有能耗帧";
    return;
  }
  allowSave(true);
  const frame = frames[0];
  draw(frame.preview);
  const total = count > 1 ? `第 1/${count} 条 · ` : "";
  const extra = frames.length > 1 ? ` · 本条 ${frames.length} 帧` : "";
  scopeMeta.textContent = `${total}${frame.nsamples} 样本${extra} · clip ${frame.clip_count} · ${frame.min}…${frame.max} LSB`;
}

buttons.exampleKey.addEventListener("click", () => {
  keyEl.value = examples[algo].key || "";
});

buttons.exampleInput.addEventListener("click", () => {
  const sample = (examples[algo].inputs || {})[opEl.value] || "";
  if (sample) {
    inputEl.value = sample;
    return;
  }
  if (algo === "ecc" && opEl.value === "0" && publicKey) {
    inputEl.value = publicKey;
    statusEl.textContent = "已填入刚装载的公钥，当作 ECDH 的对方点。";
    return;
  }
  statusEl.textContent = "这个操作没有固定示例。可以先跑配对的上一步，再用「继续」。";
});

buttons.cont.addEventListener("click", () => {
  if (!last || last.algo !== algo || !last.output) {
    statusEl.textContent = "还没有可以接上的输出。";
    return;
  }
  const spec = currentAlgo();
  if (algo === "aes" || algo === "sm4" || algo === "rsa") {
    const decrypt = spec.ops.find((item) => item.name === "解密");
    opEl.value = String(decrypt.cmd);
    inputEl.value = last.output;
  } else if (algo === "dilithium") {
    opEl.value = "1";
    inputEl.value = last.input + last.output;
  } else if ((algo === "ecc" || algo === "sm2") && publicKey && last.cmd === (algo === "ecc" ? 1 : 0)) {
    opEl.value = algo === "ecc" ? "2" : "1";
    inputEl.value = publicKey + last.input + last.output;
  } else {
    inputEl.value = last.output;
  }
  showOpHint();
  statusEl.textContent = "输入已换成上一次的输出。";
});

async function loadCurrentKey() {
  const key = normalizeHex(keyEl.value);
  if (loadedKey === `${algo}:${key}`) return;
  statusEl.textContent = currentAlgo().slow ? "正在装载密钥，点乘可能要几十秒…" : "正在装载密钥…";
  const result = await post("/firmware/api/key", { algo, key_hex: keyEl.value });
  loadedKey = `${algo}:${key}`;
  publicKey = result.public_key_hex || "";
  pubkeyEl.hidden = !publicKey;
  pubkeyEl.textContent = publicKey ? `公钥 ${publicKey}` : "";
  statusEl.textContent = `密钥已装载，${result.elapsed_ms} ms。`;
}

buttons.load.addEventListener("click", async () => {
  setBusy(true);
  try {
    await loadCurrentKey();
  } catch (error) {
    loadedKey = "";
    showFailure(error.message);
  } finally {
    setBusy(false);
  }
});

buttons.run.addEventListener("click", async () => {
  setBusy(true);
  statusEl.textContent = "固件正在运算…";
  try {
    await loadCurrentKey();
    const count = readTraceCount();
    const trace = traceBody();
    statusEl.textContent = count > 1 ? `正在采集 ${count} 条轨迹…` : "固件正在运算…";
    const result = await post("/firmware/api/run", {
      algo,
      cmd: Number(opEl.value),
      input_hex: inputEl.value,
      count,
      trace,
    });
    last = {
      algo,
      cmd: result.cmd,
      input: normalizeHex(inputEl.value),
      output: result.output_hex,
      count: result.count || count,
      trace,
      at: new Date(),
    };
    const bytes = (result.output_hex || "").length / 2;
    outputEl.textContent = result.output_hex || "固件没有写出输出。";
    metaEl.textContent = `${currentAlgo().name} · 状态 ${result.status} · ${bytes} 字节 · ${result.elapsed_ms} ms · ${traceNote(result)}`;
    showFrames(result.frames, result.count || count);
    statusEl.textContent = result.status === 0 ? "执行完成。" : `固件返回状态 ${result.status}。`;
    if (result.status !== 0 && !result.output_hex) {
      outputEl.textContent = `固件拒绝了这次运算，状态 ${result.status}。`;
    }
  } catch (error) {
    showFailure(error.message);
  } finally {
    setBusy(false);
  }
});

function exportName() {
  const spec = last.trace;
  const item = catalog.algorithms.find((entry) => entry.id === last.algo);
  const op = item.ops.find((entry) => entry.cmd === last.cmd);
  const noise = spec.noise_model === 1
    ? `高斯x${spec.noise_std_x10}`
    : spec.noise_model === 2
      ? (Number(spec.chip_preset) === 1 ? "芯片stm32" : "芯片generic")
      : "噪声关";
  const config = [
    op.name,
    `${last.count}条`,
    noise,
    spec.mask ? `掩码${spec.mask_order}` : "掩码关",
    spec.shuffle ? "乱序" : "乱序关",
    spec.hide ? "隐藏" : "隐藏关",
  ];
  if (spec.prot_clock) config.push("时钟门控");
  if (spec.prot_power) config.push("电源门控");
  if (spec.prot_dvfs) config.push("DVFS");
  const date = last.at;
  const pad = (value) => String(value).padStart(2, "0");
  const stamp = `${date.getFullYear()}${pad(date.getMonth() + 1)}${pad(date.getDate())}-${pad(date.getHours())}${pad(date.getMinutes())}${pad(date.getSeconds())}`;
  const algoName = item.name.replace(/\s+/g, "");
  return `${algoName}-${config.join("_")}-${stamp}.npz`;
}

saveBtn.addEventListener("click", async () => {
  saveBtn.disabled = true;
  statusEl.textContent = "正在保存轨迹…";
  try {
    const response = await fetch("/firmware/api/trace.npz");
    if (!response.ok) {
      const err = await response.json();
      throw new Error(err.error || "保存失败");
    }
    const blob = await response.blob();
    const name = exportName();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = name;
    link.click();
    URL.revokeObjectURL(url);
    statusEl.textContent = `已保存 ${name}，里面是完整样本，不是预览。`;
  } catch (error) {
    statusEl.textContent = error.message;
  } finally {
    saveBtn.disabled = !canSave;
  }
});

opEl.addEventListener("change", () => {
  const inputs = Object.values((examples[algo] && examples[algo].inputs) || {});
  const current = normalizeHex(inputEl.value);
  if (!current || inputs.some((item) => normalizeHex(item) === current)) {
    inputEl.value = exampleInput(opEl.value);
  }
  showOpHint();
});

async function boot() {
  const [cat, ex] = await Promise.all([
    fetch("/firmware/api/catalog").then((response) => response.json()),
    fetch("/firmware/api/examples").then((response) => response.json()),
  ]);
  catalog = cat;
  examples = ex;
  selectAlgo("aes");
}

boot().catch((error) => {
  statusEl.textContent = error.message;
});
