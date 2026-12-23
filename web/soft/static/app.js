const statusEl = document.getElementById("status");
const livePill = document.getElementById("live-pill");
const fileMeta = document.getElementById("file-meta");
const fileInput = document.getElementById("file");
const prepBtn = document.getElementById("prep-btn");
const resetBtn = document.getElementById("reset-btn");
const attackBtn = document.getElementById("attack-btn");
const scopeCanvas = document.getElementById("scope-canvas");
const auxCanvas = document.getElementById("aux-canvas");
const peakCanvas = document.getElementById("peak-canvas");
const scopeEmpty = document.getElementById("scope-empty");
const scopeMeta = document.getElementById("scope-meta");
const keyGrid = document.getElementById("key-grid");
const scoreEl = document.getElementById("score");
const focusLabel = document.getElementById("focus-label");
const focusTitle = document.getElementById("focus-title");
const candidatesEl = document.getElementById("candidates");
const algorithmSelect = document.getElementById("algorithm");
const operationSelect = document.getElementById("operation");
const methodSelect = document.getElementById("method");
const byteSelect = document.getElementById("byte");
const figureEl = document.getElementById("figure");
const attackNote = document.getElementById("attack-note");

const OPERATIONS = {
  aes: [
    ["sbox_output", "S-box 输出汉明权重"],
    ["sbox_input", "S-box 输入汉明权重"],
    ["first_round", "首轮 S-box"],
    ["last_round", "末轮逆 S-box"],
  ],
  sm4: [["round_sbox", "首轮轮函数 S 盒"]],
  rsa: [["square_and_multiply", "平方乘脉冲"]],
  ecc: [["scalar_multiplication", "标量乘点加与点倍"]],
  sm2: [["scalar_multiplication", "标量乘点加与点倍"]],
  dilithium: [["polynomial", "多项式系数低字节"]],
  xor: [["xor", "异或汉明权重"]],
};
const SCHEDULE = new Set(["rsa", "ecc", "sm2", "dilithium"]);

let session = null;
let tab = "snr";
let figKind = "stats";
let figUrl = "";
let busy = 0;

function setBusy(on) {
  busy += on ? 1 : -1;
  if (busy < 0) busy = 0;
  fileInput.disabled = busy > 0;
}

function setStatus(text) {
  statusEl.textContent = text;
}

function setAttackNote(text, bad) {
  attackNote.hidden = !text;
  attackNote.textContent = text || "";
  attackNote.classList.toggle("bad", !!bad);
  statusEl.classList.toggle("bad", !!bad);
  scoreEl.classList.toggle("warn", !!bad);
}

async function readJson(response) {
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "请求失败");
  return data;
}

async function postJson(url, body) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return readJson(response);
}

function attackReady() {
  if (!session || !session.loaded) return false;
  if (SCHEDULE.has(algorithmSelect.value)) return true;
  return !!session.has_plaintexts;
}

function fillOperations() {
  const ops = OPERATIONS[algorithmSelect.value] || OPERATIONS.aes;
  operationSelect.innerHTML = "";
  ops.forEach(([value, label]) => {
    const option = document.createElement("option");
    option.value = value;
    option.textContent = label;
    operationSelect.appendChild(option);
  });
}

function fillBytes(width) {
  const current = byteSelect.value;
  const round = algorithmSelect.value === "sm4" && operationSelect.value === "round_sbox";
  width = round ? 4 : width;
  byteSelect.innerHTML = "";
  const all = document.createElement("option");
  all.value = "all";
  all.textContent = round ? "4 个轮密钥字节" : (width > 16 ? "前 16 字节" : `全部 ${Math.max(width, 1)} 字节`);
  byteSelect.appendChild(all);
  const count = Math.max(width, 1);
  for (let i = 0; i < count && i < 32; i += 1) {
    const option = document.createElement("option");
    option.value = String(i);
    option.textContent = round ? `轮密钥字节 ${i}` : `字节 ${i}`;
    byteSelect.appendChild(option);
  }
  const allowAll = methodSelect.value === "cpa" || methodSelect.value === "dpa";
  all.disabled = !allowAll;
  if ([...byteSelect.options].some((option) => option.value === current && !option.disabled)) {
    byteSelect.value = current;
  } else {
    byteSelect.value = allowAll ? "all" : "0";
  }
}

function bounds(series) {
  const all = series.flatMap((item) => item.values);
  if (!all.length) return null;
  let min = Math.min(...all);
  let max = Math.max(...all);
  if (min === max) {
    min -= 1;
    max += 1;
  }
  const pad = (max - min) * 0.08;
  return { min: min - pad, max: max + pad };
}

function drawSeries(canvas, series, marker, band) {
  const dpr = window.devicePixelRatio || 1;
  const width = canvas.clientWidth || 640;
  const height = canvas.clientHeight || canvas.height || 160;
  canvas.width = Math.floor(width * dpr);
  canvas.height = Math.floor(height * dpr);
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, width, height);
  const range = bounds(band ? series.concat([{ values: band.upper }, { values: band.lower }]) : series);
  if (!range) return;
  const xOf = (index, length) => (index / Math.max(length - 1, 1)) * (width - 16) + 8;
  const yOf = (value) => height - 12 - ((value - range.min) / (range.max - range.min)) * (height - 24);

  if (band && band.upper.length && band.lower.length) {
    ctx.beginPath();
    band.upper.forEach((value, index) => {
      const x = xOf(index, band.upper.length);
      const y = yOf(value);
      if (index === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    for (let index = band.lower.length - 1; index >= 0; index -= 1) {
      ctx.lineTo(xOf(index, band.lower.length), yOf(band.lower[index]));
    }
    ctx.closePath();
    ctx.fillStyle = "rgba(198, 242, 90, 0.13)";
    ctx.fill();
  }

  series.forEach((item) => {
    ctx.beginPath();
    ctx.strokeStyle = item.color;
    ctx.lineWidth = item.width || 1.2;
    item.values.forEach((value, index) => {
      const x = xOf(index, item.values.length);
      const y = yOf(value);
      if (index === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.stroke();
  });

  if (marker != null && series[0]) {
    const x = xOf(marker, series[0].values.length);
    ctx.strokeStyle = "rgba(196, 92, 50, 0.9)";
    ctx.setLineDash([3, 4]);
    ctx.beginPath();
    ctx.moveTo(x, 8);
    ctx.lineTo(x, height - 8);
    ctx.stroke();
    ctx.setLineDash([]);
  }
}

function drawPeaks(peaks, correct) {
  const canvas = peakCanvas;
  const dpr = window.devicePixelRatio || 1;
  const width = canvas.clientWidth || 520;
  const height = 150;
  canvas.width = Math.floor(width * dpr);
  canvas.height = Math.floor(height * dpr);
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, width, height);
  if (!peaks || !peaks.length) return;
  const max = Math.max(...peaks, 0.001);
  const bar = width / peaks.length;
  peaks.forEach((value, index) => {
    const h = (value / max) * (height - 16);
    ctx.fillStyle = index === correct ? "#c45c32" : "rgba(198, 242, 90, 0.75)";
    ctx.fillRect(index * bar, height - h - 6, Math.max(bar - 0.4, 0.6), h);
  });
}

function byteLabel(item, report) {
  const order = report && report.byte_order;
  if (order === "lsb") return item.byte === 0 ? "最低字节" : `低+${item.byte}`;
  if (order === "round") return `轮${item.byte}`;
  return String(item.byte ?? "");
}

function renderKeyGrid(results, width, report) {
  keyGrid.innerHTML = "";
  const count = Math.max(width || 16, 1);
  const cells = results || Array.from({ length: Math.min(count, 16) }, (_, byte) => ({ byte }));
  cells.forEach((item) => {
    const cell = document.createElement("div");
    cell.className = "key-cell";
    const label = byteLabel(item, report);
    if (item.partial) {
      cell.classList.add("wait");
      cell.title = item.note || "";
      cell.innerHTML = `<b>未定</b><span>${label}</span>`;
    } else if (item.guess == null) {
      cell.classList.add("wait");
      cell.innerHTML = `<b>--</b><span>${label}</span>`;
    } else if (item.correct == null) {
      cell.innerHTML = `<b>${Number(item.guess).toString(16).padStart(2, "0")}</b><span>${label}</span>`;
    } else {
      cell.classList.add(item.match ? "match" : "miss");
      const mark = item.match ? "中" : "偏";
      cell.innerHTML = `<b>${Number(item.guess).toString(16).padStart(2, "0")}</b><span>${label} ${mark}</span>`;
    }
    keyGrid.appendChild(cell);
  });
}

function markerIndex(attack, meanLength) {
  if (!attack || !attack.focus || attack.focus.sample_index == null) return null;
  const length = Math.max(attack.focus.trace_length - 1, 1);
  return Math.round((attack.focus.sample_index / length) * Math.max(meanLength - 1, 1));
}

function drawEnergy() {
  if (!session || !session.loaded) {
    scopeEmpty.classList.remove("hidden");
    drawSeries(scopeCanvas, []);
    drawSeries(auxCanvas, []);
    return;
  }
  scopeEmpty.classList.add("hidden");
  const energy = session.energy;
  const colors = ["rgba(198,242,90,0.35)", "rgba(198,242,90,0.55)", "rgba(255,244,214,0.85)"];
  const series = energy.preview.map((values, index) => ({
    values,
    color: colors[index] || colors[0],
    width: 1,
  }));
  series.push({ values: energy.mean, color: "#c6f25a", width: 1.8 });
  const upper = energy.mean.map((value, index) => value + (energy.std[index] || 0));
  const lower = energy.mean.map((value, index) => value - (energy.std[index] || 0));
  drawSeries(scopeCanvas, series, markerIndex(session.attack, energy.mean.length), { upper, lower });

  if (tab === "spectrum") {
    drawSeries(auxCanvas, [{ values: energy.spectrum_psd, color: "#e6c07b", width: 1.6 }]);
  } else if (tab === "attack" && session.attack && session.attack.focus) {
    drawSeries(auxCanvas, [{ values: session.attack.focus.curve, color: "#c45c32", width: 1.6 }]);
  } else {
    drawSeries(auxCanvas, [{ values: energy.snr, color: "#9ad7ff", width: 1.6 }]);
  }
}

function showAttackError(message) {
  setStatus(message);
  setAttackNote(message, true);
  scoreEl.textContent = "没有跑成";
  focusTitle.textContent = "攻击没有结果";
  focusLabel.textContent = message;
  candidatesEl.innerHTML = "";
  drawPeaks(null);
  renderKeyGrid(null, session && session.plaintext_width);
  attackNote.scrollIntoView({ block: "nearest" });
}

function renderAttack(report) {
  if (!report) {
    scoreEl.textContent = "尚未攻击";
    scoreEl.classList.remove("warn");
    focusTitle.textContent = "假设得分";
    focusLabel.textContent = "导入后可选 CPA、DPA、SPA 或模板";
    candidatesEl.innerHTML = "";
    drawPeaks(null);
    renderKeyGrid(null, session && session.plaintext_width);
    return;
  }
  scoreEl.classList.remove("warn");
  const width = session ? session.plaintext_width : 16;
  const scored = report.score_label
    ? `${report.score_label} · ${report.elapsed_ms} ms`
    : null;
  if (report.method === "spa") {
    renderKeyGrid(report.results, width, report);
    scoreEl.textContent = scored || `${report.patterns || 0} 个模式 · ${report.elapsed_ms} ms`;
  } else if (report.compares_key && report.has_key) {
    const byByte = new Map(report.results.map((item) => [item.byte, item]));
    const count = report.byte_order === "round"
      ? Math.min(report.results.length, 4)
      : (report.method === "cpa" || report.method === "dpa" ? Math.min(width || 16, 16) : report.results.length);
    const grid = report.results.length > 1
      ? Array.from({ length: count }, (_, byte) => byByte.get(byte) || { byte })
      : report.results;
    renderKeyGrid(grid, width, report);
    scoreEl.textContent = scored || `${report.recovered}/${report.known_tested} 字节命中 · ${report.elapsed_ms} ms`;
  } else {
    renderKeyGrid(report.results, width, report);
    scoreEl.textContent = scored || `${report.tested} 字节 · ${report.elapsed_ms} ms`;
  }
  const focus = report.focus;
  const names = { correlation: "相关峰", differential: "差分 t 峰", probability: "模板概率" };
  focusTitle.textContent = focus ? names[focus.kind] || "假设得分" : "假设得分";
  focusLabel.textContent = report.summary || "";
  const correct = focus && report.results[0] ? report.results[0].correct : null;
  drawPeaks(focus ? focus.peaks : null, correct);
  candidatesEl.innerHTML = "";
  const top = (report.results[0] && report.results[0].top) || [];
  top.forEach((item) => {
    const chip = document.createElement("span");
    const hex = Number(item.guess).toString(16).padStart(2, "0");
    chip.textContent = `0x${hex}  ${Number(item.score).toFixed(3)}`;
    candidatesEl.appendChild(chip);
  });
}

function renderSession() {
  const loaded = session && session.loaded;
  prepBtn.disabled = !loaded;
  resetBtn.disabled = !loaded || !(session.steps && session.steps.length);
  attackBtn.disabled = !attackReady();
  document.querySelectorAll("[data-fig]").forEach((button) => {
    button.disabled = !loaded;
  });
  if (!loaded) {
    fileMeta.textContent = "需要 traces，以及 plaintexts。密钥和密文可选。";
    scopeMeta.textContent = "等待导入";
    figureEl.hidden = true;
    renderAttack(null);
    drawEnergy();
    return;
  }
  fillBytes(session.plaintext_width || 1);
  const keyNote = session.has_key
    ? `固定密钥 ${session.key}`
    : (session.key_varying ? "每条轨迹的密钥不同" : "文件未带密钥");
  const steps = session.steps && session.steps.length ? session.steps.join(" → ") : "原始轨迹";
  fileMeta.textContent = `${session.filename} · ${session.trace_count} 条 × ${session.trace_length} 点 · ${keyNote}`;
  scopeMeta.textContent = `${session.trace_length} sa / trace · ${session.trace_count} 条 · SNR ${session.energy.snr_db ?? "—"} dB`;
  const schedule = SCHEDULE.has(algorithmSelect.value);
  const single = session.trace_count < 2 && !schedule;
  const ready = schedule
    ? "可以按固件脉冲序列恢复密钥。"
    : (single
      ? "只有 1 条轨迹。CPA、DPA、模板至少要 2 条不同明文，点运行攻击会直接说明原因。"
      : (session.has_plaintexts ? "可以预处理，也可以直接攻击。" : "没有明文，只能看能耗。"));
  setStatus(`${steps}。${ready}`);
  setAttackNote(single ? "这一份只有 1 条轨迹。相关和差分攻击分不出密钥，需要再导入多条不同明文的轨迹。" : "", single);
  renderAttack(session.attack);
  drawEnergy();
  loadFigure(figKind);
}

async function loadFigure(kind) {
  if (!session || !session.loaded) return;
  figKind = kind;
  document.querySelectorAll("[data-fig]").forEach((button) => {
    button.classList.toggle("on", button.dataset.fig === kind);
  });
  const response = await fetch(`/soft/api/figure?kind=${kind}&rev=${session.rev}`);
  if (!response.ok) {
    if (kind === "attack" || kind === "compare") figureEl.hidden = true;
    return;
  }
  const blob = await response.blob();
  if (figUrl) URL.revokeObjectURL(figUrl);
  figUrl = URL.createObjectURL(blob);
  figureEl.src = figUrl;
  figureEl.hidden = false;
}

function prepPayload() {
  return {
    baseline: document.getElementById("pp-baseline").checked,
    alignment: document.getElementById("pp-alignment").checked,
    alignment_method: document.getElementById("alignment-method").value,
    alignment_offset: Number(document.getElementById("alignment-offset").value),
    filtering: document.getElementById("pp-filtering").checked,
    filter_cutoff: Number(document.getElementById("filter-cutoff").value),
    filter_order: Number(document.getElementById("filter-order").value),
    denoising: document.getElementById("pp-denoising").checked,
    denoising_method: document.getElementById("denoising-method").value,
    moving_avg_window: Number(document.getElementById("moving-window").value),
    normalization: document.getElementById("pp-normalization").checked,
    normalization_method: document.getElementById("normalization-method").value,
    outliers: document.getElementById("pp-outliers").checked,
    outlier_method: document.getElementById("outlier-method").value,
    outlier_threshold: Number(document.getElementById("outlier-threshold").value),
    resampling: document.getElementById("pp-resampling").checked,
    resample_factor: Number(document.getElementById("resample-factor").value),
    fft: document.getElementById("pp-fft").checked,
    fft_low: Number(document.getElementById("fft-low").value),
    fft_high: Number(document.getElementById("fft-high").value),
    pooling: document.getElementById("pp-pooling").checked,
    pooling_method: document.getElementById("pooling-method").value,
    pooling_size: Number(document.getElementById("pooling-size").value),
    window: document.getElementById("pp-window").checked,
    window_start: Number(document.getElementById("window-start").value),
    window_end: document.getElementById("window-end").value,
    poi: document.getElementById("pp-poi").checked,
    poi_method: document.getElementById("poi-method").value,
    poi_count: Number(document.getElementById("poi-count").value),
    pca: document.getElementById("pp-pca").checked,
    pca_components: Number(document.getElementById("pca-components").value),
    ica: document.getElementById("pp-ica").checked,
    ica_components: Number(document.getElementById("ica-components").value),
  };
}

fileInput.addEventListener("change", async () => {
  const file = fileInput.files && fileInput.files[0];
  if (!file || busy) return;
  prepBtn.disabled = true;
  attackBtn.disabled = true;
  setBusy(true);
  setStatus(`正在读入 ${file.name}…`);
  livePill.textContent = "导入中";
  try {
    const headers = { "Content-Type": "application/octet-stream" };
    if ([...file.name].every((ch) => ch.charCodeAt(0) <= 255)) {
      headers["X-Filename"] = file.name;
    }
    const response = await fetch(`/soft/api/import?name=${encodeURIComponent(file.name)}`, {
      method: "POST",
      headers,
      body: file,
    });
    session = await readJson(response);
    if (session.suggested_algorithm && OPERATIONS[session.suggested_algorithm]) {
      algorithmSelect.value = session.suggested_algorithm;
      fillOperations();
    }
    livePill.textContent = "轨迹就绪";
    figKind = "stats";
    renderSession();
  } catch (error) {
    setStatus(error.message);
    livePill.textContent = "导入失败";
    prepBtn.disabled = !(session && session.loaded);
    attackBtn.disabled = !attackReady();
  } finally {
    setBusy(false);
  }
});

prepBtn.addEventListener("click", async () => {
  prepBtn.disabled = true;
  setBusy(true);
  setStatus("正在按勾选的步骤预处理…");
  livePill.textContent = "预处理";
  try {
    session = await postJson("/soft/api/preprocess", prepPayload());
    livePill.textContent = "轨迹就绪";
    figKind = "compare";
    renderSession();
  } catch (error) {
    setStatus(error.message);
    livePill.textContent = "预处理失败";
    prepBtn.disabled = !(session && session.loaded);
  } finally {
    setBusy(false);
  }
});

resetBtn.addEventListener("click", async () => {
  resetBtn.disabled = true;
  setBusy(true);
  try {
    session = await postJson("/soft/api/reset", {});
    livePill.textContent = "轨迹就绪";
    figKind = "stats";
    renderSession();
  } catch (error) {
    setStatus(error.message);
    resetBtn.disabled = !(session && session.loaded && session.steps && session.steps.length);
  } finally {
    setBusy(false);
  }
});

attackBtn.addEventListener("click", async () => {
  attackBtn.disabled = true;
  setBusy(true);
  setStatus("正在跑侧信道攻击…");
  livePill.textContent = methodSelect.value.toUpperCase();
  try {
    const report = await postJson("/soft/api/attack", {
      method: methodSelect.value,
      algorithm: algorithmSelect.value,
      operation: operationSelect.value,
      byte: byteSelect.value,
    });
    if (session) {
      session.attack = report;
      session.rev = report.rev || session.rev;
    }
    renderAttack(report);
    tab = report.focus ? "attack" : tab;
    document.querySelectorAll("[data-tab]").forEach((button) => {
      button.classList.toggle("on", button.dataset.tab === tab);
    });
    drawEnergy();
    if (report.method === "cpa" || report.method === "dpa") {
      figKind = "attack";
      await loadFigure("attack");
    }
    setStatus(report.summary);
    setAttackNote(report.summary, false);
    livePill.textContent = report.has_key && report.compares_key && report.recovered === report.known_tested && report.known_tested > 0
      ? "密钥对齐"
      : "攻击完成";
  } catch (error) {
    showAttackError(error.message);
    livePill.textContent = "攻击失败";
  } finally {
    attackBtn.disabled = !attackReady();
    setBusy(false);
  }
});

document.getElementById("tabs").addEventListener("click", (event) => {
  const button = event.target.closest("[data-tab]");
  if (!button) return;
  tab = button.dataset.tab;
  document.querySelectorAll("[data-tab]").forEach((item) => item.classList.toggle("on", item === button));
  drawEnergy();
});

document.querySelector(".fig-actions").addEventListener("click", (event) => {
  const button = event.target.closest("[data-fig]");
  if (!button || button.disabled) return;
  loadFigure(button.dataset.fig).catch((error) => setStatus(error.message));
});

algorithmSelect.addEventListener("change", () => {
  fillOperations();
  fillBytes(session && session.plaintext_width ? session.plaintext_width : 1);
  attackBtn.disabled = !attackReady();
});
operationSelect.addEventListener("change", () => {
  fillBytes(session && session.plaintext_width ? session.plaintext_width : 1);
});
methodSelect.addEventListener("change", () => fillBytes(session && session.plaintext_width ? session.plaintext_width : 1));
window.addEventListener("resize", drawEnergy);

fillOperations();
renderKeyGrid(null, 16);
drawEnergy();

fetch("/soft/api/session")
  .then((response) => response.json())
  .then((data) => {
    if (data.loaded) {
      session = data;
      livePill.textContent = "轨迹就绪";
      renderSession();
    }
  })
  .catch(() => {});
