const $ = (id) => document.getElementById(id);
const params = new URLSearchParams(location.search);
const forceSetup = params.get("setup") === "1";

const glyphs = "0123456789ｱｲｳｴｵｶｷｸｹｺｻｼｽｾｿﾀﾁﾂﾃﾄﾅﾆﾇﾈﾉﾊﾋﾌﾍﾎﾏﾐﾑﾒﾓﾔﾕﾖﾗﾘﾙﾚﾛﾜｦﾝ";
const canvas = $("rain");
const ctx = canvas.getContext("2d", { alpha: false });
const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
let columns = [];
let rainOn = !reduced && !document.hidden;

function sizeRain() {
  const width = canvas.clientWidth || window.innerWidth;
  const height = canvas.clientHeight || window.innerHeight;
  canvas.width = width;
  canvas.height = height;
  const size = width < 520 ? 14 : 16;
  ctx.font = size + "px monospace";
  const count = Math.ceil(width / size);
  columns = Array.from({ length: count }, () => Math.random() * (height / size));
  ctx.fillStyle = "#000";
  ctx.fillRect(0, 0, width, height);
  if (reduced) drawStaticRain(size);
}

function drawStaticRain(size) {
  ctx.fillStyle = "rgba(57,255,20,0.35)";
  for (let i = 0; i < columns.length; i += 2) {
    const ch = glyphs[(i * 17) % glyphs.length];
    ctx.fillText(ch, i * size, (columns[i] % 20) * size);
  }
}

let lastDraw = 0;
function rainFrame(now) {
  if (!rainOn) return;
  if (document.hidden) {
    rainOn = false;
    return;
  }
  if (now - lastDraw < 70) {
    requestAnimationFrame(rainFrame);
    return;
  }
  lastDraw = now;
  const width = canvas.width;
  const height = canvas.height;
  const size = width < 520 ? 14 : 16;
  ctx.fillStyle = "rgba(0,0,0,0.22)";
  ctx.fillRect(0, 0, width, height);
  ctx.font = size + "px monospace";
  ctx.fillStyle = "#1ecf32";
  for (let i = 0; i < columns.length; i++) {
    const ch = glyphs[Math.floor(Math.random() * glyphs.length)];
    const y = columns[i] * size;
    if (i % 11 === 0) ctx.fillStyle = "#d8ffc8";
    ctx.fillText(ch, i * size, y);
    ctx.fillStyle = "#1ecf32";
    columns[i] = y > height && Math.random() > 0.975 ? 0 : columns[i] + 1;
  }
  requestAnimationFrame(rainFrame);
}

sizeRain();
window.addEventListener("resize", sizeRain);
document.addEventListener("visibilitychange", () => {
  if (document.hidden || reduced) {
    rainOn = false;
    return;
  }
  if (!rainOn) {
    rainOn = true;
    requestAnimationFrame(rainFrame);
  }
});
if (rainOn) requestAnimationFrame(rainFrame);

let state = null;
let step = 0;
let network = "testnet";
let networkInit = false;
let flashUntil = 0;
let flashText = "";
let lastHeight = null;
let lastFoundKey = null;
let copiedTimer = 0;
let pending = null;

function wholeFrac(base) {
  let text = String(base ?? "0");
  let sign = "";
  if (text.startsWith("-")) {
    sign = "-";
    text = text.slice(1);
  }
  text = (text.replace(/\D/g, "") || "0").padStart(9, "0");
  const whole = text.slice(0, -8).replace(/^0+(?=\d)/, "");
  const frac = text.slice(-8);
  const grouped = whole.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  return { whole: sign + grouped, frac, zero: /^0+$/.test(frac) && !sign };
}

function tchText(base) {
  const parts = wholeFrac(base);
  if (parts.zero) return parts.whole + " TCH";
  return parts.whole + "." + parts.frac + " TCH";
}

function formatRate(value) {
  const n = Number(value) || 0;
  if (n <= 0) return "0 H/s";
  const units = [["TH/s", 1e12], ["GH/s", 1e9], ["MH/s", 1e6], ["kH/s", 1e3]];
  for (const [label, scale] of units) {
    if (n >= scale) return (n / scale).toFixed(2) + " " + label;
  }
  return n.toFixed(0) + " H/s";
}

function formatEta(seconds) {
  if (seconds == null || !Number.isFinite(Number(seconds)) || Number(seconds) <= 0) return "ETA —";
  const s = Number(seconds);
  if (s < 90) return "ETA ABOUT " + Math.max(1, Math.round(s)) + "s";
  if (s < 5400) return "ETA ABOUT " + Math.round(s / 60) + " MIN";
  if (s < 172800) return "ETA ABOUT " + Math.round(s / 3600) + " H";
  return "ETA A LONG TIME";
}

function shorten(addr) {
  if (!addr || addr.length < 22) return addr || "";
  return addr.slice(0, 11) + "..." + addr.slice(-6);
}

function needsWizard() {
  if (!state) return false;
  return forceSetup || !(state.setup && state.setup.complete);
}

async function post(path, body) {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({ ok: false, error: "bad response" }));
  if (!res.ok || data.ok === false) throw new Error(data.error || "request failed");
  return data;
}

async function copyAddress(addr) {
  const text = addr || (state && state.wallet && state.wallet.address) || "";
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const area = document.createElement("textarea");
    area.value = text;
    document.body.appendChild(area);
    area.select();
    document.execCommand("copy");
    area.remove();
  }
  const badge = $("copied");
  badge.classList.remove("show");
  void badge.offsetWidth;
  badge.classList.add("show");
  clearTimeout(copiedTimer);
  copiedTimer = setTimeout(() => badge.classList.remove("show"), 1200);
}

function fillThreads(cpu, selected) {
  const select = $("threads");
  const max = Math.max(1, Math.min(cpu || 1, 8));
  if (select.options.length === max && Number(select.value) === selected) return;
  const current = selected || Number(select.value) || 1;
  select.replaceChildren();
  for (let i = 1; i <= max; i++) {
    const option = document.createElement("option");
    option.value = String(i);
    option.textContent = String(i);
    select.appendChild(option);
  }
  select.value = String(Math.max(1, Math.min(current, max)));
}

function showWizard(on) {
  $("wizard").hidden = !on;
  $("statusBlock").hidden = on;
  $("wizardBack").hidden = step === 0;
  for (const id of ["wallet", "network", "payout", "ready"]) {
    $("step-" + id).hidden = true;
  }
  const names = ["wallet", "network", "payout", "ready"];
  $("step-" + names[step]).hidden = false;
  $("stepLabel").textContent = (step + 1) + " / 4";
  if (!on) return;
  const addr = state && state.wallet ? state.wallet.address : "";
  $("wizardAddr").textContent = addr;
  $("payoutAddr").textContent = addr;
  if (step === 0) {
    $("wizardQr").hidden = false;
    $("wizardQr").src = "/api/qr.svg?d=" + encodeURIComponent(addr);
  }
  if (step === 3) paintReady();
}

function paintReady() {
  const down = !state || !!state.offline;
  $("readyLead").textContent = down ? "NODE OFFLINE" : "NODE: ACTIVE";
  $("readyCopy").textContent = down
    ? "The miner is not running on this machine. One command starts it and this screen."
    : "Payout is this wallet. The node is connected.";
  $("readyCmd").textContent = (state && state.command) || "./ui/start-mining.sh testnet";
  $("readyCmd").hidden = !down;
  $("startNode").hidden = !(state && state.node_binary && down);
}

function renderFound(found) {
  const list = $("found");
  list.replaceChildren();
  for (const block of (found || []).slice(0, 6)) {
    const item = document.createElement("li");
    const height = block.height ? "#" + Number(block.height).toLocaleString("en-US") + " " : "";
    if (block.active === false) {
      item.textContent = "ORPHANED " + height + "(not on the chain, no reward)";
      item.classList.add("orphaned");
    } else {
      item.textContent = "BLOCK FOUND " + height + "+" + tchText(block.reward_base);
    }
    list.appendChild(item);
  }
}

function render(next) {
  state = next;
  const offline = !!next.offline;
  const mining = !!next.mining && !offline;
  const chip = $("modeChip");
  const onMainnet = !!(next.setup && next.setup.network === "mainnet");
  chip.hidden = !offline && !onMainnet;
  chip.textContent = offline ? "OFFLINE" : (onMainnet ? "MAINNET" : "");
  chip.className = "chip";
  if (!networkInit && next.setup) {
    network = next.setup.network || "testnet";
    networkInit = true;
  }
  fillThreads(next.cpu, next.threads || 1);
  if (document.activeElement !== $("intensity")) {
    $("intensity").value = String(next.intensity || 80);
    $("intensityVal").textContent = $("intensity").value;
  }
  const known = next.wallet && next.wallet.balance_base != null && !offline;
  if (!known) {
    $("balance").textContent = "\u2014";
    $("fracLine").hidden = true;
  } else {
    const parts = wholeFrac(next.wallet.balance_base);
    $("balance").textContent = parts.whole;
    $("fracLine").hidden = parts.zero;
    $("fracLine").textContent = parts.zero ? "" : "." + parts.frac;
  }
  const addr = (next.wallet && next.wallet.address) || "";
  $("fullAddr").textContent = addr;
  $("feeLine").textContent = next.fee_base == null ? "FEE \u2014" : "FEE " + tchText(next.fee_base);
  $("session").textContent = offline ? "SESSION \u2014" : "SESSION " + tchText(next.session_earn_base || "0");
  $("eta").textContent = mining ? formatEta(next.eta_secs) : "ETA \u2014";
  renderFound(next.found);
  const wizard = needsWizard();
  showWizard(wizard);
  const btn = $("mineBtn");
  const stopBtn = $("stopBtn");
  stopBtn.hidden = wizard;
  if (wizard && step < 3) {
    btn.textContent = "NEXT";
    btn.disabled = false;
  } else if (offline) {
    btn.textContent = "START MINING";
    btn.disabled = true;
    stopBtn.disabled = true;
  } else if (mining) {
    btn.textContent = "START MINING";
    btn.disabled = true;
    stopBtn.disabled = false;
  } else {
    btn.textContent = "START MINING";
    btn.disabled = false;
    stopBtn.disabled = true;
  }
  const now = Date.now();
  let line = "NODE: ACTIVE";
  let sub = next.chain_id || next.rpc || "";
  if (offline) {
    line = "NODE OFFLINE";
    sub = "The miner is not running on this machine.";
  } else if (now < flashUntil) {
    line = flashText;
    sub = next.chain_id || "";
  } else if (mining) {
    line = "MINING";
    sub = next.chain_id || next.rpc || "";
  } else if (!wizard) {
    line = "STOPPED";
    sub = next.chain_id || next.rpc || "";
  }
  const statusEl = $("statusLine");
  statusEl.classList.toggle("mining", mining && now >= flashUntil);
  statusEl.classList.toggle("stopped", !mining && !offline && !wizard && now >= flashUntil);
  const rateEl = $("hashrate");
  rateEl.hidden = offline || wizard;
  if (mining && next.hash_supported === false) {
    rateEl.textContent = "HASHRATE N/A";
    rateEl.classList.add("zero");
    sub = "Update the node to see a measured hashrate.";
  } else {
    const rate = mining ? Number(next.hashrate) || 0 : 0;
    rateEl.textContent = formatRate(rate);
    rateEl.classList.toggle("zero", rate <= 0);
  }
  if (!offline && next.isolated) {
    line = "NOT CONNECTED: 0 PEERS";
    sub = "Private chain: these blocks are not on mainnet.";
    statusEl.classList.add("stopped");
  } else if (!offline && next.syncing) {
    line = next.sync_text || "SYNCING";
    sub = mining ? "Mining starts when this node has caught up." : "Downloading the chain from peers.";
    statusEl.classList.add("stopped");
  }
  $("statusLine").textContent = line;
  $("statusSub").textContent = sub;
  const showOffline = !wizard && offline;
  $("offlineCmd").hidden = !showOffline;
  $("offlineCmd").textContent = next.command || "./ui/start-mining.sh testnet";
  $("startNodeIdle").hidden = !(showOffline && next.node_binary);
  const heightNow = next.height == null ? null : Number(next.height);
  const newest = next.found && next.found[0];
  const newestKey = newest ? String(newest.hash || "") : "";
  if (lastFoundKey !== null && newestKey && newestKey !== lastFoundKey && mining && newest.active !== false && !next.syncing) {
    const reward = (newest && newest.reward_base) || next.reward_base;
    flashText = "BLOCK FOUND! +" + tchText(reward);
    flashUntil = Date.now() + 2400;
    $("statusLine").textContent = flashText;
    const bal = $("balance");
    bal.classList.remove("pop");
    void bal.offsetWidth;
    bal.classList.add("pop");
  }
  lastHeight = heightNow;
  if (newestKey || !mining) lastFoundKey = newestKey;
  document.querySelectorAll("#nets button").forEach((button) => {
    button.classList.toggle("on", button.dataset.net === network);
  });
}

async function tick() {
  try {
    const res = await fetch("/api/state", { cache: "no-store" });
    if (!res.ok) throw new Error("bad status");
    render(await res.json());
  } catch {
    $("statusLine").textContent = "NODE OFFLINE";
    $("statusSub").textContent = "SCREEN CANNOT REACH THE BRIDGE";
  }
}

$("mineBtn").addEventListener("click", async () => {
  if (needsWizard() && step < 3) {
    if (step === 1) {
      try {
        await post("/api/setup", { network, threads: Number($("threads").value), intensity: Number($("intensity").value), complete: false });
      } catch (err) {
        $("netNote").textContent = err.message;
        return;
      }
    }
    step += 1;
    showWizard(true);
    return;
  }
  if (state && state.offline) return;
  $("mineBtn").disabled = true;
  try {
    if (needsWizard()) {
      await post("/api/setup", { network, threads: Number($("threads").value), intensity: Number($("intensity").value), complete: true });
    }
    await post("/api/mine", { on: true, threads: Number($("threads").value), intensity: Number($("intensity").value) });
    if (needsWizard()) step = 0;
    await tick();
  } catch (err) {
    $("statusSub").textContent = err.message;
    $("nodeError").textContent = err.message;
  } finally {
    $("mineBtn").disabled = false;
  }
});

$("stopBtn").addEventListener("click", async () => {
  $("stopBtn").disabled = true;
  try {
    await post("/api/mine", { on: false, threads: Number($("threads").value), intensity: Number($("intensity").value) });
    await tick();
  } catch (err) {
    $("statusSub").textContent = err.message;
  }
});

$("wizardBack").addEventListener("click", () => {
  step = Math.max(0, step - 1);
  showWizard(true);
});

document.querySelectorAll("#nets button").forEach((button) => {
  button.addEventListener("click", () => {
    if (button.disabled) return;
    network = button.dataset.net;
    document.querySelectorAll("#nets button").forEach((item) => item.classList.toggle("on", item === button));
    $("netNote").textContent = network === "regtest"
      ? "Regtest seals blocks quickly on this machine."
      : network === "mainnet"
        ? "Mainnet is the real chain. Start it with ./ui/start-mining.sh mainnet"
        : "Testnet is practice. Mainnet is the real chain.";
  });
});

$("wizardCopy").addEventListener("click", () => copyAddress());
$("copyBtn").addEventListener("click", () => copyAddress());
$("showQr").addEventListener("click", () => {
  const img = $("qr");
  img.hidden = !img.hidden;
  if (!img.hidden && state && state.wallet) img.src = "/api/qr.svg?d=" + encodeURIComponent(state.wallet.address);
});
async function createWallet(addressType) {
  const legacy = addressType === "tch1";
  const prompt = legacy
    ? "Create a legacy tch1 key on this machine? Download the old key first if it holds TCH."
    : "Create a new tchq1 key on this machine? Download the old key first if it holds TCH.";
  if (!window.confirm(prompt)) return;
  try {
    await post("/api/wallet/create", { type: addressType });
    await tick();
    showWizard(true);
  } catch (err) {
    $("importError").textContent = err.message;
  }
}
$("wizardNew").addEventListener("click", () => createWallet("tchq1"));
$("wizardLegacy").addEventListener("click", () => createWallet("tch1"));
$("wizardImportBtn").addEventListener("click", () => {
  $("importForm").hidden = !$("importForm").hidden;
});
$("importForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await post("/api/wallet/import", { secret: $("secret").value });
    $("secret").value = "";
    $("importForm").hidden = true;
    await tick();
    showWizard(true);
  } catch (err) {
    $("importError").textContent = err.message;
  }
});

async function launchNode() {
  $("nodeError").textContent = "STARTING...";
  $("idleError").textContent = "STARTING...";
  try {
    await post("/api/node/start", { network });
    $("nodeError").textContent = "";
    $("idleError").textContent = "";
    await tick();
  } catch (err) {
    $("nodeError").textContent = err.message;
    $("idleError").textContent = err.message;
  }
}
$("startNode").addEventListener("click", launchNode);
$("startNodeIdle").addEventListener("click", launchNode);

$("threads").addEventListener("change", () => {
  post("/api/mine", { on: !!(state && state.mining), threads: Number($("threads").value), intensity: Number($("intensity").value) }).catch(() => {});
});
$("intensity").addEventListener("input", () => {
  $("intensityVal").textContent = $("intensity").value;
});
$("intensity").addEventListener("change", () => {
  post("/api/mine", { on: !!(state && state.mining), threads: Number($("threads").value), intensity: Number($("intensity").value) }).catch(() => {});
});

$("sendForm").addEventListener("submit", (event) => {
  event.preventDefault();
  const to = $("sendTo").value.trim();
  const amount = $("sendAmt").value.trim();
  if (!/^(tchq1|ttchq1|rtchq1|tch1|ttch1|rtch1)[0-9a-fA-F]{72}$/.test(to)) {
    $("formError").textContent = "BAD ADDRESS";
    return;
  }
  if (!/^\d[\d,]*(\.\d{0,8})?$/.test(amount) || Number(amount.replace(/,/g, "")) <= 0) {
    $("formError").textContent = "ENTER AN AMOUNT";
    return;
  }
  pending = { to, amount: amount.replace(/,/g, "") };
  $("sendForm").hidden = true;
  $("confirm").hidden = false;
  $("confirmAmt").textContent = pending.amount + " TCH";
  $("confirmTo").textContent = to;
  $("confirmFee").textContent = "FEE " + tchText(state ? state.fee_base : "0");
  $("formError").textContent = "";
});
$("confirmNo").addEventListener("click", () => {
  pending = null;
  $("confirm").hidden = true;
  $("sendForm").hidden = false;
});
$("confirmYes").addEventListener("click", async () => {
  if (!pending) return;
  $("confirmYes").disabled = true;
  $("sentLine").textContent = "SENDING...";
  try {
    const result = await post("/api/send", { ...pending, confirm: true });
    $("sentLine").textContent = "SENT " + (result.tx_hash || "").slice(0, 16);
    $("sendTo").value = "";
    $("sendAmt").value = "";
    pending = null;
    $("confirm").hidden = true;
    $("sendForm").hidden = false;
    await tick();
  } catch (err) {
    $("sentLine").textContent = err.message;
  } finally {
    $("confirmYes").disabled = false;
  }
});

document.addEventListener("keydown", (event) => {
  const tag = event.target && event.target.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || event.metaKey || event.ctrlKey || event.altKey) return;
  const key = event.key.toLowerCase();
  if (key === "m") {
    event.preventDefault();
    if (state && state.mining) $("stopBtn").click();
    else $("mineBtn").click();
  } else if (key === "c") {
    event.preventDefault();
    copyAddress();
  } else if (key === "Escape" && !$("confirm").hidden) {
    $("confirmNo").click();
  }
});

tick();
setInterval(tick, 1000);
