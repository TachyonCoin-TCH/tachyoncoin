(() => {
  const API_BASE = window.TACHYON_POOL_API || "https://rpc.tachyon-coin.com";

  function fmtHashrate(hps) {
    const v = Number(hps || 0);
    if (!Number.isFinite(v) || v <= 0) return "0 H/s";
    if (v >= 1e6) return (v / 1e6).toFixed(2) + " MH/s";
    if (v >= 1e3) return (v / 1e3).toFixed(2) + " kH/s";
    return v.toFixed(1) + " H/s";
  }

  function shortHex(s, n = 14) {
    if (!s) return "—";
    if (s.length <= n) return s;
    return s.slice(0, 8) + "…" + s.slice(-6);
  }

  function fmtTime(ts) {
    if (!ts) return "—";
    const d = new Date(Number(ts) * 1000);
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function esc(str) {
    return String(str ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  async function fetchJson(path) {
    const res = await fetch(API_BASE + path, { cache: "no-store" });
    if (!res.ok) throw new Error("HTTP " + res.status);
    return res.json();
  }

  async function refreshAll() {
    try {
      const [stats, blocksData, payoutsData] = await Promise.all([
        fetchJson("/api/pool/stats"),
        fetchJson("/api/pool/blocks"),
        fetchJson("/api/pool/payouts"),
      ]);

      const dot = document.getElementById("pool-status-dot");
      const statusTxt = document.getElementById("pool-status-text");
      if (dot) dot.classList.remove("offline");
      if (statusTxt) statusTxt.textContent = "Pool Online · " + (stats.pow_algorithm || "randomx").toUpperCase();

      document.getElementById("st-hashrate").textContent = fmtHashrate(stats.pool_hashrate_hps);
      document.getElementById("st-miners").textContent = String(stats.active_miners ?? 0);
      document.getElementById("st-workers").textContent = (stats.active_workers ?? 0) + " workers connected";
      document.getElementById("st-blocks").textContent = String(stats.blocks_found ?? 0);
      document.getElementById("st-blocks-sub").textContent =
        (stats.blocks_confirmed ?? 0) + " confirmed · " + (stats.blocks_pending ?? 0) + " pending";
      document.getElementById("st-height").textContent = Number(stats.network_height ?? 0).toLocaleString();
      document.getElementById("st-bits").textContent = "bits " + (stats.network_bits || "—");
      document.getElementById("st-fee").textContent = (stats.fee_pct ?? 1) + "%";
      document.getElementById("st-payout").textContent = (stats.min_payout_tch ?? 1) + " TCH";
      document.getElementById("st-confirm").textContent = (stats.confirmations ?? 6) + " block maturity · PPLNS";

      const ep = stats.stratum_endpoint || "67.217.243.187:3333";
      document.getElementById("quick-cmd").textContent =
        "~/tachyoncoin-pool-miner/tachyoncoin-pool-miner --pool " + ep + " --address YOUR_TCH_ADDRESS --threads 2 --mode light";
      const restartCmd = document.getElementById("restart-cmd");
      if (restartCmd) {
        restartCmd.textContent =
          "~/tachyoncoin-pool-miner/tachyoncoin-pool-miner --pool " + ep + " --address YOUR_TCH_ADDRESS --threads 2 --mode light";
      }

      const bBody = document.getElementById("blocks-tbody");
      const blocks = blocksData.blocks || [];
      if (blocks.length === 0) {
        bBody.innerHTML = '<tr><td colspan="6" class="empty-row">No pool blocks found yet.</td></tr>';
      } else {
        bBody.innerHTML = blocks.map(b =>
          "<tr>" +
          '<td class="mono">' + Number(b.height).toLocaleString() + "</td>" +
          '<td class="mono" title="' + esc(b.hash) + '">' + esc(shortHex(b.hash, 18)) + "</td>" +
          '<td class="mono">' + esc(b.reward_tch) + " TCH</td>" +
          '<td class="mono" title="' + esc(b.finder) + '">' + esc(shortHex(b.finder, 18)) + "</td>" +
          '<td><span class="pill ' + esc(b.status) + '">' + esc(b.status) + "</span></td>" +
          '<td class="mono">' + esc(fmtTime(b.timestamp)) + "</td>" +
          "</tr>"
        ).join("");
      }

      const pBody = document.getElementById("payouts-tbody");
      const payouts = payoutsData.payouts || [];
      if (payouts.length === 0) {
        pBody.innerHTML = '<tr><td colspan="5" class="empty-row">No payouts sent yet.</td></tr>';
      } else {
        pBody.innerHTML = payouts.map(p =>
          "<tr>" +
          '<td class="mono">' + esc(fmtTime(p.timestamp)) + "</td>" +
          '<td class="mono" title="' + esc(p.address) + '">' + esc(shortHex(p.address, 20)) + "</td>" +
          '<td class="mono">' + esc(p.amount_tch) + " TCH</td>" +
          '<td class="mono" title="' + esc(p.tx_hash) + '">' + esc(shortHex(p.tx_hash, 18)) + "</td>" +
          '<td><span class="pill ' + esc(p.status) + '">' + esc(p.status) + "</span></td>" +
          "</tr>"
        ).join("");
      }
    } catch (err) {
      const dot = document.getElementById("pool-status-dot");
      const statusTxt = document.getElementById("pool-status-text");
      if (dot) dot.classList.add("offline");
      if (statusTxt) statusTxt.textContent = "Pool API Unreachable";
    }
  }

  async function lookupMiner(addr) {
    const errEl = document.getElementById("miner-error");
    const panel = document.getElementById("miner-panel");
    errEl.textContent = "";
    const normalize = window.TachyonPoolAddress && window.TachyonPoolAddress.normalizeMinerAddress;
    const clean = normalize ? normalize(addr || "") : null;
    if (!clean) {
      errEl.textContent = "Enter a valid tchq1... or tch1... TachyonCoin address.";
      panel.classList.remove("show");
      return;
    }
    try {
      const res = await fetch(API_BASE + "/api/pool/miner/" + encodeURIComponent(clean), { cache: "no-store" });
      const m = await res.json().catch(() => ({}));
      if (res.status === 400) {
        errEl.textContent = "Enter a valid tchq1... or tch1... TachyonCoin address.";
        panel.classList.remove("show");
        return;
      }
      if (!res.ok) throw new Error("HTTP " + res.status);
      document.getElementById("m-hashrate").textContent = fmtHashrate(m.hashrate_hps);
      document.getElementById("m-shares").textContent = String(m.valid_shares) + " / " + String(m.invalid_shares);
      document.getElementById("m-unpaid").textContent = m.unpaid_tch + " TCH";
      document.getElementById("m-paid").textContent = m.paid_tch + " TCH";
      panel.classList.add("show");
      localStorage.setItem("tachyon_pool_addr", clean);
    } catch (err) {
      errEl.textContent = "Could not load miner stats (" + err.message + ").";
      panel.classList.remove("show");
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    const copyBtn = document.getElementById("copy-cmd");
    if (copyBtn) {
      copyBtn.addEventListener("click", async () => {
        const txt = document.getElementById("quick-cmd").textContent;
        try { await navigator.clipboard.writeText(txt); } catch (_) {}
        copyBtn.textContent = "Copied";
        copyBtn.classList.add("ok");
        setTimeout(() => { copyBtn.textContent = "Copy"; copyBtn.classList.remove("ok"); }, 1500);
      });
    }
    const form = document.getElementById("miner-form");
    const input = document.getElementById("miner-input");
    const saved = localStorage.getItem("tachyon_pool_addr");
    const savedNorm = saved && window.TachyonPoolAddress
      ? window.TachyonPoolAddress.normalizeMinerAddress(saved)
      : null;
    if (savedNorm && input) {
      input.value = savedNorm;
      lookupMiner(savedNorm);
    }
    if (form) {
      form.addEventListener("submit", e => {
        e.preventDefault();
        lookupMiner(input.value);
      });
    }
    refreshAll();
    setInterval(refreshAll, 5000);
  });
})();
