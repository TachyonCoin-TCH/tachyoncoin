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

  // Pending (immature) balances: the pool API reports seconds_remaining per block at
  // its own timestamp. The page counts down locally every second and re-reads the API
  // on its normal refresh.
  const PENDING_ROWS_SHOWN = 20;
  let poolPending = null;   // { total, blocks, next, fetchedAt, supported }
  let minerPending = null;  // { total, blocks, next, fetchedAt, required, minAge, interval }
  let minerAddr = null;

  function fmtDuration(sec) {
    sec = Math.max(0, Math.ceil(Number(sec) || 0));
    const h = Math.floor(sec / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = sec % 60;
    const mm = String(m).padStart(h ? 2 : 1, "0");
    const ss = String(s).padStart(2, "0");
    return h ? h + ":" + mm + ":" + ss : mm + ":" + ss;
  }

  function elapsedSince(fetchedAt) {
    return Math.max(0, (Date.now() - fetchedAt) / 1000);
  }

  function liveRemaining(block, fetchedAt) {
    return Math.max(0, Number(block.seconds_remaining || 0) - elapsedSince(fetchedAt));
  }

  function liveConfirmations(block, fetchedAt, interval) {
    const req = Number(block.confirmations_required || 0);
    const base = Number(block.confirmations || 0);
    const iv = Number(interval || 0);
    if (!(iv > 0)) return base;
    const est = base + Math.floor(elapsedSince(fetchedAt) / iv);
    return req ? Math.min(req, est) : est;
  }

  function countdownText(sec) {
    return sec <= 0 ? "Maturing…" : fmtDuration(sec);
  }

  function renderPoolPending() {
    const val = document.getElementById("st-pending");
    const sub = document.getElementById("st-pending-sub");
    if (!val || !sub || !poolPending) return;
    if (!poolPending.supported) {
      val.textContent = "—";
      sub.textContent = "Immature, waiting to mature";
      return;
    }
    val.textContent = poolPending.total + " TCH";
    const n = poolPending.blocks;
    if (!n) {
      sub.textContent = "No blocks waiting to mature";
      return;
    }
    const left = Math.max(0, poolPending.next - elapsedSince(poolPending.fetchedAt));
    sub.textContent = n + (n === 1 ? " block" : " blocks") + " · " + (left <= 0 ? "next block maturing now" : "next matures in " + fmtDuration(left));
  }

  function renderMinerPending() {
    const val = document.getElementById("m-pending");
    const sub = document.getElementById("m-pending-sub");
    const detail = document.getElementById("m-pending-detail");
    const body = document.getElementById("m-pending-tbody");
    const rule = document.getElementById("m-pending-rule");
    if (!val || !sub || !detail || !body) return;
    if (!minerPending || !minerPending.supported) {
      val.textContent = "—";
      sub.textContent = "Pending balances are not available yet";
      detail.hidden = true;
      return;
    }
    val.textContent = minerPending.total + " TCH";
    const blocks = minerPending.blocks;
    if (!blocks.length) {
      sub.textContent = "No blocks waiting to mature";
      detail.hidden = true;
      body.innerHTML = "";
      return;
    }
    const nextLeft = Math.max(0, minerPending.next - elapsedSince(minerPending.fetchedAt));
    sub.textContent = blocks.length + (blocks.length === 1 ? " block" : " blocks") +
      " · " + (nextLeft <= 0 ? "next block maturing now" : "next matures in " + fmtDuration(nextLeft));
    if (rule) {
      const mins = Math.round(Number(minerPending.minAge || 0) / 60);
      rule.textContent = "Matures after " + minerPending.required + " confirmations" +
        (mins > 0 ? " and at least " + mins + " minutes" : "");
    }
    const shown = blocks.slice(0, PENDING_ROWS_SHOWN);
    body.innerHTML = shown.map(b => {
      const left = liveRemaining(b, minerPending.fetchedAt);
      const conf = liveConfirmations(b, minerPending.fetchedAt, minerPending.interval);
      const req = Number(b.confirmations_required || 0);
      const pct = req ? Math.max(0, Math.min(100, (conf / req) * 100)) : 0;
      return "<tr>" +
        '<td class="mono">' + Number(b.height).toLocaleString() + "</td>" +
        '<td class="mono">' + esc(b.amount_tch) + " TCH</td>" +
        '<td class="mono"><span class="conf-text">' + conf + " / " + req + "</span>" +
          '<span class="conf-bar" aria-hidden="true"><span style="width:' + pct.toFixed(1) + '%"></span></span></td>' +
        '<td class="mono countdown">' + esc(countdownText(left)) + "</td>" +
        '<td class="mono">' + esc(fmtTime(b.found_at)) + "</td>" +
        "</tr>";
    }).join("");
    const more = document.getElementById("m-pending-more");
    if (more) {
      const hidden = blocks.length - shown.length;
      more.hidden = hidden <= 0;
      more.textContent = hidden > 0
        ? hidden + " more pending " + (hidden === 1 ? "block" : "blocks") + ", maturing later, included in the pending total."
        : "";
    }
    detail.hidden = false;
  }

  function tickCountdowns() {
    renderPoolPending();
    renderMinerPending();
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

      if (stats.pending_total_tch !== undefined) {
        poolPending = {
          supported: true,
          total: stats.pending_total_tch,
          blocks: Number(stats.blocks_pending ?? 0),
          next: Number(stats.pending_next_maturity_seconds ?? 0),
          fetchedAt: Date.now(),
        };
      } else {
        poolPending = { supported: false };
      }
      renderPoolPending();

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

  async function lookupMiner(addr, silent) {
    const errEl = document.getElementById("miner-error");
    const panel = document.getElementById("miner-panel");
    if (!silent) errEl.textContent = "";
    const normalize = window.TachyonPoolAddress && window.TachyonPoolAddress.normalizeMinerAddress;
    const clean = normalize ? normalize(addr || "") : null;
    if (!clean) {
      minerAddr = null;
      errEl.textContent = "Enter a valid tchq1... or tch1... TachyonCoin address.";
      panel.classList.remove("show");
      return;
    }
    try {
      const res = await fetch(API_BASE + "/api/pool/miner/" + encodeURIComponent(clean), { cache: "no-store" });
      const m = await res.json().catch(() => ({}));
      if (res.status === 400) {
        minerAddr = null;
        errEl.textContent = "Enter a valid tchq1... or tch1... TachyonCoin address.";
        panel.classList.remove("show");
        return;
      }
      if (!res.ok) throw new Error("HTTP " + res.status);
      document.getElementById("m-hashrate").textContent = fmtHashrate(m.hashrate_hps);
      document.getElementById("m-shares").textContent = String(m.valid_shares) + " / " + String(m.invalid_shares);
      document.getElementById("m-unpaid").textContent = m.unpaid_tch + " TCH";
      document.getElementById("m-paid").textContent = m.paid_tch + " TCH";
      minerAddr = clean;
      if (m.immature_tch !== undefined) {
        minerPending = {
          supported: true,
          total: m.immature_tch,
          blocks: Array.isArray(m.pending) ? m.pending : [],
          next: Number(m.next_maturity_seconds ?? 0),
          required: Number(m.confirmations_required ?? 0),
          minAge: Number(m.min_confirm_age ?? 0),
          interval: Number(m.block_interval_sec ?? 0),
          fetchedAt: Date.now(),
        };
      } else {
        minerPending = { supported: false };
      }
      renderMinerPending();
      panel.classList.add("show");
      localStorage.setItem("tachyon_pool_addr", clean);
    } catch (err) {
      // A failed background refresh keeps the last values on screen.
      if (silent) return;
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
    setInterval(() => {
      const panel = document.getElementById("miner-panel");
      if (minerAddr && panel && panel.classList.contains("show")) lookupMiner(minerAddr, true);
    }, 10000);
    setInterval(tickCountdowns, 1000);
  });
})();
