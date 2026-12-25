import {
  detectFormat, inspectImage, scrubImage, injectSampleMetadata, stealthFilename,
  extensionFor, mimeFor, formatBytes,
} from "./metadata.js";

const $ = (id) => document.getElementById(id);
const BASE_CHAIN_HEX = "0x2105";
const BASE_BUILDER_SUFFIX = "62635f71373270387163390b0080218021802180218021802180218021";
const USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const PAY_TO = "0x86a3d710c42f568fa165d39c3184f41c9d179470";
const TRIAL_LS_KEY = "gs_trial_used";

const state = {
  bytes: null,
  name: "",
  format: null,
  report: null,
  previewUrl: null,
  cleanUrl: null,
  trialUsed: false,
  passVerified: false,
  deferGate: false,
  access: null,
};

function setStatus(el, msg, kind) {
  el.textContent = msg || "";
  el.className = "status" + (kind ? " " + kind : "");
}

let toastTimer;
function toast(msg) {
  const t = $("toast");
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, 2200);
}

async function api(path, body) {
  const res = await fetch(path, {
    method: body === undefined ? "GET" : "POST",
    headers: body === undefined ? {} : { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "same-origin",
  });
  let data = {};
  try { data = await res.json(); } catch { data = {}; }
  return { status: res.status, data };
}

function lsGet(k) { try { return localStorage.getItem(k); } catch { return null; } }
function lsSet(k, v) { try { localStorage.setItem(k, v); } catch {} }

function usdcTransferCalldata(to = PAY_TO, amount = 1000000n) {
  const addr = to.toLowerCase().replace(/^0x/, "").padStart(64, "0");
  const amt = BigInt(amount).toString(16).padStart(64, "0");
  return "0xa9059cbb" + addr + amt + BASE_BUILDER_SUFFIX;
}

function sevLabel(s) {
  if (s === "high") return "High risk";
  if (s === "medium") return "Medium";
  return "Low";
}

function renderLeaks(report) {
  const n = report.leakCount;
  const count = $("leakCount");
  count.textContent = n === 0 ? "0 hidden metadata leaks found" : n + " hidden metadata leak" + (n === 1 ? "" : "s") + " found";
  count.className = "leak-count " + (n === 0 ? "clean" : "dirty");
  const list = $("leakList");
  list.innerHTML = "";
  if (!n) {
    const p = document.createElement("p");
    p.className = "muted small";
    p.textContent = "No GPS, camera, timestamp, or other metadata leaks were found in this file.";
    list.appendChild(p);
    return;
  }
  for (const leak of report.leaks) {
    const row = document.createElement("div");
    row.className = "leak";
    const top = document.createElement("div");
    top.className = "leak-top";
    const sev = document.createElement("span");
    sev.className = "sev " + leak.severity;
    sev.textContent = sevLabel(leak.severity);
    const label = document.createElement("span");
    label.className = "leak-label";
    label.textContent = leak.label;
    top.append(sev, label);
    row.appendChild(top);
    if (leak.badge) {
      const b = document.createElement("p");
      b.className = "risk-banner";
      b.textContent = leak.badge;
      row.appendChild(b);
    }
    if (leak.value) {
      const v = document.createElement("p");
      v.className = "leak-value";
      v.textContent = leak.value;
      row.appendChild(v);
    }
    list.appendChild(row);
  }
}

async function loadBytes(bytes, name) {
  const format = detectFormat(bytes);
  $("resultCard").hidden = true;
  if (state.deferGate) { state.deferGate = false; renderGate(); }
  if (!format) {
    state.bytes = null;
    $("reportCard").hidden = true;
    $("scrubCard").hidden = true;
    $("previewWrap").hidden = true;
    setStatus($("loadStatus"), "That file is not a JPG, PNG, or WebP photo.", "err");
    return;
  }
  state.bytes = bytes;
  state.name = name || "photo";
  state.format = format;
  if (state.previewUrl) URL.revokeObjectURL(state.previewUrl);
  state.previewUrl = URL.createObjectURL(new Blob([bytes], { type: mimeFor(format) }));
  $("previewImg").src = state.previewUrl;
  $("previewWrap").hidden = false;
  $("fileInfo").textContent = state.name + " · " + format.toUpperCase() + " · " + formatBytes(bytes.length);
  setStatus($("loadStatus"), "Scanning photo bytes on your device...");
  const report = await inspectImage(bytes);
  state.report = report;
  renderLeaks(report);
  $("reportCard").hidden = false;
  $("scrubCard").hidden = false;
  setStatus($("loadStatus"), "Leak X-Ray finished. Nothing was uploaded.", "ok");
  $("reportCard").scrollIntoView({ behavior: "smooth", block: "nearest" });
}

$("photoFile").addEventListener("change", async (e) => {
  const f = e.target.files && e.target.files[0];
  if (!f) return;
  try {
    const bytes = new Uint8Array(await f.arrayBuffer());
    await loadBytes(bytes, f.name);
  } catch {
    setStatus($("loadStatus"), "Could not read that photo.", "err");
  }
});

async function makeSampleLeakyPhoto() {
  const img = await new Promise((resolve, reject) => {
    const im = new Image();
    im.onload = () => resolve(im);
    im.onerror = () => reject(new Error("Could not load the sample ghost."));
    im.src = "/youcog-ghost.png";
  });
  const c = document.createElement("canvas");
  c.width = 512;
  c.height = 512;
  const ctx = c.getContext("2d");
  ctx.imageSmoothingEnabled = false;
  ctx.fillStyle = "#0b1020";
  ctx.fillRect(0, 0, 512, 512);
  ctx.drawImage(img, 0, 0, 512, 512);
  const blob = await new Promise((resolve, reject) => c.toBlob((b) => b ? resolve(b) : reject(new Error("Could not create the sample JPEG.")), "image/jpeg", 0.9));
  const jpeg = new Uint8Array(await blob.arrayBuffer());
  return injectSampleMetadata(jpeg);
}

$("sampleBtn").addEventListener("click", async () => {
  try {
    setStatus($("loadStatus"), "Building a sample photo with demo metadata...");
    const bytes = await makeSampleLeakyPhoto();
    await loadBytes(bytes, "Sample leaky photo");
  } catch (e) {
    setStatus($("loadStatus"), e.message || "Could not build the sample photo.", "err");
  }
});

function canvasToBlob(canvas, mime, quality) {
  return new Promise((resolve, reject) => canvas.toBlob((b) => b ? resolve(b) : reject(new Error("Could not export the cleaned photo.")), mime, quality));
}

// Apply EXIF orientation to raw pixels. Used only after metadata (including the
// orientation tag) has been stripped, so the browser cannot also rotate the image.
function drawOriented(ctx, bmp, orientation, rawW, rawH) {
  switch (orientation) {
    case 2: ctx.translate(rawW, 0); ctx.scale(-1, 1); break;
    case 3: ctx.translate(rawW, rawH); ctx.rotate(Math.PI); break;
    case 4: ctx.translate(0, rawH); ctx.scale(1, -1); break;
    case 5: ctx.rotate(0.5 * Math.PI); ctx.scale(1, -1); break;
    case 6: ctx.translate(rawH, 0); ctx.rotate(0.5 * Math.PI); break;
    case 7: ctx.translate(rawH, rawW); ctx.rotate(0.5 * Math.PI); ctx.scale(-1, 1); break;
    case 8: ctx.translate(0, rawW); ctx.rotate(-0.5 * Math.PI); break;
    default: break;
  }
  ctx.drawImage(bmp, 0, 0);
}

async function reencodeUpright(bytes, format, orientation, originalSize) {
  // Strip metadata first so decoding sees the raw stored pixels, never an
  // already-rotated bitmap. Then bake orientation 2..8 into the pixels.
  const stripped = scrubImage(bytes).bytes;
  const blob = new Blob([stripped], { type: mimeFor(format) });
  let bmp;
  try {
    bmp = await createImageBitmap(blob, { imageOrientation: "none" });
  } catch {
    bmp = await createImageBitmap(blob);
  }
  const rawW = bmp.width;
  const rawH = bmp.height;
  const swap = orientation >= 5 && orientation <= 8;
  const c = document.createElement("canvas");
  c.width = swap ? rawH : rawW;
  c.height = swap ? rawW : rawH;
  const ctx = c.getContext("2d");
  if (format === "jpeg") {
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, c.width, c.height);
  }
  drawOriented(ctx, bmp, orientation, rawW, rawH);
  bmp.close && bmp.close();

  const mime = mimeFor(format);
  let quality = format === "png" ? undefined : 0.88;
  let outBlob = await canvasToBlob(c, mime, quality);
  // Keep the cleaned file from growing past the original when a re-encode is required.
  if (format !== "png" && originalSize && outBlob.size > originalSize) {
    for (const q of [0.82, 0.76, 0.70]) {
      const smaller = await canvasToBlob(c, mime, q);
      if (smaller.size < outBlob.size) outBlob = smaller;
      if (outBlob.size <= originalSize) break;
    }
  }
  const out = new Uint8Array(await outBlob.arrayBuffer());
  return scrubImage(out);
}

function renderGate() {
  const card = $("gateCard");
  const show = (state.trialUsed || state.passVerified) && !state.deferGate;
  // If pass verified, still hide the ask, but don't show donate prompts.
  if (state.passVerified) {
    card.hidden = true;
    $("freeBadge").hidden = true;
    return;
  }
  card.hidden = !show;
  $("freeBadge").hidden = state.trialUsed;
  if (!show) {
    $("gateSupport").hidden = true;
    return;
  }
  $("gateTitle").textContent = "Free Scrub Used";
  if (!$("gateStatus").classList.contains("err")) {
    setStatus($("gateStatus"), "Your free first scrub has been used. Donate on Base or connect a wallet holding 10,000,000 YOUCOG to scrub more photos.", "locked");
  }
  $("gateSupport").hidden = false;
}

function markTrialUsed() {
  state.trialUsed = true;
  lsSet(TRIAL_LS_KEY, "1");
}

async function refreshTrialStatus() {
  state.trialUsed = lsGet(TRIAL_LS_KEY) === "1";
  renderGate();
  try {
    const { status, data } = await api("/api/access");
    if (status === 200 && typeof data.trialUsed === "boolean") {
      state.trialUsed = data.trialUsed;
      if (data.trialUsed) lsSet(TRIAL_LS_KEY, "1");
      else { try { localStorage.removeItem(TRIAL_LS_KEY); } catch {} }
      renderGate();
    }
  } catch {}
}

function setAccess(access, message) {
  state.access = access;
  state.passVerified = true;
  state.deferGate = false;
  setStatus($("gateStatus"), message, "ok");
  renderGate();
  setStatus($("scrubStatus"), message, "ok");
}

function denied(message) {
  state.access = null;
  state.passVerified = false;
  setStatus($("gateStatus"), message, "err");
  renderGate();
}

async function checkAccess(body, busyEl) {
  if (busyEl) busyEl.disabled = true;
  setStatus($("gateStatus"), "Checking on Base...");
  try {
    const { status, data } = await api("/api/access", body);
    if (status !== 200) { denied("Locked. " + (data.error || data.reason || "Could not verify that pass.")); return false; }
    if (data.authorized && data.method === "youcog_holder") {
      setAccess({ walletAddress: data.walletAddress, method: data.method }, "Unlocked with the YOUCOG community token pass. " + data.walletAddress + " holds " + data.balanceFormatted + " YOUCOG.");
      return true;
    }
    if (data.authorized && data.method === "usdc_payment") {
      setAccess({ txHash: data.txHash, method: data.method }, "Unlocked with a verified " + data.paid + " USDC donation on Base. Thank you for supporting the Base privacy ecosystem.");
      return true;
    }
    denied("Locked. " + (data.reason || "No valid access pass found.") + (state.trialUsed ? "" : " Your free first scrub is still ready."));
    return false;
  } catch {
    denied("Network error while checking Base. Please try again.");
    return false;
  } finally {
    if (busyEl) busyEl.disabled = false;
  }
}

$("checkAddress").addEventListener("click", () => {
  const a = $("manualAddress").value.trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(a)) return denied("Enter a valid Base address (0x followed by 40 hex characters).");
  checkAccess({ walletAddress: a }, $("checkAddress"));
});
$("verifyTx").addEventListener("click", () => {
  const h = $("txHashInput").value.trim();
  if (!/^0x[0-9a-fA-F]{64}$/.test(h)) return denied("Enter a valid transaction hash (0x followed by 64 hex characters).");
  checkAccess({ txHash: h }, $("verifyTx"));
});

async function ensureBase(eth) {
  const chain = await eth.request({ method: "eth_chainId" });
  if (chain === BASE_CHAIN_HEX) return;
  try {
    await eth.request({ method: "wallet_switchEthereumChain", params: [{ chainId: BASE_CHAIN_HEX }] });
  } catch (e) {
    if (e && e.code === 4902) {
      await eth.request({ method: "wallet_addEthereumChain", params: [{ chainId: BASE_CHAIN_HEX, chainName: "Base", nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 }, rpcUrls: ["https://mainnet.base.org"], blockExplorerUrls: ["https://basescan.org"] }] });
    } else throw new Error("Please switch your wallet to the Base network.");
  }
}

$("connectWallet").addEventListener("click", async () => {
  const eth = window.ethereum;
  if (!eth) {
    setStatus($("gateStatus"), "No wallet found in this browser. Open GhostScrub inside your wallet's browser, or paste your Base address below to check it.", "locked");
    $("manualAddress").focus();
    return;
  }
  try {
    const accounts = await eth.request({ method: "eth_requestAccounts" });
    const addr = accounts && accounts[0];
    if (!addr) return denied("No account was shared by the wallet.");
    $("manualAddress").value = addr;
    await checkAccess({ walletAddress: addr }, $("connectWallet"));
  } catch (e) {
    denied(e && e.code === 4001 ? "Wallet connection was cancelled." : "Could not connect the wallet.");
  }
});

async function waitForReceipt(eth, hash) {
  for (let i = 0; i < 60; i++) {
    const r = await eth.request({ method: "eth_getTransactionReceipt", params: [hash] });
    if (r) return r;
    await new Promise((res) => setTimeout(res, 2000));
  }
  return null;
}

function mountSupport(container, variant) {
  if (container.dataset.mounted) return;
  const tpl = $("supportTemplate");
  container.appendChild(tpl.content.cloneNode(true));
  container.dataset.mounted = "1";
  container.querySelectorAll(".pay-addr").forEach((el) => { el.textContent = PAY_TO; });
  if (variant === "gate") {
    container.querySelector("[data-kicker]").textContent = "Keep scrubbing with GhostScrub";
    container.querySelector("[data-title]").textContent = "Your free first scrub has been used";
  } else {
    container.querySelector("[data-kicker]").textContent = "Your free first scrub is complete";
    container.querySelector("[data-title]").textContent = "Enjoyed GhostScrub? Help it grow on Base";
  }
}
function mountAllSupport() {
  mountSupport($("postScrubSupport"), "post");
  mountSupport($("gateSupport"), "gate");
  document.querySelectorAll(".pay-addr").forEach((el) => { el.textContent = PAY_TO; });
}

async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch {}
  try {
    const ta = document.createElement("textarea");
    ta.value = text; ta.setAttribute("readonly", ""); ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    const ok = document.execCommand && document.execCommand("copy");
    ta.remove();
    return !!ok;
  } catch { return false; }
}

document.addEventListener("click", async (e) => {
  const copyBtn = e.target.closest && e.target.closest(".copy-addr-btn");
  if (copyBtn) {
    const ok = await copyText(PAY_TO);
    copyBtn.textContent = ok ? "Copied" : "Copy Base Address";
    toast(ok ? "Base address copied" : "Press and hold the address to copy it");
    setTimeout(() => { copyBtn.textContent = "Copy Base Address"; }, 1800);
    return;
  }
  const donateBtn = e.target.closest && e.target.closest(".donate-btn");
  if (donateBtn) {
    const statusEl = donateBtn.closest(".support-block").querySelector(".donate-status");
    const eth = window.ethereum;
    if (!eth) {
      setStatus(statusEl, "No wallet found in this browser. Tap Copy Base Address and send 1.00 USDC on Base from your wallet app.", "locked");
      return;
    }
    donateBtn.disabled = true;
    try {
      const accounts = await eth.request({ method: "eth_requestAccounts" });
      const from = accounts && accounts[0];
      await ensureBase(eth);
      setStatus(statusEl, "Confirm the voluntary 1.00 USDC donation in your wallet...");
      const hash = await eth.request({
        method: "eth_sendTransaction",
        params: [{ from, to: USDC_BASE, data: usdcTransferCalldata(), value: "0x0" }],
      });
      $("txHashInput").value = hash;
      setStatus(statusEl, "Thank you! Donation sent. Waiting for Base confirmation...");
      await waitForReceipt(eth, hash);
      const ok = await checkAccess({ txHash: hash }, null);
      setStatus(statusEl, ok ? "Thank you for supporting the Base privacy ecosystem. Your donation is verified, so more scrubs are unlocked." : "Donation sent. If it does not verify yet, paste the transaction hash under Verify in a moment.", ok ? "ok" : "locked");
    } catch (err) {
      setStatus(statusEl, err && err.code === 4001 ? "Donation was cancelled in the wallet." : "Donation could not be sent: " + ((err && err.message) || "unknown error"), "err");
    } finally {
      donateBtn.disabled = false;
    }
  }
});

$("scrubBtn").addEventListener("click", async () => {
  const status = $("scrubStatus");
  if (!state.bytes) return setStatus(status, "Choose a photo or tap Use Sample Leaky Photo first.", "err");
  const btn = $("scrubBtn");
  btn.disabled = true;
  setStatus(status, "Checking your scrub pass...");
  try {
    const body = {};
    if (state.access && state.access.walletAddress) body.walletAddress = state.access.walletAddress;
    if (state.access && state.access.txHash) body.txHash = state.access.txHash;
    const { status: s, data } = await api("/api/scrub-pass", body);
    if (s === 403) {
      if (data.trialUsed) markTrialUsed();
      state.deferGate = false;
      $("resultCard").hidden = true;
      renderGate();
      $("gateCard").hidden = false;
      $("gateSupport").hidden = false;
      setStatus(status, "Scrub locked. Your free first scrub has been used. See the options below to keep scrubbing.", "err");
      $("gateCard").scrollIntoView({ behavior: "smooth", block: "center" });
      return;
    }
    if (s !== 200 || !data.authorized) return setStatus(status, data.error || "Could not start the scrub right now.", "err");

    const freeTrial = data.mode === "free-trial";
    if (freeTrial) markTrialUsed();
    setStatus(status, "Scrubbing metadata on your device...");

    const before = state.report || await inspectImage(state.bytes);
    let cleaned;
    let outFormat = state.format;
    const orientation = before.orientation || 1;
    const deep = $("deepClean").checked;
    const bake = (orientation >= 2 && orientation <= 8) || deep;
    let bakedOrientation = false;
    if (bake) {
      const encoded = await reencodeUpright(state.bytes, state.format, orientation, state.bytes.length);
      cleaned = encoded.bytes;
      outFormat = encoded.format;
      bakedOrientation = orientation >= 2 && orientation <= 8;
    } else {
      cleaned = scrubImage(state.bytes).bytes;
    }
    const after = await inspectImage(cleaned);
    const filename = stealthFilename(extensionFor(outFormat));
    if (state.cleanUrl) URL.revokeObjectURL(state.cleanUrl);
    const blob = new Blob([cleaned], { type: mimeFor(outFormat) });
    state.cleanUrl = URL.createObjectURL(blob);
    $("downloadBtn").href = state.cleanUrl;
    $("downloadBtn").setAttribute("download", filename);
    $("beforeCount").textContent = String(before.leakCount);
    $("afterCount").textContent = String(after.leakCount);
    $("compareLine").textContent = before.leakCount + " leaks -> " + after.leakCount + " leaks remaining";
    $("compareLine").className = "leak-count " + (after.leakCount === 0 ? "clean" : "dirty");
    const saved = state.bytes.length - cleaned.length;
    $("sizeLine").textContent = saved > 0
      ? "File size saved: " + formatBytes(saved) + " (" + formatBytes(state.bytes.length) + " -> " + formatBytes(cleaned.length) + ")"
      : "File size: " + formatBytes(state.bytes.length) + " -> " + formatBytes(cleaned.length);
    $("resultName").textContent = "Saved as " + filename + (deep ? " · Deep Pixel Clean" : bakedOrientation ? " · orientation baked upright" : " · lossless metadata strip");
    const note = $("orientNote");
    if (note) {
      note.hidden = !bakedOrientation;
      note.textContent = bakedOrientation ? "Orientation baked upright before stripping EXIF" : "";
    }
    if (state.cleanPreviewUrl) URL.revokeObjectURL(state.cleanPreviewUrl);
    state.cleanPreviewUrl = URL.createObjectURL(blob);
    const cleanPreview = $("cleanPreview");
    if (cleanPreview) {
      cleanPreview.src = state.cleanPreviewUrl;
      cleanPreview.hidden = false;
    }
    $("resultCard").hidden = false;
    setStatus(status, after.leakCount === 0 ? "Done. Verified 0 leaks remaining. The clean photo was made in your browser." : "Scrub finished, but " + after.leakCount + " metadata items remain.", after.leakCount === 0 ? "ok" : "err");

    if (freeTrial) {
      $("postScrubSupport").hidden = false;
      state.deferGate = true;
      renderGate();
    } else {
      $("postScrubSupport").hidden = true;
    }
    $("resultCard").scrollIntoView({ behavior: "smooth", block: "nearest" });
  } catch (err) {
    setStatus(status, err.message || "Something went wrong while scrubbing.", "err");
  } finally {
    btn.disabled = false;
  }
});

mountAllSupport();
refreshTrialStatus();
