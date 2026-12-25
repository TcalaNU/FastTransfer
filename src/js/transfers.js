// Active transfer cards renderer with rAF coalescing and cached child element refs

import {
  escapeHtml,
  extractErrorMessage,
  formatBytes,
  formatEta,
  formatSpeed,
  isFinishedStatus,
  isSendDirection,
  normalizeStatus,
  normalizedDirection,
  transferKey,
} from "./format.js";
import { addBoundedTombstone, dom, MAX_TRANSFER_HISTORY, safeInvoke, state } from "./state.js";

const cardRefsCache = new WeakMap();

export function showToast(message, type = "info", durationMs = 4200) {
  const styles = {
    success: {
      border: "border-emerald-500/35",
      iconBg: "bg-emerald-500/15 text-emerald-400",
      icon: `<svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>`,
    },
    error: {
      border: "border-rose-500/40",
      iconBg: "bg-rose-500/15 text-rose-400",
      icon: `<svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>`,
    },
    warning: {
      border: "border-amber-500/35",
      iconBg: "bg-amber-500/15 text-amber-400",
      icon: `<svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`,
    },
    info: {
      border: "border-indigo-500/35",
      iconBg: "bg-indigo-500/15 text-indigo-400",
      icon: `<svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>`,
    },
  };

  const cfg = styles[type] || styles.info;
  const toastEl = document.createElement("div");
  toastEl.className = `toast-enter pointer-events-auto flex items-start gap-2.5 p-3 rounded-xl bg-slate-900/95 backdrop-blur-md border ${cfg.border} shadow-xl shadow-black/40 text-xs text-slate-100`;
  toastEl.innerHTML = `
    <span class="w-6 h-6 rounded-lg ${cfg.iconBg} flex items-center justify-center shrink-0 mt-0.5">${cfg.icon}</span>
    <p class="flex-1 leading-relaxed break-words text-slate-200">${escapeHtml(message)}</p>
    <button type="button" class="text-slate-500 hover:text-slate-300 p-0.5 rounded transition-colors shrink-0" aria-label="Tutup notifikasi">
      <svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
    </button>
  `;

  const remove = () => {
    toastEl.style.opacity = "0";
    toastEl.style.transform = "translateY(6px)";
    toastEl.style.transition = "opacity 160ms ease, transform 160ms ease";
    window.setTimeout(() => toastEl.remove(), 170);
  };

  toastEl.querySelector("button")?.addEventListener("click", remove);
  dom.toastContainer.appendChild(toastEl);

  while (dom.toastContainer.children.length > 5) {
    dom.toastContainer.firstElementChild?.remove();
  }

  window.setTimeout(remove, durationMs);
}

function pruneFinishedHistory() {
  const finishedKeys = [];
  for (const [key, item] of state.transfers.entries()) {
    if (isFinishedStatus(normalizeStatus(item.status))) {
      finishedKeys.push(key);
    }
  }
  while (finishedKeys.length > MAX_TRANSFER_HISTORY) {
    const oldest = finishedKeys.shift();
    if (oldest) state.transfers.delete(oldest);
  }
}

export function scheduleRenderTransfers() {
  if (state.transferRenderRaf !== null) return;
  state.transferRenderRaf = window.requestAnimationFrame(() => {
    state.transferRenderRaf = null;
    renderTransfersNow();
  });
}

export function upsertTransfer(payload, { immediate = false } = {}) {
  if (!payload || !payload.session_id) return;
  const sid = payload.session_id;
  const dir = normalizedDirection(payload.direction);
  const key = transferKey(sid, dir);
  if (state.dismissedTransferKeys.has(key)) {
    return;
  }

  const prev = state.transfers.get(key) || {};
  const prevStatus = prev.status ? normalizeStatus(prev.status) : null;
  const nextStatus = normalizeStatus(payload.status ?? prev.status ?? "pending");

  if (prevStatus === "completed" && nextStatus !== "completed") {
    return;
  }
  if (
    (prevStatus === "cancelled" || state.cancelledTransferKeys.has(key)) &&
    nextStatus !== "cancelled"
  ) {
    return;
  }
  if (prevStatus && isFinishedStatus(prevStatus) && !isFinishedStatus(nextStatus)) {
    return;
  }
  if (nextStatus === "cancelled") {
    addBoundedTombstone(state.cancelledTransferKeys, key);
  }

  const totalFiles =
    payload.total_files !== undefined ? Number(payload.total_files) || 0 : prev.total_files || 0;
  const rawFileIndex =
    payload.file_index !== undefined ? Number(payload.file_index) : prev.file_index ?? 0;

  const next = {
    ...prev,
    ...payload,
    session_id: sid,
    direction: dir,
    _key: key,
    status: nextStatus,
    paused_by:
      nextStatus === "paused"
        ? payload.paused_by !== undefined
          ? payload.paused_by
          : prev.paused_by ?? null
        : null,
    total_files: totalFiles,
    file_index: Number.isFinite(rawFileIndex) ? rawFileIndex : 0,
    error_message:
      nextStatus === "error" || (nextStatus === "cancelled" && payload.error_message)
        ? payload.error_message || payload.message || prev.error_message || ""
        : null,
  };

  state.transfers.set(key, next);
  pruneFinishedHistory();
  if (immediate || isFinishedStatus(nextStatus)) {
    renderTransfersNow();
  } else {
    scheduleRenderTransfers();
  }
}

function getTransferDisplayFields(t) {
  const sending = isSendDirection(t.direction);
  const status = normalizeStatus(t.status);
  const totalFiles = Number(t.total_files) || 0;

  let displayFileNum = 0;
  if (totalFiles > 0) {
    if (status === "completed") {
      displayFileNum = totalFiles;
    } else {
      const idx = Number(t.file_index) || 0;
      displayFileNum = Math.min(totalFiles, Math.max(1, idx + 1));
    }
  }

  let percent = Number(t.percent);
  if (!Number.isFinite(percent)) {
    const total = Number(t.total_bytes) || 0;
    const done = Number(t.bytes_transferred) || 0;
    percent = total > 0 ? (done / total) * 100 : 0;
  }
  if (status === "completed") percent = 100;
  percent = Math.max(0, Math.min(100, percent));

  const bytesDone =
    status === "completed" && t.total_bytes ? t.total_bytes : t.bytes_transferred || 0;
  const bytesText = `${formatBytes(bytesDone)} / ${formatBytes(t.total_bytes || 0)}`;
  const speedText =
    status === "transferring"
      ? formatSpeed(t.speed_mbps)
      : status === "completed"
      ? "Selesai"
      : "0.0 MB/s";
  const etaText = status === "transferring" ? formatEta(t.eta_secs, t.speed_mbps) : "—";
  const fileProgressText = totalFiles > 0 ? `${displayFileNum} / ${totalFiles} file` : "—";
  const currentFile =
    t.current_file ||
    (status === "completed"
      ? t.save_dir
        ? `Disimpan di ${t.save_dir}`
        : "Semua file selesai ditransfer"
      : status === "pending"
      ? "Menunggu konfirmasi..."
      : "Memproses...");

  return {
    sending,
    status,
    pausedBy: t.paused_by || null,
    percent,
    percentText: `${percent.toFixed(1)}%`,
    bytesText,
    speedText,
    etaText,
    fileProgressText,
    currentFile,
    peerName: t.peer_name || "Perangkat LAN",
    errorMessage: t.error_message || "",
    saveDir: t.save_dir || "",
  };
}

function getStatusBadgeConfig(status, pausedBy) {
  switch (status) {
    case "transferring":
      return {
        label: "Transferring",
        pillClass: "bg-indigo-500/15 text-indigo-300 border-indigo-500/30",
        dotClass: "bg-indigo-400",
        barClass: "bg-gradient-to-r from-indigo-500 to-indigo-400",
      };
    case "paused":
      return {
        label: pausedBy === "remote" ? "Dijeda Peer" : "Paused",
        pillClass: "bg-yellow-500/15 text-yellow-300 border-yellow-500/30",
        dotClass: "bg-yellow-400",
        barClass: "bg-yellow-500/80",
      };
    case "reconnecting":
      return {
        label: "Reconnecting",
        pillClass: "bg-amber-500/20 text-amber-300 border-amber-400/45 status-reconnecting-pulse",
        dotClass: "bg-amber-400 animate-ping",
        barClass: "bg-amber-500",
      };
    case "completed":
      return {
        label: "Completed",
        pillClass: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
        dotClass: "bg-emerald-400",
        barClass: "bg-emerald-500",
      };
    case "cancelled":
      return {
        label: "Cancelled",
        pillClass: "bg-slate-700/60 text-slate-300 border-slate-600/60",
        dotClass: "bg-slate-400",
        barClass: "bg-slate-600",
      };
    case "error":
      return {
        label: "Error",
        pillClass: "bg-rose-500/15 text-rose-300 border-rose-500/35",
        dotClass: "bg-rose-400",
        barClass: "bg-rose-500",
      };
    default:
      return {
        label: "Pending",
        pillClass: "bg-slate-800 text-slate-300 border-slate-700",
        dotClass: "bg-slate-400",
        barClass: "bg-indigo-500/60",
      };
  }
}

function buildTransferCardHtml(t) {
  const f = getTransferDisplayFields(t);
  const cfg = getStatusBadgeConfig(f.status, f.pausedBy);
  const sid = escapeHtml(t.session_id);
  const dir = escapeHtml(normalizedDirection(t.direction));
  const key = escapeHtml(t._key || transferKey(t.session_id, t.direction));
  const busy = state.busyTransferActions.has(t._key || transferKey(t.session_id, t.direction));
  const finished = isFinishedStatus(f.status);
  const isMobile = String(t.session_id || "").startsWith("mob-");

  const dirBadge = f.sending
    ? `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[10px] font-semibold bg-indigo-500/15 text-indigo-300 border border-indigo-500/25">
         <svg class="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="7" y1="17" x2="17" y2="7"/><polyline points="7 7 17 7 17 17"/></svg>
         Mengirim
       </span>`
    : `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[10px] font-semibold bg-emerald-500/15 text-emerald-300 border border-emerald-500/25">
         <svg class="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="17" y1="7" x2="7" y2="17"/><polyline points="17 17 7 17 7 7"/></svg>
         Menerima
       </span>`;

  const actionButtons = [];
  if (!isMobile && f.status === "transferring") {
    actionButtons.push(`
      <button type="button" data-transfer-action="pause" data-session-id="${sid}" data-direction="${dir}" data-transfer-key="${key}" ${busy ? "disabled" : ""}
        class="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11px] font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700/80 transition-colors disabled:opacity-50"
        title="Jeda transfer" aria-label="Jeda transfer">
        <svg class="w-3 h-3" viewBox="0 0 24 24" fill="currentColor"><rect x="6" y="4" width="4" height="16" rx="1"/><rect x="14" y="4" width="4" height="16" rx="1"/></svg>
        <span>Pause</span>
      </button>
    `);
  }
  const canResume =
    !isMobile &&
    ((f.status === "paused" && f.pausedBy !== "remote") ||
      (f.status === "reconnecting" && f.sending));
  if (canResume) {
    actionButtons.push(`
      <button type="button" data-transfer-action="resume" data-session-id="${sid}" data-direction="${dir}" data-transfer-key="${key}" ${busy ? "disabled" : ""}
        class="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11px] font-medium bg-indigo-600/90 hover:bg-indigo-500 text-white transition-colors disabled:opacity-50"
        title="${f.status === "reconnecting" ? "Coba sambungkan ulang sekarang" : "Lanjutkan transfer"}" aria-label="Lanjutkan transfer">
        <svg class="w-3 h-3" viewBox="0 0 24 24" fill="currentColor"><polygon points="6 4 20 12 6 20 6 4"/></svg>
        <span>Resume</span>
      </button>
    `);
  }
  if (!finished) {
    actionButtons.push(`
      <button type="button" data-transfer-action="cancel" data-session-id="${sid}" data-direction="${dir}" data-transfer-key="${key}" ${busy ? "disabled" : ""}
        class="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11px] font-medium bg-slate-800 hover:bg-rose-500/20 hover:text-rose-300 hover:border-rose-500/40 text-slate-300 border border-slate-700/80 transition-colors disabled:opacity-50"
        title="Batalkan transfer" aria-label="Batalkan transfer">
        <svg class="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
        <span>${isMobile ? "Batal" : "Cancel"}</span>
      </button>
    `);
  } else {
    actionButtons.push(`
      <button type="button" data-transfer-action="dismiss" data-session-id="${sid}" data-direction="${dir}" data-transfer-key="${key}"
        class="inline-flex items-center gap-1 px-2 py-1 rounded-lg text-[11px] font-medium text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition-colors"
        title="${isMobile ? "Tutup" : "Hapus dari daftar"}" aria-label="${isMobile ? "Tutup" : "Hapus dari daftar"}">
        <svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
        ${isMobile ? "<span>Tutup</span>" : ""}
      </button>
    `);
  }

  const reconnectHint =
    f.status === "reconnecting"
      ? `<p class="text-[11px] text-amber-300/90 mt-1 flex items-center gap-1.5">
           <svg class="w-3.5 h-3.5 animate-spin shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg>
           <span>Koneksi terputus sementara — ${f.sending ? "mencoba menyambung ulang otomatis..." : "menunggu pengirim menyambung ulang..."}</span>
         </p>`
      : "";

  const showSaveDir = f.status === "completed" && f.saveDir && !f.sending;
  const saveDirLine = `<p data-field="save-dir" class="${showSaveDir ? "" : "hidden "}text-[11px] text-emerald-300/85 mt-1 font-mono truncate select-text" title="${escapeHtml(f.saveDir)}">${showSaveDir ? `Tersimpan di: ${escapeHtml(f.saveDir)}` : ""}</p>`;

  const showErrorLine = Boolean(f.errorMessage) && (f.status === "error" || f.status === "cancelled");
  const errorColorClass = f.status === "cancelled" ? "text-amber-300" : "text-rose-300";
  const errorLine = `<p data-field="error" class="${showErrorLine ? "" : "hidden "}text-[11px] ${errorColorClass} mt-1 break-words select-text" title="${escapeHtml(f.errorMessage)}">${showErrorLine ? escapeHtml(f.errorMessage) : ""}</p>`;

  return `
    <article
      data-transfer-card="${key}"
      data-status="${escapeHtml(f.status)}"
      data-paused-by="${escapeHtml(f.pausedBy || "")}"
      data-busy="${busy ? "1" : "0"}"
      data-mobile="${isMobile ? "1" : "0"}"
      class="p-3 rounded-xl bg-slate-900/90 border border-slate-800/90 hover:border-slate-700/80 transition-colors"
    >
      <div class="flex items-center justify-between gap-3">
        <div class="flex items-center gap-2 min-w-0">
          ${dirBadge}
          <span data-field="peer" class="text-xs font-semibold text-slate-100 truncate">${escapeHtml(f.peerName)}</span>
          <span class="text-slate-600">&bull;</span>
          <span data-field="file" class="text-xs text-slate-400 truncate font-mono" title="${escapeHtml(f.currentFile)}">${escapeHtml(f.currentFile)}</span>
        </div>

        <div class="flex items-center gap-2 shrink-0">
          <span data-field="file-count" class="text-[11px] font-mono text-slate-400 tabular-nums">${escapeHtml(f.fileProgressText)}</span>
          <span class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[10px] font-semibold border ${cfg.pillClass}">
            <span class="w-1.5 h-1.5 rounded-full ${cfg.dotClass}"></span>
            <span>${cfg.label}</span>
          </span>
          <div class="flex items-center gap-1 ml-1">
            ${actionButtons.join("")}
          </div>
        </div>
      </div>

      <div class="mt-2.5 flex items-center gap-3">
        <div class="flex-1 h-2 rounded-full bg-slate-800 overflow-hidden">
          <div
            data-field="bar"
            class="progress-fill h-full rounded-full ${cfg.barClass}"
            style="width: ${f.percent.toFixed(1)}%"
          ></div>
        </div>
        <span data-field="percent" class="text-xs font-mono font-semibold text-slate-200 tabular-nums w-12 text-right">${escapeHtml(f.percentText)}</span>
      </div>

      <div class="mt-1.5 flex items-center justify-between gap-2 text-[11px] font-mono text-slate-400 tabular-nums">
        <span data-field="bytes">${escapeHtml(f.bytesText)}</span>
        <div class="flex items-center gap-3">
          <span>Kecepatan: <strong data-field="speed" class="font-medium text-slate-200">${escapeHtml(f.speedText)}</strong></span>
          <span>ETA: <strong data-field="eta" class="font-medium text-slate-200">${escapeHtml(f.etaText)}</strong></span>
        </div>
      </div>

      ${reconnectHint}
      ${saveDirLine}
      ${errorLine}
    </article>
  `;
}

function getCardRefs(cardEl) {
  let refs = cardRefsCache.get(cardEl);
  if (!refs) {
    refs = {
      peer: cardEl.querySelector('[data-field="peer"]'),
      file: cardEl.querySelector('[data-field="file"]'),
      fileCount: cardEl.querySelector('[data-field="file-count"]'),
      bar: cardEl.querySelector('[data-field="bar"]'),
      percent: cardEl.querySelector('[data-field="percent"]'),
      bytes: cardEl.querySelector('[data-field="bytes"]'),
      speed: cardEl.querySelector('[data-field="speed"]'),
      eta: cardEl.querySelector('[data-field="eta"]'),
      saveDir: cardEl.querySelector('[data-field="save-dir"]'),
      error: cardEl.querySelector('[data-field="error"]'),
    };
    cardRefsCache.set(cardEl, refs);
  }
  return refs;
}

function updateTransferCardInPlace(cardEl, t) {
  const f = getTransferDisplayFields(t);
  const refs = getCardRefs(cardEl);

  if (refs.peer) refs.peer.textContent = f.peerName;
  if (refs.file) {
    refs.file.textContent = f.currentFile;
    refs.file.title = f.currentFile;
  }
  if (refs.fileCount) refs.fileCount.textContent = f.fileProgressText;
  if (refs.bar) refs.bar.style.width = `${f.percent.toFixed(1)}%`;
  if (refs.percent) refs.percent.textContent = f.percentText;
  if (refs.bytes) refs.bytes.textContent = f.bytesText;
  if (refs.speed) refs.speed.textContent = f.speedText;
  if (refs.eta) refs.eta.textContent = f.etaText;

  if (refs.saveDir) {
    if (f.status === "completed" && f.saveDir && !f.sending) {
      refs.saveDir.textContent = `Tersimpan di: ${f.saveDir}`;
      refs.saveDir.title = f.saveDir;
      refs.saveDir.classList.remove("hidden");
    } else {
      refs.saveDir.classList.add("hidden");
    }
  }
  if (refs.error) {
    if (f.errorMessage && (f.status === "error" || f.status === "cancelled")) {
      refs.error.textContent = f.errorMessage;
      refs.error.title = f.errorMessage;
      refs.error.classList.remove("hidden");
    } else {
      refs.error.classList.add("hidden");
    }
  }
}

export function renderTransfersNow() {
  if (state.transferRenderRaf !== null) {
    window.cancelAnimationFrame(state.transferRenderRaf);
    state.transferRenderRaf = null;
  }

  const sessions = Array.from(state.transfers.values()).reverse();
  const total = sessions.length;

  dom.transferPanel.classList.toggle("hidden", total === 0);
  if (total === 0) {
    dom.transferList.innerHTML = "";
    return;
  }

  const activeCount = sessions.filter((s) => !isFinishedStatus(normalizeStatus(s.status))).length;
  const finishedCount = total - activeCount;

  dom.transferActiveCount.textContent =
    activeCount > 0 ? `${activeCount} aktif` : `${total} selesai`;
  dom.btnClearFinished.classList.toggle("hidden", finishedCount === 0);

  const existingMap = new Map();
  for (const child of Array.from(dom.transferList.children)) {
    const key = child.getAttribute("data-transfer-card");
    if (key) existingMap.set(key, child);
  }

  const validKeys = new Set(
    sessions.map((s) => s._key || transferKey(s.session_id, s.direction))
  );
  for (const [key, el] of existingMap.entries()) {
    if (!validKeys.has(key)) {
      el.remove();
      existingMap.delete(key);
    }
  }

  sessions.forEach((session, idx) => {
    const key = session._key || transferKey(session.session_id, session.direction);
    const status = normalizeStatus(session.status);
    const pausedBy = session.paused_by || "";
    const busyFlag = state.busyTransferActions.has(key) ? "1" : "0";
    let cardEl = existingMap.get(key);

    if (
      cardEl &&
      cardEl.getAttribute("data-status") === status &&
      cardEl.getAttribute("data-paused-by") === pausedBy &&
      cardEl.getAttribute("data-busy") === busyFlag
    ) {
      updateTransferCardInPlace(cardEl, session);
    } else {
      const wrapper = document.createElement("div");
      wrapper.innerHTML = buildTransferCardHtml(session).trim();
      const newCard = wrapper.firstElementChild;
      if (cardEl) {
        cardEl.replaceWith(newCard);
      } else {
        const refNode = dom.transferList.children[idx] || null;
        dom.transferList.insertBefore(newCard, refNode);
      }
      cardEl = newCard;
    }

    const currentAtIndex = dom.transferList.children[idx];
    if (currentAtIndex !== cardEl) {
      dom.transferList.insertBefore(cardEl, currentAtIndex || null);
    }
  });
}

export async function handleTransferAction(action, sessionId, direction, key) {
  if (!sessionId) return;
  const resolvedKey = key || transferKey(sessionId, direction);

  if (action === "dismiss") {
    addBoundedTombstone(state.dismissedTransferKeys, resolvedKey);
    state.transfers.delete(resolvedKey);
    renderTransfersNow();
    return;
  }

  if (state.busyTransferActions.has(resolvedKey)) return;

  const commandMap = {
    pause: "pause_transfer",
    resume: "resume_transfer",
    cancel: "cancel_transfer",
  };
  const cmd = commandMap[action];
  if (!cmd) return;

  state.busyTransferActions.add(resolvedKey);
  renderTransfersNow();

  try {
    await safeInvoke(cmd, { sessionId, direction: normalizedDirection(direction) });
    if (action === "cancel") {
      addBoundedTombstone(state.cancelledTransferKeys, resolvedKey);
      const existing = state.transfers.get(resolvedKey);
      if (existing && !isFinishedStatus(existing.status)) {
        upsertTransfer(
          { ...existing, status: "cancelled", speed_mbps: 0, eta_secs: null },
          { immediate: true }
        );
      }
      showToast("Transfer dibatalkan", "info");
    }
  } catch (err) {
    showToast(`Gagal menjalankan ${action}: ${extractErrorMessage(err)}`, "error");
  } finally {
    state.busyTransferActions.delete(resolvedKey);
    renderTransfersNow();
  }
}
