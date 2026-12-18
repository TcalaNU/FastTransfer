// UI views: mode tabs, local device info, queue, peers, incoming request list & modal with focus trap

import {
  escapeHtml,
  extractErrorMessage,
  formatBytes,
  getBaseName,
  normalizePathKey,
  transferKey,
} from "./format.js";
import { dom, MAX_OFFER_PREVIEW_ITEMS, safeInvoke, state } from "./state.js";
import { showToast, upsertTransfer } from "./transfers.js";

function looksLikeFolder(filePath) {
  if (state.knownFolderPaths.has(normalizePathKey(filePath))) return true;
  return /[\\/]$/.test(String(filePath));
}

export function setMode(nextMode) {
  state.mode = nextMode === "receive" ? "receive" : "send";
  const isSend = state.mode === "send";

  dom.viewSend.classList.toggle("hidden", !isSend);
  dom.viewReceive.classList.toggle("hidden", isSend);

  const activeClasses = ["bg-indigo-600", "text-white", "shadow-sm", "shadow-indigo-500/25"];
  const inactiveClasses = ["text-slate-400", "hover:text-slate-200"];

  if (isSend) {
    dom.tabSend.classList.add(...activeClasses);
    dom.tabSend.classList.remove(...inactiveClasses);
    dom.tabSend.setAttribute("aria-pressed", "true");

    dom.tabReceive.classList.remove(...activeClasses);
    dom.tabReceive.classList.add(...inactiveClasses);
    dom.tabReceive.setAttribute("aria-pressed", "false");
  } else {
    dom.tabReceive.classList.add(...activeClasses);
    dom.tabReceive.classList.remove(...inactiveClasses);
    dom.tabReceive.setAttribute("aria-pressed", "true");

    dom.tabSend.classList.remove(...activeClasses);
    dom.tabSend.classList.add(...inactiveClasses);
    dom.tabSend.setAttribute("aria-pressed", "false");
  }

  renderIncomingModal();
}

export function renderLocalInfo() {
  const { name, ip, port, receive_dir, auto_accept } = state.localInfo;

  dom.headerDeviceName.textContent = name || "Perangkat Lokal";
  dom.headerDeviceAddr.textContent = ip && port ? `${ip}:${port}` : ip || "Offline";

  dom.receiveDeviceName.textContent = name || "—";
  dom.receiveDeviceIp.textContent = ip || "—";
  dom.receiveDevicePort.textContent = port ? String(port) : "—";

  dom.receiveDirPath.textContent = receive_dir || "Belum diatur";
  dom.receiveDirPath.title = receive_dir || "";

  const enabled = Boolean(auto_accept);
  dom.toggleAutoAccept.setAttribute("aria-checked", String(enabled));
  dom.toggleAutoAccept.classList.toggle("bg-indigo-600", enabled);
  dom.toggleAutoAccept.classList.toggle("bg-slate-700", !enabled);
  dom.toggleAutoAcceptThumb.classList.toggle("translate-x-5", enabled);
  dom.toggleAutoAcceptThumb.classList.toggle("translate-x-0", !enabled);

  dom.toggleAutoAcceptLabel.textContent = enabled ? "Aktif" : "Nonaktif";
  dom.toggleAutoAcceptLabel.className = enabled
    ? "text-[10px] font-medium px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/25"
    : "text-[10px] font-medium px-1.5 py-0.5 rounded bg-slate-800 text-slate-400";
}

export function updateDiscoveryStatusUI(status) {
  if (!status || !dom.receiveListenerStatus) return;
  if (status.udp_degraded && !status.mdns_active) {
    dom.receiveListenerStatus.className =
      "inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium bg-rose-500/15 text-rose-300 border border-rose-500/35";
    dom.receiveListenerStatus.innerHTML = `<span class="w-1.5 h-1.5 rounded-full bg-rose-400"></span>Discovery Gagal`;
  } else if (status.udp_degraded) {
    dom.receiveListenerStatus.className =
      "inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium bg-amber-500/15 text-amber-300 border border-amber-500/35";
    dom.receiveListenerStatus.innerHTML = `<span class="w-1.5 h-1.5 rounded-full bg-amber-400"></span>Mode Terbatas (mDNS)`;
  } else {
    dom.receiveListenerStatus.className =
      "inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium bg-emerald-500/15 text-emerald-300 border border-emerald-500/25";
    dom.receiveListenerStatus.innerHTML = `<span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span>Listener Aktif`;
  }
}

export function addPathsToQueue(paths, { markAsFolder = false } = {}) {
  if (!Array.isArray(paths) || paths.length === 0) return 0;

  const existingKeys = new Set(state.queue.map(normalizePathKey));
  let added = 0;

  for (const rawPath of paths) {
    if (typeof rawPath !== "string" || !rawPath.trim()) continue;
    const key = normalizePathKey(rawPath);
    if (markAsFolder) {
      state.knownFolderPaths.add(key);
    }
    if (!existingKeys.has(key)) {
      existingKeys.add(key);
      state.queue.push(rawPath);
      added += 1;
    }
  }

  if (added > 0) {
    renderQueue();
    updateSendButton();
  }
  return added;
}

export function removeQueueItem(index) {
  if (index < 0 || index >= state.queue.length) return;
  const [removed] = state.queue.splice(index, 1);
  if (removed) {
    state.knownFolderPaths.delete(normalizePathKey(removed));
  }
  renderQueue();
  updateSendButton();
}

export function removeSpecificPathsFromQueue(sentPaths) {
  const sentKeys = new Set(sentPaths.map(normalizePathKey));
  state.queue = state.queue.filter((p) => {
    const k = normalizePathKey(p);
    if (sentKeys.has(k)) {
      state.knownFolderPaths.delete(k);
      return false;
    }
    return true;
  });
  renderQueue();
  updateSendButton();
}

export function clearQueue() {
  state.queue = [];
  state.knownFolderPaths.clear();
  renderQueue();
  updateSendButton();
}

export function renderQueue() {
  const count = state.queue.length;
  dom.queueCountBadge.textContent = `${count} item`;
  dom.btnClearQueue.classList.toggle("hidden", count === 0);
  dom.queueEmpty.classList.toggle("hidden", count > 0);
  dom.queueList.classList.toggle("hidden", count === 0);

  if (count === 0) {
    dom.queueList.innerHTML = "";
    return;
  }

  dom.queueList.innerHTML = state.queue
    .map((filePath, idx) => {
      const baseName = getBaseName(filePath);
      const isDir = looksLikeFolder(filePath);
      const iconHtml = isDir
        ? `<svg class="w-4 h-4 text-amber-400 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>`
        : `<svg class="w-4 h-4 text-indigo-400 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>`;

      return `
        <li class="group flex items-center justify-between gap-2.5 px-3 py-2 rounded-xl bg-slate-950/60 border border-slate-800/80 hover:border-slate-700/80 transition-colors">
          <div class="flex items-center gap-2.5 min-w-0">
            <div class="w-7 h-7 rounded-lg bg-slate-900 border border-slate-800 flex items-center justify-center shrink-0">
              ${iconHtml}
            </div>
            <div class="min-w-0">
              <p class="text-xs font-medium text-slate-100 truncate" title="${escapeHtml(baseName)}">${escapeHtml(baseName)}</p>
              <p class="text-[11px] font-mono text-slate-500 truncate" title="${escapeHtml(filePath)}">${escapeHtml(filePath)}</p>
            </div>
          </div>
          <button
            type="button"
            data-remove-index="${idx}"
            class="p-1.5 rounded-lg text-slate-500 hover:text-rose-400 hover:bg-rose-500/10 transition-colors shrink-0"
            title="Hapus dari antrean"
            aria-label="Hapus ${escapeHtml(baseName)}"
          >
            <svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
          </button>
        </li>
      `;
    })
    .join("");
}

export function updatePeers(peerArray) {
  const list = Array.isArray(peerArray) ? peerArray : [];
  const localId = state.localInfo.id;

  state.peers = list
    .filter((p) => p && p.id && (!localId || p.id !== localId))
    .slice()
    .sort((a, b) => {
      const nameCmp = String(a.name || "").localeCompare(String(b.name || ""), undefined, {
        sensitivity: "base",
      });
      if (nameCmp !== 0) return nameCmp;
      return String(a.ip || "").localeCompare(String(b.ip || ""));
    });

  if (state.selectedPeerId && !state.peers.some((peer) => peer.id === state.selectedPeerId)) {
    state.selectedPeerId = null;
  }

  renderPeers();
  updateSendButton();
}

export function renderPeers() {
  const count = state.peers.length;
  dom.peerCountBadge.textContent = `${count} online`;
  dom.peerEmpty.classList.toggle("hidden", count > 0);
  dom.peerList.classList.toggle("hidden", count === 0);

  if (count === 0) {
    dom.peerList.innerHTML = "";
    return;
  }

  dom.peerList.innerHTML = state.peers
    .map((peer) => {
      const isLegacy = Boolean(peer.legacy_v2);
      const selected = !isLegacy && peer.id === state.selectedPeerId;
      const cardClasses = isLegacy
        ? "bg-slate-950/40 border-amber-500/30 opacity-75 cursor-not-allowed"
        : selected
        ? "bg-indigo-600/15 border-indigo-500/80 ring-1 ring-indigo-500/40 cursor-pointer"
        : "bg-slate-950/55 border-slate-800/85 hover:border-slate-700 hover:bg-slate-900/90 cursor-pointer";

      return `
        <button
          type="button"
          data-peer-id="${escapeHtml(peer.id)}"
          ${isLegacy ? 'data-legacy-v2="1"' : ""}
          class="w-full text-left p-3 rounded-xl border transition-all duration-150 flex items-center justify-between gap-3 ${cardClasses}"
          aria-pressed="${selected}"
        >
          <div class="flex items-center gap-3 min-w-0">
            <div class="relative w-9 h-9 rounded-xl ${
              selected
                ? "bg-indigo-500/25 border-indigo-400/40 text-indigo-300"
                : "bg-slate-900 border-slate-800 text-slate-400"
            } border flex items-center justify-center shrink-0">
              <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
                <rect x="2" y="3" width="20" height="14" rx="2" ry="2"/>
                <line x1="8" y1="21" x2="16" y2="21"/>
                <line x1="12" y1="17" x2="12" y2="21"/>
              </svg>
              <span class="absolute -bottom-0.5 -right-0.5 w-2.5 h-2.5 rounded-full ${isLegacy ? "bg-amber-400" : "bg-emerald-400"} ring-2 ring-slate-900"></span>
            </div>
            <div class="min-w-0">
              <div class="flex items-center gap-1.5 min-w-0">
                <p class="text-xs font-semibold text-slate-100 truncate">${escapeHtml(peer.name || "Unknown Peer")}</p>
                ${
                  isLegacy
                    ? `<span class="shrink-0 px-1.5 py-0.5 rounded text-[10px] font-medium bg-amber-500/15 text-amber-300 border border-amber-400/30">Perlu update ke v0.3</span>`
                    : ""
                }
              </div>
              <p class="text-[11px] font-mono text-slate-400 truncate mt-0.5">${escapeHtml(peer.ip)}:${escapeHtml(peer.port)}</p>
            </div>
          </div>
          <div class="shrink-0">
            ${
              selected
                ? `<span class="w-5 h-5 rounded-full bg-indigo-500 text-white flex items-center justify-center">
                     <svg class="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>
                   </span>`
                : `<span class="w-5 h-5 rounded-full border border-slate-700 block"></span>`
            }
          </div>
        </button>
      `;
    })
    .join("");
}

export function updateSendButton() {
  const hasQueue = state.queue.length > 0;
  const selectedPeer = state.peers.find((p) => p.id === state.selectedPeerId && !p.legacy_v2);
  const canSend = hasQueue && Boolean(selectedPeer) && !state.isStartingSend;

  dom.btnSendNow.disabled = !canSend;

  if (state.isStartingSend) {
    dom.btnSendNowLabel.textContent = "Menghubungkan...";
    dom.sendSummaryHint.textContent = `Memulai transfer ke ${selectedPeer?.name || "penerima"}...`;
  } else if (hasQueue && selectedPeer) {
    dom.btnSendNowLabel.textContent = "Kirim Sekarang";
    dom.sendSummaryHint.textContent = `Siap kirim ${state.queue.length} item ke ${selectedPeer.name}`;
  } else if (hasQueue && !selectedPeer) {
    dom.btnSendNowLabel.textContent = "Kirim Sekarang";
    dom.sendSummaryHint.textContent = `${state.queue.length} item siap — pilih perangkat penerima`;
  } else if (!hasQueue && selectedPeer) {
    dom.btnSendNowLabel.textContent = "Kirim Sekarang";
    dom.sendSummaryHint.textContent = `Tujuan: ${selectedPeer.name} — tambahkan file/folder`;
  } else {
    dom.btnSendNowLabel.textContent = "Kirim Sekarang";
    dom.sendSummaryHint.textContent = "Tambahkan file dan pilih perangkat penerima";
  }
}

function renderRequestCardInner(req, { compact = false, safetyLocked = false } = {}) {
  const sessionId = req.session_id;
  const files = Array.isArray(req.files) ? req.files : [];
  const isExpanded = state.expandedRequestFiles.has(sessionId);
  const isBusy = state.busyRequests.has(sessionId) || safetyLocked;
  const fileCount = req.file_count ?? files.length;
  const previewFiles = files.slice(0, MAX_OFFER_PREVIEW_ITEMS);
  const hiddenCount = Math.max(0, files.length - previewFiles.length);

  const filesPreviewHtml = isExpanded
    ? `
      <div class="mt-2.5 max-h-36 overflow-y-auto rounded-xl bg-slate-950/80 border border-slate-800/90 divide-y divide-slate-800/70">
        ${
          previewFiles.length > 0
            ? previewFiles
                .map(
                  (f) => `
                  <div class="px-3 py-1.5 flex items-center justify-between gap-2 text-[11px]">
                    <span class="font-mono text-slate-300 truncate" title="${escapeHtml(f.relative_path)}">${escapeHtml(f.relative_path)}</span>
                    <span class="font-mono text-slate-500 shrink-0">${escapeHtml(formatBytes(f.size))}</span>
                  </div>
                `
                )
                .join("") +
              (hiddenCount > 0
                ? `<div class="px-3 py-1.5 text-[11px] text-slate-400 text-center">... dan ${hiddenCount} file lainnya</div>`
                : "")
            : `<div class="px-3 py-2 text-[11px] text-slate-500">Daftar detail file tidak tersedia.</div>`
        }
      </div>
    `
    : "";

  return `
    <div class="space-y-3">
      <div class="flex items-start justify-between gap-3">
        <div class="flex items-center gap-2.5 min-w-0">
          <div class="w-9 h-9 rounded-xl bg-indigo-500/15 border border-indigo-500/25 text-indigo-300 flex items-center justify-center shrink-0">
            <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <rect x="2" y="3" width="20" height="14" rx="2" ry="2"/>
              <line x1="8" y1="21" x2="16" y2="21"/>
              <line x1="12" y1="17" x2="12" y2="21"/>
            </svg>
          </div>
          <div class="min-w-0">
            <p class="text-xs font-semibold text-white truncate">${escapeHtml(req.sender_name || "Pengirim Tidak Dikenal")}</p>
            <p class="text-[11px] font-mono text-slate-400 truncate">${escapeHtml(req.sender_ip || "—")}</p>
          </div>
        </div>
        <span class="shrink-0 inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-semibold bg-amber-500/15 text-amber-300 border border-amber-400/30">
          Menunggu
        </span>
      </div>

      <div class="grid grid-cols-2 gap-2 text-xs">
        <div class="px-3 py-2 rounded-xl bg-slate-950/70 border border-slate-800/80">
          <span class="block text-[10px] uppercase tracking-wider text-slate-500">Jumlah File</span>
          <span class="font-mono font-semibold text-slate-100 mt-0.5 block">${escapeHtml(fileCount)} file</span>
        </div>
        <div class="px-3 py-2 rounded-xl bg-slate-950/70 border border-slate-800/80">
          <span class="block text-[10px] uppercase tracking-wider text-slate-500">Total Ukuran</span>
          <span class="font-mono font-semibold text-indigo-300 mt-0.5 block">${escapeHtml(formatBytes(req.total_bytes))}</span>
        </div>
      </div>

      ${
        files.length > 0
          ? `
          <div>
            <button
              type="button"
              data-request-action="toggle-files"
              data-session-id="${escapeHtml(sessionId)}"
              class="inline-flex items-center gap-1.5 text-[11px] font-medium text-indigo-400 hover:text-indigo-300 transition-colors"
            >
              <svg class="w-3.5 h-3.5 transition-transform duration-150 ${isExpanded ? "rotate-90" : ""}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 18 15 12 9 6"/></svg>
              <span>${isExpanded ? "Sembunyikan" : "Lihat"} daftar file (${escapeHtml(files.length)})</span>
            </button>
            ${filesPreviewHtml}
          </div>
        `
          : ""
      }

      <div class="flex items-center gap-2 ${compact ? "pt-1" : "pt-1.5"}">
        <button
          type="button"
          data-request-action="accept"
          data-session-id="${escapeHtml(sessionId)}"
          ${isBusy ? "disabled" : ""}
          class="flex-1 py-2 px-3 rounded-xl text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 active:bg-emerald-700 text-white shadow-sm shadow-emerald-600/20 transition-colors flex items-center justify-center gap-1.5 disabled:opacity-50 disabled:cursor-not-allowed"
        >
          <svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>
          <span>Terima</span>
        </button>
        <button
          type="button"
          data-request-action="reject"
          data-session-id="${escapeHtml(sessionId)}"
          ${isBusy ? "disabled" : ""}
          class="flex-1 py-2 px-3 rounded-xl text-xs font-semibold bg-slate-800 hover:bg-rose-500/20 hover:text-rose-300 hover:border-rose-500/40 text-slate-300 border border-slate-700/80 transition-colors flex items-center justify-center gap-1.5 disabled:opacity-50 disabled:cursor-not-allowed"
        >
          <svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
          <span>Tolak</span>
        </button>
        ${
          compact
            ? `<button
                 type="button"
                 data-request-action="later"
                 data-session-id="${escapeHtml(sessionId)}"
                 class="py-2 px-3 rounded-xl text-xs font-medium bg-slate-800/80 hover:bg-slate-700 text-slate-300 border border-slate-700/80 transition-colors"
               >
                 Nanti
               </button>`
            : ""
        }
      </div>
    </div>
  `;
}

export function renderIncomingRequests() {
  const requests = Array.from(state.pendingRequests.values());
  const count = requests.length;

  dom.receiveBadge.classList.toggle("hidden", count === 0);
  dom.receiveBadgeCount.textContent = String(count);

  dom.incomingRequestsCount.textContent = `${count} menunggu`;
  dom.incomingRequestsCount.className =
    count > 0
      ? "px-2 py-0.5 rounded-full text-[11px] font-medium font-mono bg-amber-500/15 text-amber-300 border border-amber-400/30"
      : "px-2 py-0.5 rounded-full text-[11px] font-medium font-mono bg-slate-800 text-slate-300 border border-slate-700/70";

  dom.incomingRequestsEmpty.classList.toggle("hidden", count > 0);
  dom.incomingRequestsList.classList.toggle("hidden", count === 0);

  if (count === 0) {
    dom.incomingRequestsList.innerHTML = "";
  } else {
    dom.incomingRequestsList.innerHTML = requests
      .map(
        (req) => `
        <article class="p-4 rounded-2xl bg-slate-950/65 border border-amber-500/30 shadow-lg shadow-black/20">
          ${renderRequestCardInner(req)}
        </article>
      `
      )
      .join("");
  }

  renderIncomingModal();
}

export function renderIncomingModal() {
  const visibleRequests = Array.from(state.pendingRequests.values()).filter(
    (r) => !state.snoozedModalRequests.has(r.session_id)
  );
  const shouldShow = state.mode === "send" && visibleRequests.length > 0;

  dom.incomingModal.classList.toggle("hidden", !shouldShow);
  if (!shouldShow) {
    state.lastModalSessionId = null;
    state.modalSafetyLockActive = false;
    if (state.modalSafetyTimer) {
      window.clearTimeout(state.modalSafetyTimer);
      state.modalSafetyTimer = null;
    }
    dom.incomingModalContent.innerHTML = "";
    return;
  }

  const oldest = visibleRequests[0];
  const newlyOpened = state.lastModalSessionId !== oldest.session_id;
  if (newlyOpened) {
    state.lastModalSessionId = oldest.session_id;
    state.modalSafetyLockActive = true;
    if (state.modalSafetyTimer) {
      window.clearTimeout(state.modalSafetyTimer);
    }
    state.modalSafetyTimer = window.setTimeout(() => {
      state.modalSafetyLockActive = false;
      state.modalSafetyTimer = null;
      renderIncomingModal();
    }, 400);
  }

  const extraCount = visibleRequests.length - 1;
  dom.incomingModalContent.innerHTML = `
    ${
      extraCount > 0
        ? `<p class="mb-3 text-[11px] text-amber-300 bg-amber-500/10 border border-amber-500/25 rounded-lg px-3 py-1.5">+${extraCount} permintaan masuk lainnya menunggu di antrean</p>`
        : ""
    }
    ${renderRequestCardInner(oldest, {
      compact: true,
      safetyLocked: state.modalSafetyLockActive,
    })}
  `;

  if (newlyOpened) {
    dom.btnModalGoReceive?.focus();
  }
}

export function removePendingRequestLocal(sessionId) {
  state.pendingRequests.delete(sessionId);
  state.snoozedModalRequests.delete(sessionId);
  state.expandedRequestFiles.delete(sessionId);
}

export async function handleIncomingRequestAction(action, sessionId) {
  if (!sessionId) return;
  const req = state.pendingRequests.get(sessionId);

  if (action === "later") {
    state.snoozedModalRequests.add(sessionId);
    renderIncomingModal();
    return;
  }

  if (action === "toggle-files") {
    if (state.expandedRequestFiles.has(sessionId)) {
      state.expandedRequestFiles.delete(sessionId);
    } else {
      state.expandedRequestFiles.add(sessionId);
    }
    renderIncomingRequests();
    return;
  }

  if (!req || state.busyRequests.has(sessionId)) return;

  if (action === "accept") {
    state.busyRequests.add(sessionId);
    renderIncomingRequests();
    try {
      await safeInvoke("accept_transfer", { sessionId });
      removePendingRequestLocal(sessionId);

      const key = transferKey(sessionId, "receive");
      if (!state.transfers.has(key)) {
        upsertTransfer(
          {
            session_id: sessionId,
            direction: "receive",
            peer_name: req.sender_name || "Pengirim",
            current_file: req.files?.[0]?.relative_path || "Menyiapkan...",
            file_index: 0,
            total_files: req.file_count ?? req.files?.length ?? 0,
            bytes_transferred: 0,
            total_bytes: req.total_bytes || 0,
            percent: 0,
            speed_mbps: 0,
            eta_secs: null,
            status: "transferring",
          },
          { immediate: true }
        );
      }
      showToast(`Menerima transfer dari ${req.sender_name || req.sender_ip}`, "info");
    } catch (err) {
      const msg = extractErrorMessage(err);
      if (msg.includes("No pending transfer offer")) {
        removePendingRequestLocal(sessionId);
      }
      showToast(`Gagal menerima transfer: ${msg}`, "error");
    } finally {
      state.busyRequests.delete(sessionId);
      renderIncomingRequests();
    }
  } else if (action === "reject") {
    state.busyRequests.add(sessionId);
    renderIncomingRequests();
    try {
      await safeInvoke("reject_transfer", { sessionId });
      removePendingRequestLocal(sessionId);
      showToast(`Permintaan dari ${req.sender_name || req.sender_ip} ditolak`, "info");
    } catch (err) {
      const msg = extractErrorMessage(err);
      if (msg.includes("No pending transfer offer")) {
        removePendingRequestLocal(sessionId);
      }
      showToast(`Gagal menolak transfer: ${msg}`, "error");
    } finally {
      state.busyRequests.delete(sessionId);
      renderIncomingRequests();
    }
  }
}

export function trapModalFocus(modalEl, event) {
  if (event.key !== "Tab" || modalEl.classList.contains("hidden")) return;
  const focusables = Array.from(
    modalEl.querySelectorAll('button:not([disabled]), [href], [tabindex]:not([tabindex="-1"])')
  ).filter((el) => el.offsetParent !== null);
  if (focusables.length === 0) return;

  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  if (event.shiftKey && document.activeElement === first) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  }
}
