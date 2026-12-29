// UI views: mode tabs, local device info, queue, peers, incoming request list & modal with focus trap

import {
  escapeHtml,
  extractErrorMessage,
  formatBytes,
  getBaseName,
  normalizePathKey,
  rawErrorString,
  transferKey,
} from "./format.js";
import { addBoundedTombstone, dom, hasInvoke, MAX_OFFER_PREVIEW_ITEMS, safeInvoke, state } from "./state.js";
import { showToast, upsertTransfer } from "./transfers.js";

function looksLikeFolder(filePath) {
  if (state.knownFolderPaths.has(normalizePathKey(filePath))) return true;
  return /[\\/]$/.test(String(filePath));
}

export function setMode(nextMode) {
  state.mode =
    nextMode === "send" || nextMode === "receive" || nextMode === "mobile"
      ? nextMode
      : "landing";
  const isLanding = state.mode === "landing";
  const isSend = state.mode === "send";
  const isReceive = state.mode === "receive";
  const isMobile = state.mode === "mobile";

  dom.viewLanding?.classList.toggle("hidden", !isLanding);
  dom.viewSend.classList.toggle("hidden", !isSend);
  dom.viewReceive.classList.toggle("hidden", !isReceive);
  dom.viewMobile?.classList.toggle("hidden", !isMobile);

  if (state.isDragging) {
    state.isDragging = false;
    dom.dropzone?.classList.remove("dropzone-active");
    dom.mobileDropzone?.classList.remove("dropzone-active");
  }

  const activeClasses = ["bg-indigo-600", "text-white", "shadow-sm", "shadow-indigo-500/25"];
  const inactiveClasses = ["text-slate-400", "hover:text-slate-200"];

  const tabs = [
    [dom.tabSend, isSend],
    [dom.tabReceive, isReceive],
    [dom.tabMobile, isMobile],
  ];
  for (const [tabEl, active] of tabs) {
    if (!tabEl) continue;
    if (active) {
      tabEl.classList.add(...activeClasses);
      tabEl.classList.remove(...inactiveClasses);
      tabEl.setAttribute("aria-pressed", "true");
    } else {
      tabEl.classList.remove(...activeClasses);
      tabEl.classList.add(...inactiveClasses);
      tabEl.setAttribute("aria-pressed", "false");
    }
  }

  renderIncomingModal();

  if (isMobile && hasInvoke() && !state.mobilePortal?.active && !state.isStartingMobilePortal) {
    void startMobilePortal();
  }
}

export function renderLocalInfo() {
  const { name, ip, port, receive_dir, auto_accept } = state.localInfo;

  dom.headerDeviceName.textContent = name || "Perangkat Lokal";
  dom.headerDeviceAddr.textContent = ip && port ? `${ip}:${port}` : ip || "Offline";

  dom.receiveDeviceName.textContent = name || "—";
  dom.receiveDeviceIp.textContent = ip || "—";
  dom.receiveDevicePort.textContent = port ? String(port) : "—";

  if (dom.receiveListenerStatus) {
    if (Number(port) > 0) {
      dom.receiveListenerStatus.className =
        "inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium bg-emerald-500/15 text-emerald-300 border border-emerald-500/25";
      dom.receiveListenerStatus.innerHTML = `<span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span>TCP Listener Aktif`;
    } else {
      dom.receiveListenerStatus.className =
        "inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium bg-slate-800 text-slate-300 border border-slate-700/70";
      dom.receiveListenerStatus.innerHTML = `<span class="w-1.5 h-1.5 rounded-full bg-slate-400"></span>Listener Nonaktif`;
    }
  }

  dom.receiveDirPath.textContent = receive_dir || "Belum diatur";
  dom.receiveDirPath.title = receive_dir || "";

  if (dom.mobileReceiveDirPath) {
    dom.mobileReceiveDirPath.textContent = receive_dir || "Belum diatur";
    dom.mobileReceiveDirPath.title = receive_dir || "";
  }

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
  const el = dom.receiveDiscoveryStatus;
  if (!el) return;
  if (!status) {
    el.className =
      "inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium bg-slate-800 text-slate-300 border border-slate-700/70";
    el.title = "";
    el.innerHTML = `<span class="w-1.5 h-1.5 rounded-full bg-slate-400"></span>Memeriksa...`;
    return;
  }

  el.title = status.message || "";
  if (status.udp_degraded && !status.mdns_active) {
    el.className =
      "inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium bg-rose-500/15 text-rose-300 border border-rose-500/35";
    el.innerHTML = `<span class="w-1.5 h-1.5 rounded-full bg-rose-400"></span>Discovery Gagal`;
  } else if (status.udp_degraded || !status.udp_listening) {
    el.className =
      "inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium bg-amber-500/15 text-amber-300 border border-amber-500/35";
    el.innerHTML = `<span class="w-1.5 h-1.5 rounded-full bg-amber-400"></span>Mode Terbatas (mDNS)`;
  } else if (!status.mdns_active) {
    el.className =
      "inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium bg-amber-500/15 text-amber-300 border border-amber-500/35";
    el.innerHTML = `<span class="w-1.5 h-1.5 rounded-full bg-amber-400"></span>UDP Aktif (mDNS Mati)`;
  } else {
    el.className =
      "inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium bg-emerald-500/15 text-emerald-300 border border-emerald-500/25";
    el.innerHTML = `<span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span>UDP + mDNS Aktif`;
  }
}

export function addPathsToQueue(paths, { markAsFolder = false, folderPaths = null } = {}) {
  if (!Array.isArray(paths) || paths.length === 0) return 0;

  const folderKeys = new Set(
    Array.isArray(folderPaths) ? folderPaths.map(normalizePathKey) : []
  );
  const existingKeys = new Set(state.queue.map(normalizePathKey));
  let added = 0;

  for (const rawPath of paths) {
    if (typeof rawPath !== "string" || !rawPath.trim()) continue;
    const key = normalizePathKey(rawPath);
    if (markAsFolder || folderKeys.has(key)) {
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
  const queueLocked = state.isStartingSend;
  dom.queueCountBadge.textContent = `${count} item`;
  dom.btnClearQueue.classList.toggle("hidden", count === 0);
  dom.btnClearQueue.disabled = queueLocked;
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
            ${queueLocked ? "disabled" : ""}
            class="p-1.5 rounded-lg text-slate-500 hover:text-rose-400 hover:bg-rose-500/10 transition-colors shrink-0 disabled:opacity-40 disabled:cursor-not-allowed"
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

export function updateTextChatBadge(snapshot) {
  const count = Math.max(0, Number(snapshot?.total_unread) || 0);
  state.textUnreadCount = count;
  if (dom.textUnreadBadge && dom.textUnreadCount) {
    dom.textUnreadBadge.classList.toggle("hidden", count === 0);
    dom.textUnreadCount.textContent = count > 99 ? "99+" : String(count);
  }
}

export async function openTextWindow(targetDeviceId = null) {
  if (!hasInvoke()) return;
  try {
    const snap = await safeInvoke("open_text_window", {
      targetDeviceId: targetDeviceId ?? null,
    });
    if (snap) {
      updateTextChatBadge(snap);
    }
  } catch (err) {
    showToast(`Gagal membuka jendela Kirim Teks: ${extractErrorMessage(err)}`, "error");
  }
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
      const selected = peer.id === state.selectedPeerId;
      const cardClasses = selected
        ? "bg-indigo-600/15 border-indigo-500/80 ring-1 ring-indigo-500/40 cursor-pointer"
        : "bg-slate-950/55 border-slate-800/85 hover:border-slate-700 hover:bg-slate-900/90 cursor-pointer";

      return `
        <div
          role="button"
          tabindex="0"
          data-peer-id="${escapeHtml(peer.id)}"
          class="w-full text-left p-3 rounded-xl border transition-all duration-150 flex items-center justify-between gap-2.5 ${cardClasses}"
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
              <span class="absolute -bottom-0.5 -right-0.5 w-2.5 h-2.5 rounded-full bg-emerald-400 ring-2 ring-slate-900"></span>
            </div>
            <div class="min-w-0">
              <div class="flex items-center gap-1.5 min-w-0">
                <p class="text-xs font-semibold text-slate-100 truncate">${escapeHtml(peer.name || "Unknown Peer")}</p>
              </div>
              <p class="text-[11px] font-mono text-slate-400 truncate mt-0.5">${escapeHtml(peer.ip)}:${escapeHtml(peer.port)}</p>
            </div>
          </div>
          <div class="flex items-center gap-2 shrink-0">
            <button
              type="button"
              data-action="open-text"
              data-peer-id="${escapeHtml(peer.id)}"
              class="inline-flex items-center gap-1 px-2 py-1 rounded-lg text-[11px] font-medium bg-slate-800 hover:bg-indigo-600/90 hover:text-white hover:border-indigo-500/60 text-slate-300 border border-slate-700/80 transition-colors shrink-0"
              title="Kirim teks ke ${escapeHtml(peer.name || "perangkat ini")}"
            >
              <svg class="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>
              <span>Teks</span>
            </button>
            ${
              selected
                ? `<span class="w-5 h-5 rounded-full bg-indigo-500 text-white flex items-center justify-center">
                     <svg class="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>
                   </span>`
                : `<span class="w-5 h-5 rounded-full border border-slate-700 block"></span>`
            }
          </div>
        </div>
      `;
    })
    .join("");
}

export function updateSendButton() {
  const hasQueue = state.queue.length > 0;
  const selectedPeer = state.peers.find((p) => p.id === state.selectedPeerId);
  const canSend = hasQueue && Boolean(selectedPeer) && !state.isStartingSend;

  dom.btnSendNow.disabled = !canSend;
  if (dom.btnPickFiles) dom.btnPickFiles.disabled = state.isPickerBusy || state.isStartingSend;
  if (dom.btnPickFolder) dom.btnPickFolder.disabled = state.isPickerBusy || state.isStartingSend;
  if (dom.btnClearQueue) dom.btnClearQueue.disabled = state.isStartingSend;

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
  const hiddenCount = Math.max(0, fileCount - previewFiles.length);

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
              <span>${isExpanded ? "Sembunyikan" : "Lihat"} daftar file (${escapeHtml(fileCount)})</span>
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
  const shouldShow = state.mode !== "receive" && visibleRequests.length > 0;
  const wasHidden = dom.incomingModal.classList.contains("hidden");

  if (!shouldShow) {
    dom.incomingModal.classList.add("hidden");
    state.lastModalSessionId = null;
    state.lastModalRenderSig = "";
    state.modalSafetyLockActive = false;
    if (state.modalSafetyTimer) {
      window.clearTimeout(state.modalSafetyTimer);
      state.modalSafetyTimer = null;
    }
    dom.incomingModalContent.innerHTML = "";

    const prevFocus = state.previouslyFocusedElement;
    state.previouslyFocusedElement = null;
    if (
      !wasHidden &&
      prevFocus &&
      document.contains(prevFocus) &&
      typeof prevFocus.focus === "function"
    ) {
      prevFocus.focus();
    }
    return;
  }

  if (wasHidden && document.activeElement && !dom.incomingModal.contains(document.activeElement)) {
    state.previouslyFocusedElement = document.activeElement;
  }
  dom.incomingModal.classList.remove("hidden");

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
      const sid = state.lastModalSessionId;
      if (!sid || state.busyRequests.has(sid)) return;
      const acceptBtn = dom.incomingModalContent.querySelector('[data-request-action="accept"]');
      const rejectBtn = dom.incomingModalContent.querySelector('[data-request-action="reject"]');
      if (acceptBtn) acceptBtn.disabled = false;
      if (rejectBtn) rejectBtn.disabled = false;
    }, 400);
  }

  const extraCount = visibleRequests.length - 1;
  const renderSig = `${oldest.session_id}|${state.expandedRequestFiles.has(oldest.session_id)}|${state.busyRequests.has(oldest.session_id)}`;

  if (!newlyOpened && state.lastModalRenderSig === renderSig) {
    const extraEl = dom.incomingModalContent.querySelector("[data-modal-extra]");
    if (extraEl) {
      if (extraCount > 0) {
        extraEl.textContent = `+${extraCount} permintaan masuk lainnya menunggu di antrean`;
        extraEl.classList.remove("hidden");
      } else {
        extraEl.textContent = "";
        extraEl.classList.add("hidden");
      }
      return;
    }
  }

  state.lastModalRenderSig = renderSig;
  dom.incomingModalContent.innerHTML = `
    <p data-modal-extra class="${extraCount > 0 ? "" : "hidden "}mb-3 text-[11px] text-amber-300 bg-amber-500/10 border border-amber-500/25 rounded-lg px-3 py-1.5">${
      extraCount > 0 ? `+${extraCount} permintaan masuk lainnya menunggu di antrean` : ""
    }</p>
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
      const rawLower = rawErrorString(err).toLowerCase();
      if (
        rawLower.includes("no pending transfer offer") ||
        rawLower.includes("no longer waiting for response")
      ) {
        addBoundedTombstone(state.closedPendingIds, sessionId);
        removePendingRequestLocal(sessionId);
        showToast("Permintaan transfer sudah kedaluwarsa atau tidak lagi menunggu respons.", "info");
      } else {
        showToast(`Gagal menerima transfer: ${extractErrorMessage(err)}`, "error");
      }
    } finally {
      state.busyRequests.delete(sessionId);
      renderIncomingRequests();
    }
  } else if (action === "reject") {
    state.busyRequests.add(sessionId);
    renderIncomingRequests();
    try {
      await safeInvoke("reject_transfer", { sessionId });
      addBoundedTombstone(state.closedPendingIds, sessionId);
      removePendingRequestLocal(sessionId);
      showToast(`Permintaan dari ${req.sender_name || req.sender_ip} ditolak`, "info");
    } catch (err) {
      const rawLower = rawErrorString(err).toLowerCase();
      if (
        rawLower.includes("no pending transfer offer") ||
        rawLower.includes("no longer waiting for response")
      ) {
        addBoundedTombstone(state.closedPendingIds, sessionId);
        removePendingRequestLocal(sessionId);
        showToast("Permintaan transfer sudah kedaluwarsa atau tidak lagi menunggu respons.", "info");
      } else {
        showToast(`Gagal menolak transfer: ${extractErrorMessage(err)}`, "error");
      }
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
  const active = document.activeElement;
  if (!modalEl.contains(active)) {
    event.preventDefault();
    (event.shiftKey ? last : first).focus();
    return;
  }
  if (event.shiftKey && active === first) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && active === last) {
    event.preventDefault();
    first.focus();
  }
}

export async function startMobilePortal() {
  if (!hasInvoke() || state.isStartingMobilePortal) return;
  state.isStartingMobilePortal = true;
  renderMobilePortalControls();
  try {
    const snap = await safeInvoke("start_mobile_portal", {
      preferredIp: state.mobilePortal?.selected_ip || null,
    });
    if (snap) {
      updateMobilePortalUI(snap);
    }
  } catch (err) {
    showToast(`Gagal mengaktifkan Portal HP: ${extractErrorMessage(err)}`, "error", 5200);
  } finally {
    state.isStartingMobilePortal = false;
    renderMobilePortalControls();
  }
}

export async function stopMobilePortal() {
  if (!hasInvoke() || state.isStartingMobilePortal) return;
  state.isStartingMobilePortal = true;
  renderMobilePortalControls();
  try {
    const snap = await safeInvoke("stop_mobile_portal");
    if (snap) {
      updateMobilePortalUI(snap);
    }
    showToast("Portal HP dihentikan", "info", 2400);
  } catch (err) {
    showToast(`Gagal menghentikan Portal HP: ${extractErrorMessage(err)}`, "error");
  } finally {
    state.isStartingMobilePortal = false;
    renderMobilePortalControls();
  }
}

function renderMobilePortalControls() {
  const active = Boolean(state.mobilePortal?.active);
  const busy = state.isStartingMobilePortal;

  if (dom.mobilePortalStatus) {
    if (active) {
      dom.mobilePortalStatus.className =
        "inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium bg-emerald-500/15 text-emerald-300 border border-emerald-500/25 shrink-0";
      dom.mobilePortalStatus.innerHTML = `<span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span>Aktif`;
    } else {
      dom.mobilePortalStatus.className =
        "inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium bg-slate-800 text-slate-300 border border-slate-700/70 shrink-0";
      dom.mobilePortalStatus.innerHTML = `<span class="w-1.5 h-1.5 rounded-full bg-slate-400"></span>Nonaktif`;
    }
  }

  if (dom.btnMobileTogglePortal) {
    dom.btnMobileTogglePortal.disabled = busy;
    if (busy) {
      dom.btnMobileTogglePortal.textContent = active ? "Menghentikan..." : "Mengaktifkan...";
    } else if (active) {
      dom.btnMobileTogglePortal.textContent = "Hentikan Portal";
      dom.btnMobileTogglePortal.className =
        "inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[11px] font-medium bg-slate-800 hover:bg-rose-500/20 hover:text-rose-300 hover:border-rose-500/40 text-slate-200 border border-slate-700/80 transition-colors shrink-0 disabled:opacity-50 disabled:cursor-not-allowed";
    } else {
      dom.btnMobileTogglePortal.textContent = "Aktifkan Portal";
      dom.btnMobileTogglePortal.className =
        "inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[11px] font-medium bg-sky-600 hover:bg-sky-500 text-white transition-colors shrink-0 disabled:opacity-50 disabled:cursor-not-allowed";
    }
  }
}

export function updateMobilePortalUI(snapshot) {
  if (!snapshot || typeof snapshot !== "object") return;
  state.mobilePortal = {
    ...state.mobilePortal,
    ...snapshot,
  };

  renderMobilePortalControls();

  const active = Boolean(snapshot.active);
  const qrUrl = typeof snapshot.qr_data_url === "string" ? snapshot.qr_data_url : "";
  const url = typeof snapshot.url === "string" ? snapshot.url : "";

  if (dom.mobileQrBox && dom.mobileQrImg && dom.mobileQrPlaceholder) {
    if (active && qrUrl) {
      if (dom.mobileQrImg.getAttribute("src") !== qrUrl) {
        dom.mobileQrImg.src = qrUrl;
      }
      dom.mobileQrBox.classList.remove("hidden");
      dom.mobileQrPlaceholder.classList.add("hidden");
    } else {
      dom.mobileQrImg.removeAttribute("src");
      dom.mobileQrBox.classList.add("hidden");
      dom.mobileQrPlaceholder.classList.remove("hidden");
    }
  }

  if (dom.mobilePortalUrl && dom.btnMobileCopyUrl) {
    dom.mobilePortalUrl.textContent = active && url ? url : "Portal belum aktif";
    dom.mobilePortalUrl.title = active && url ? url : "";
    dom.btnMobileCopyUrl.disabled = !(active && url);
  }

  const interfaces = Array.isArray(snapshot.interfaces) ? snapshot.interfaces : [];
  if (dom.mobileIpRow && dom.mobileIpSelect) {
    if (interfaces.length > 1) {
      dom.mobileIpRow.classList.remove("hidden");
      dom.mobileIpSelect.innerHTML = "";
      for (const iface of interfaces) {
        if (!iface || !iface.ip) continue;
        const opt = document.createElement("option");
        opt.value = iface.ip;
        const tag = iface.is_virtual ? " (Virtual)" : "";
        opt.textContent = `${iface.name || "LAN"} — ${iface.ip}${tag}`;
        if (iface.ip === snapshot.selected_ip) {
          opt.selected = true;
        }
        dom.mobileIpSelect.appendChild(opt);
      }
      dom.mobileIpSelect.disabled = !active || state.isStartingMobilePortal;
    } else {
      dom.mobileIpRow.classList.add("hidden");
      dom.mobileIpSelect.innerHTML = "";
    }
  }

  const autoEnabled = Boolean(snapshot.auto_accept_uploads);
  if (dom.toggleMobileAutoAccept && dom.toggleMobileAutoAcceptThumb && dom.toggleMobileAutoAcceptLabel) {
    dom.toggleMobileAutoAccept.setAttribute("aria-checked", String(autoEnabled));
    dom.toggleMobileAutoAccept.classList.toggle("bg-indigo-600", autoEnabled);
    dom.toggleMobileAutoAccept.classList.toggle("bg-slate-700", !autoEnabled);
    dom.toggleMobileAutoAcceptThumb.classList.toggle("translate-x-5", autoEnabled);
    dom.toggleMobileAutoAcceptThumb.classList.toggle("translate-x-0", !autoEnabled);
    dom.toggleMobileAutoAcceptLabel.textContent = autoEnabled ? "Aktif" : "Nonaktif";
    dom.toggleMobileAutoAcceptLabel.className = autoEnabled
      ? "text-[10px] font-medium px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/25"
      : "text-[10px] font-medium px-1.5 py-0.5 rounded bg-slate-800 text-slate-400";
  }

  renderMobileClientsAndBatches();
  renderMobileShareList();
}

function renderMobileClientsAndBatches() {
  const clients = Array.isArray(state.mobilePortal?.clients) ? state.mobilePortal.clients : [];
  const batches = Array.isArray(state.mobilePortal?.pending_upload_batches)
    ? state.mobilePortal.pending_upload_batches.filter((b) => b && b.status === "pending")
    : [];

  const pendingClientsCount = clients.filter((c) => c && c.status === "pending").length;
  const approvedClientsCount = clients.filter((c) => c && c.status === "approved").length;
  const totalPendingAttention = pendingClientsCount + batches.length;

  if (dom.mobileBadge && dom.mobileBadgeCount) {
    dom.mobileBadge.classList.toggle("hidden", totalPendingAttention === 0);
    dom.mobileBadgeCount.textContent = String(totalPendingAttention);
  }

  if (dom.mobileClientsCount) {
    if (totalPendingAttention > 0) {
      dom.mobileClientsCount.textContent = `${totalPendingAttention} menunggu`;
      dom.mobileClientsCount.className =
        "px-2 py-0.5 rounded-full text-[11px] font-medium font-mono bg-amber-500/15 text-amber-300 border border-amber-400/30";
    } else {
      dom.mobileClientsCount.textContent = `${approvedClientsCount} terhubung`;
      dom.mobileClientsCount.className =
        "px-2 py-0.5 rounded-full text-[11px] font-medium font-mono bg-slate-800 text-slate-300 border border-slate-700/70";
    }
  }

  const hasEntries = clients.length > 0 || batches.length > 0;
  dom.mobileClientsEmpty?.classList.toggle("hidden", hasEntries);
  dom.mobileClientsList?.classList.toggle("hidden", !hasEntries);
  if (!dom.mobileClientsList) return;

  if (!hasEntries) {
    dom.mobileClientsList.innerHTML = "";
    return;
  }

  const batchCards = batches.map((batch) => {
    const bid = escapeHtml(batch.batch_id);
    const busy = state.busyMobileBatches.has(batch.batch_id);
    const previewNames = (Array.isArray(batch.files) ? batch.files : [])
      .slice(0, 3)
      .map((f) => escapeHtml(f.name))
      .join(", ");
    const extraFiles =
      (batch.file_count || 0) > 3 ? ` (+${(batch.file_count || 0) - 3} lainnya)` : "";

    return `
      <div class="p-3 rounded-xl bg-amber-500/10 border border-amber-400/30 space-y-2">
        <div class="flex items-start justify-between gap-2">
          <div class="min-w-0">
            <p class="text-xs font-semibold text-white truncate">Unggahan dari ${escapeHtml(batch.device_label || "HP")}</p>
            <p class="text-[11px] font-mono text-slate-400 truncate">${escapeHtml(batch.peer_ip)} &bull; ${escapeHtml(batch.file_count ?? 0)} file (${escapeHtml(formatBytes(batch.total_bytes))})</p>
          </div>
          <span class="shrink-0 px-1.5 py-0.5 rounded-full text-[10px] font-semibold bg-amber-500/20 text-amber-300 border border-amber-400/30">Unggahan</span>
        </div>
        ${
          previewNames
            ? `<p class="text-[11px] font-mono text-slate-300 truncate">${previewNames}${escapeHtml(extraFiles)}</p>`
            : ""
        }
        <div class="flex items-center gap-2">
          <button
            type="button"
            data-mobile-batch-action="approve"
            data-batch-id="${bid}"
            ${busy ? "disabled" : ""}
            class="flex-1 py-1.5 px-3 rounded-lg text-[11px] font-semibold bg-emerald-600 hover:bg-emerald-500 text-white transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
          >
            Terima
          </button>
          <button
            type="button"
            data-mobile-batch-action="reject"
            data-batch-id="${bid}"
            ${busy ? "disabled" : ""}
            class="flex-1 py-1.5 px-3 rounded-lg text-[11px] font-semibold bg-slate-800 hover:bg-rose-500/20 hover:text-rose-300 text-slate-300 border border-slate-700/80 transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
          >
            Tolak
          </button>
        </div>
      </div>
    `;
  });

  const sortedClients = clients.slice().sort((a, b) => {
    const rank = (s) => (s === "pending" ? 0 : s === "approved" ? 1 : 2);
    return rank(a.status) - rank(b.status);
  });

  const clientCards = sortedClients.map((c) => {
    const cid = escapeHtml(c.client_id);
    const busy = state.busyMobileClients.has(c.client_id);
    const label = escapeHtml(c.device_label || "Perangkat HP");
    const ip = escapeHtml(c.peer_ip || "—");

    if (c.status === "pending") {
      return `
        <div class="p-3 rounded-xl bg-amber-500/10 border border-amber-400/30 space-y-2">
          <div class="flex items-start justify-between gap-2">
            <div class="min-w-0">
              <p class="text-xs font-semibold text-white truncate">${label}</p>
              <p class="text-[11px] font-mono text-slate-400 truncate">${ip}</p>
            </div>
            <span class="shrink-0 px-1.5 py-0.5 rounded-full text-[10px] font-semibold bg-amber-500/20 text-amber-300 border border-amber-400/30">Menunggu</span>
          </div>
          <div class="flex items-center gap-2">
            <button
              type="button"
              data-mobile-client-action="approve"
              data-client-id="${cid}"
              ${busy ? "disabled" : ""}
              class="flex-1 py-1.5 px-3 rounded-lg text-[11px] font-semibold bg-emerald-600 hover:bg-emerald-500 text-white transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
            >
              Izinkan
            </button>
            <button
              type="button"
              data-mobile-client-action="reject"
              data-client-id="${cid}"
              ${busy ? "disabled" : ""}
              class="flex-1 py-1.5 px-3 rounded-lg text-[11px] font-semibold bg-slate-800 hover:bg-rose-500/20 hover:text-rose-300 text-slate-300 border border-slate-700/80 transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
            >
              Tolak
            </button>
          </div>
        </div>
      `;
    }

    if (c.status === "approved") {
      return `
        <div class="p-2.5 rounded-xl bg-slate-950/60 border border-slate-800/85 flex items-center justify-between gap-2">
          <div class="flex items-center gap-2.5 min-w-0">
            <span class="w-2 h-2 rounded-full bg-emerald-400 shrink-0"></span>
            <div class="min-w-0">
              <p class="text-xs font-medium text-slate-100 truncate">${label}</p>
              <p class="text-[11px] font-mono text-slate-400 truncate">${ip}</p>
            </div>
          </div>
          <div class="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              data-client-action="text"
              data-client-id="${cid}"
              ${busy ? "disabled" : ""}
              class="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11px] font-medium bg-slate-800 hover:bg-indigo-600/90 hover:text-white hover:border-indigo-500/60 text-slate-200 border border-slate-700/80 transition-colors shrink-0 disabled:opacity-50 disabled:cursor-not-allowed"
              title="Kirim teks ke HP ini"
            >
              Teks
            </button>
            <button
              type="button"
              data-mobile-client-action="revoke"
              data-client-id="${cid}"
              ${busy ? "disabled" : ""}
              class="px-2.5 py-1 rounded-lg text-[11px] font-medium bg-slate-800 hover:bg-rose-500/20 hover:text-rose-300 hover:border-rose-500/40 text-slate-300 border border-slate-700/80 transition-colors shrink-0 disabled:opacity-50 disabled:cursor-not-allowed"
            >
              Putuskan
            </button>
          </div>
        </div>
      `;
    }

    return `
      <div class="p-2.5 rounded-xl bg-slate-950/40 border border-slate-800/70 flex items-center justify-between gap-2 opacity-60">
        <div class="min-w-0">
          <p class="text-xs font-medium text-slate-300 truncate">${label}</p>
          <p class="text-[11px] font-mono text-slate-500 truncate">${ip}</p>
        </div>
        <span class="shrink-0 px-2 py-0.5 rounded-full text-[10px] font-medium bg-slate-800 text-slate-400">Ditolak</span>
      </div>
    `;
  });

  dom.mobileClientsList.innerHTML = [...batchCards, ...clientCards].join("");
}

export function renderMobileShareList() {
  const sharedFiles = Array.isArray(state.mobilePortal?.shared_files)
    ? state.mobilePortal.shared_files
    : [];
  const totalBytes = Number(state.mobilePortal?.shared_total_bytes) || 0;
  const localCount = state.mobileSharedPaths.length;
  const locked = state.isSyncingMobileShare;

  if (dom.btnMobilePickFiles) {
    dom.btnMobilePickFiles.disabled = state.isPickerBusy || locked;
  }
  if (dom.btnMobilePickFolder) {
    dom.btnMobilePickFolder.disabled = state.isPickerBusy || locked;
  }

  if (dom.mobileShareCountBadge) {
    dom.mobileShareCountBadge.textContent = `${sharedFiles.length} file`;
  }
  if (dom.btnMobileClearShare) {
    dom.btnMobileClearShare.classList.toggle("hidden", localCount === 0 && sharedFiles.length === 0);
    dom.btnMobileClearShare.disabled = locked;
  }
  if (dom.mobileShareSummary) {
    dom.mobileShareSummary.textContent =
      sharedFiles.length > 0
        ? `${sharedFiles.length} file siap diunduh oleh HP (Total ${formatBytes(totalBytes)})`
        : "0 file siap diunduh oleh HP";
  }

  if (!dom.mobileShareEmpty || !dom.mobileShareList) return;
  dom.mobileShareEmpty.classList.toggle("hidden", localCount > 0);
  dom.mobileShareList.classList.toggle("hidden", localCount === 0);

  if (localCount === 0) {
    dom.mobileShareList.innerHTML = "";
    return;
  }

  dom.mobileShareList.innerHTML = state.mobileSharedPaths
    .map((filePath, idx) => {
      const baseName = getBaseName(filePath);
      const key = normalizePathKey(filePath);
      const isDir = state.mobileKnownFolderPaths.has(key) || /[\\/]$/.test(String(filePath));
      const iconHtml = isDir
        ? `<svg class="w-4 h-4 text-amber-400 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>`
        : `<svg class="w-4 h-4 text-sky-400 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>`;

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
            data-mobile-remove-index="${idx}"
            ${locked ? "disabled" : ""}
            class="p-1.5 rounded-lg text-slate-500 hover:text-rose-400 hover:bg-rose-500/10 transition-colors shrink-0 disabled:opacity-40 disabled:cursor-not-allowed"
            title="Hapus dari daftar bagikan HP"
            aria-label="Hapus ${escapeHtml(baseName)}"
          >
            <svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
          </button>
        </li>
      `;
    })
    .join("");
}

export async function syncMobileSharedPaths(nextPaths, nextFolderKeys, successMessage = "") {
  if (state.isSyncingMobileShare) return false;
  state.isSyncingMobileShare = true;
  renderMobileShareList();
  try {
    const snap = await safeInvoke("set_mobile_shared_paths", { paths: nextPaths });
    state.mobileSharedPaths = nextPaths;
    state.mobileKnownFolderPaths = nextFolderKeys;
    if (snap) {
      updateMobilePortalUI(snap);
    }
    if (successMessage) {
      showToast(successMessage, "success", 2800);
    }
    return true;
  } catch (err) {
    showToast(`Gagal membagikan ke HP: ${extractErrorMessage(err)}`, "error", 5200);
    return false;
  } finally {
    state.isSyncingMobileShare = false;
    renderMobileShareList();
  }
}

export async function addMobileSharedPaths(paths, { markAsFolder = false, folderPaths = null } = {}) {
  if (!Array.isArray(paths) || paths.length === 0) return 0;

  const folderKeys = new Set(
    Array.isArray(folderPaths) ? folderPaths.map(normalizePathKey) : []
  );
  const nextPaths = [...state.mobileSharedPaths];
  const nextFolderKeys = new Set(state.mobileKnownFolderPaths);
  const existingKeys = new Set(nextPaths.map(normalizePathKey));
  let added = 0;

  for (const rawPath of paths) {
    if (typeof rawPath !== "string" || !rawPath.trim()) continue;
    const key = normalizePathKey(rawPath);
    if (markAsFolder || folderKeys.has(key)) {
      nextFolderKeys.add(key);
    }
    if (!existingKeys.has(key)) {
      existingKeys.add(key);
      nextPaths.push(rawPath);
      added += 1;
    }
  }

  if (added === 0) {
    showToast("Item sudah ada di daftar bagikan HP", "info", 2400);
    return 0;
  }

  const ok = await syncMobileSharedPaths(
    nextPaths,
    nextFolderKeys,
    `${added} item dibagikan ke HP`
  );
  return ok ? added : 0;
}

export async function handleMobileClientAction(action, clientId) {
  if (!clientId || state.busyMobileClients.has(clientId)) return;
  state.busyMobileClients.add(clientId);
  renderMobileClientsAndBatches();
  try {
    let snap = null;
    if (action === "approve") {
      snap = await safeInvoke("respond_mobile_client", { clientId, approve: true });
      showToast("Perangkat HP diizinkan", "success", 2400);
    } else if (action === "reject") {
      snap = await safeInvoke("respond_mobile_client", { clientId, approve: false });
      showToast("Permintaan perangkat HP ditolak", "info", 2400);
    } else if (action === "revoke") {
      snap = await safeInvoke("revoke_mobile_client", { clientId });
      showToast("Akses perangkat HP diputuskan", "info", 2400);
    }
    if (snap) updateMobilePortalUI(snap);
  } catch (err) {
    showToast(`Gagal memproses perangkat HP: ${extractErrorMessage(err)}`, "error");
  } finally {
    state.busyMobileClients.delete(clientId);
    renderMobileClientsAndBatches();
  }
}

export async function handleMobileBatchAction(action, batchId) {
  if (!batchId || state.busyMobileBatches.has(batchId)) return;
  state.busyMobileBatches.add(batchId);
  renderMobileClientsAndBatches();
  try {
    const approve = action === "approve";
    const snap = await safeInvoke("respond_mobile_upload_batch", { batchId, approve });
    if (snap) updateMobilePortalUI(snap);
    showToast(approve ? "Unggahan HP diterima" : "Unggahan HP ditolak", "info", 2400);
  } catch (err) {
    showToast(`Gagal memproses unggahan HP: ${extractErrorMessage(err)}`, "error");
  } finally {
    state.busyMobileBatches.delete(batchId);
    renderMobileClientsAndBatches();
  }
}
