// FastTransfer v2 frontend controller
// Author: TcalaNU (https://github.com/TcalaNU)

const invoke = window.__TAURI__?.core?.invoke;
const listen = window.__TAURI__?.event?.listen;

// App state
const state = {
  mode: "send", // "send" | "receive"
  localInfo: {
    id: "",
    name: "",
    ip: "",
    port: 0,
    receive_dir: "",
    auto_accept: false,
  },
  queue: [], // Array<string> (deduplicated OS paths)
  knownFolderPaths: new Set(),
  peers: [], // Array<{ id, name, ip, port, last_seen_unix }>
  selectedPeerId: null,
  isStartingSend: false,
  pendingRequests: new Map(), // Map<session_id, IncomingTransferRequest>
  expandedRequestFiles: new Set(), // Set<session_id>
  busyRequests: new Set(), // Set<session_id> while accept/reject in flight
  transfers: new Map(), // Map<session_id, TransferState>
  busyTransferActions: new Set(), // Set<session_id> while pause/resume/cancel in flight
  isDragging: false,
};

// Cached DOM refs
const dom = {
  tabSend: document.getElementById("tab-send"),
  tabReceive: document.getElementById("tab-receive"),
  receiveBadge: document.getElementById("receive-badge"),
  receiveBadgeCount: document.getElementById("receive-badge-count"),
  headerDeviceName: document.getElementById("header-device-name"),
  headerDeviceAddr: document.getElementById("header-device-addr"),

  viewSend: document.getElementById("view-send"),
  viewReceive: document.getElementById("view-receive"),

  dropzone: document.getElementById("dropzone"),
  dropzoneTitle: document.getElementById("dropzone-title"),
  dropzoneSubtitle: document.getElementById("dropzone-subtitle"),
  btnPickFiles: document.getElementById("btn-pick-files"),
  btnPickFolder: document.getElementById("btn-pick-folder"),

  queueCountBadge: document.getElementById("queue-count-badge"),
  btnClearQueue: document.getElementById("btn-clear-queue"),
  queueEmpty: document.getElementById("queue-empty"),
  queueList: document.getElementById("queue-list"),

  peerCountBadge: document.getElementById("peer-count-badge"),
  peerEmpty: document.getElementById("peer-empty"),
  peerList: document.getElementById("peer-list"),
  sendSummaryHint: document.getElementById("send-summary-hint"),
  btnSendNow: document.getElementById("btn-send-now"),
  btnSendNowLabel: document.getElementById("btn-send-now-label"),

  receiveListenerStatus: document.getElementById("receive-listener-status"),
  receiveDeviceName: document.getElementById("receive-device-name"),
  receiveDeviceIp: document.getElementById("receive-device-ip"),
  btnCopyIp: document.getElementById("btn-copy-ip"),
  receiveDevicePort: document.getElementById("receive-device-port"),
  receiveDirPath: document.getElementById("receive-dir-path"),
  btnPickReceiveDir: document.getElementById("btn-pick-receive-dir"),
  toggleAutoAccept: document.getElementById("toggle-auto-accept"),
  toggleAutoAcceptThumb: document.getElementById("toggle-auto-accept-thumb"),
  toggleAutoAcceptLabel: document.getElementById("toggle-auto-accept-label"),

  incomingRequestsCount: document.getElementById("incoming-requests-count"),
  incomingRequestsEmpty: document.getElementById("incoming-requests-empty"),
  incomingRequestsList: document.getElementById("incoming-requests-list"),

  transferPanel: document.getElementById("transfer-panel"),
  transferActiveCount: document.getElementById("transfer-active-count"),
  btnClearFinished: document.getElementById("btn-clear-finished"),
  transferList: document.getElementById("transfer-list"),

  incomingModal: document.getElementById("incoming-modal"),
  btnModalGoReceive: document.getElementById("btn-modal-go-receive"),
  incomingModalContent: document.getElementById("incoming-modal-content"),

  toastContainer: document.getElementById("toast-container"),
};

// Formatting and path helpers
function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatBytes(bytes) {
  const num = Number(bytes);
  if (!Number.isFinite(num) || num <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let idx = 0;
  let val = num;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  if (idx === 0) return `${Math.round(val)} B`;
  if (idx === 1) return `${val.toFixed(1)} KB`;
  return `${val.toFixed(2)} ${units[idx]}`;
}

function formatSpeed(speedMbps) {
  const num = Number(speedMbps);
  if (!Number.isFinite(num) || num <= 0) return "0.0 MB/s";
  if (num < 0.1) return `${num.toFixed(2)} MB/s`;
  return `${num.toFixed(1)} MB/s`;
}

function formatEta(secs) {
  if (secs === null || secs === undefined) return "—";
  const num = Number(secs);
  if (!Number.isFinite(num) || num < 0) return "—";
  const total = Math.round(num);
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const seconds = total % 60;
  const pad = (n) => String(n).padStart(2, "0");
  if (hours > 0) {
    return `${pad(hours)}:${pad(minutes)}:${pad(seconds)}`;
  }
  return `${pad(minutes)}:${pad(seconds)}`;
}

function getBaseName(filePath) {
  const raw = String(filePath ?? "").trim();
  if (!raw) return "";
  const trimmed = raw.replace(/[\\/]+$/, "");
  if (!trimmed) return raw;
  const parts = trimmed.split(/[\\/]/);
  return parts[parts.length - 1] || raw;
}

function normalizePathKey(filePath) {
  const cleaned = String(filePath ?? "").trim().replace(/[\\/]+$/, "");
  // Windows drive paths are case-insensitive
  return /^[a-zA-Z]:/.test(cleaned) ? cleaned.toLowerCase() : cleaned;
}

function looksLikeFolder(filePath) {
  if (state.knownFolderPaths.has(normalizePathKey(filePath))) return true;
  const name = getBaseName(filePath);
  if (!name) return false;
  // Heuristic only for icon hint: no dot extension or trailing slash
  return /[\\/]$/.test(String(filePath)) || !name.includes(".");
}

function normalizeStatus(status) {
  const s = String(status ?? "pending").toLowerCase();
  const allowed = new Set([
    "pending",
    "transferring",
    "paused",
    "reconnecting",
    "completed",
    "cancelled",
    "error",
  ]);
  return allowed.has(s) ? s : "pending";
}

function isFinishedStatus(status) {
  return status === "completed" || status === "cancelled" || status === "error";
}

function isSendDirection(direction) {
  const d = String(direction ?? "").toLowerCase();
  return d === "send" || d === "sending" || d === "outgoing" || d === "upload";
}

function extractErrorMessage(err) {
  if (!err) return "Terjadi kesalahan yang tidak diketahui";
  if (typeof err === "string") return err;
  if (typeof err.message === "string") return err.message;
  try {
    return JSON.stringify(err);
  } catch {
    return String(err);
  }
}

async function safeInvoke(command, args) {
  if (typeof invoke !== "function") {
    throw new Error("Tauri IPC tidak tersedia di lingkungan ini.");
  }
  return args !== undefined ? invoke(command, args) : invoke(command);
}

// Toast notifications
function showToast(message, type = "info", durationMs = 4200) {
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

  // Cap stack at 5 visible toasts
  while (dom.toastContainer.children.length > 5) {
    dom.toastContainer.firstElementChild?.remove();
  }

  window.setTimeout(remove, durationMs);
}

// Mode tabs (Send / Receive)
function setMode(nextMode) {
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

// Local device info
function renderLocalInfo() {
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

// Send queue
function addPathsToQueue(paths, { markAsFolder = false } = {}) {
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

function removeQueueItem(index) {
  if (index < 0 || index >= state.queue.length) return;
  const [removed] = state.queue.splice(index, 1);
  if (removed) {
    state.knownFolderPaths.delete(normalizePathKey(removed));
  }
  renderQueue();
  updateSendButton();
}

function clearQueue() {
  state.queue = [];
  state.knownFolderPaths.clear();
  renderQueue();
  updateSendButton();
}

function renderQueue() {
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

// Active LAN peers
function updatePeers(peerArray) {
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

  if (
    state.selectedPeerId &&
    !state.peers.some((peer) => peer.id === state.selectedPeerId)
  ) {
    state.selectedPeerId = null;
  }

  renderPeers();
  updateSendButton();
}

function renderPeers() {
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
        ? "bg-indigo-600/15 border-indigo-500/80 ring-1 ring-indigo-500/40"
        : "bg-slate-950/55 border-slate-800/85 hover:border-slate-700 hover:bg-slate-900/90";

      return `
        <button
          type="button"
          data-peer-id="${escapeHtml(peer.id)}"
          class="w-full text-left p-3 rounded-xl border transition-all duration-150 flex items-center justify-between gap-3 cursor-pointer ${cardClasses}"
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
              <p class="text-xs font-semibold text-slate-100 truncate">${escapeHtml(peer.name || "Unknown Peer")}</p>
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

function updateSendButton() {
  const hasQueue = state.queue.length > 0;
  const selectedPeer = state.peers.find((p) => p.id === state.selectedPeerId);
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

// Incoming transfer requests
function renderRequestCardInner(req, { compact = false } = {}) {
  const sessionId = req.session_id;
  const files = Array.isArray(req.files) ? req.files : [];
  const isExpanded = state.expandedRequestFiles.has(sessionId);
  const isBusy = state.busyRequests.has(sessionId);
  const fileCount = req.file_count ?? files.length;

  const filesPreviewHtml = isExpanded
    ? `
      <div class="mt-2.5 max-h-36 overflow-y-auto rounded-xl bg-slate-950/80 border border-slate-800/90 divide-y divide-slate-800/70">
        ${
          files.length > 0
            ? files
                .map(
                  (f) => `
                  <div class="px-3 py-1.5 flex items-center justify-between gap-2 text-[11px]">
                    <span class="font-mono text-slate-300 truncate" title="${escapeHtml(f.relative_path)}">${escapeHtml(f.relative_path)}</span>
                    <span class="font-mono text-slate-500 shrink-0">${escapeHtml(formatBytes(f.size))}</span>
                  </div>
                `
                )
                .join("")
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
      </div>
    </div>
  `;
}

function renderIncomingRequests() {
  const requests = Array.from(state.pendingRequests.values());
  const count = requests.length;

  // Update Receive tab badge
  dom.receiveBadge.classList.toggle("hidden", count === 0);
  dom.receiveBadgeCount.textContent = String(count);

  // Update Receive view list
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

function renderIncomingModal() {
  const requests = Array.from(state.pendingRequests.values());
  const shouldShow = state.mode === "send" && requests.length > 0;

  dom.incomingModal.classList.toggle("hidden", !shouldShow);
  if (!shouldShow) {
    dom.incomingModalContent.innerHTML = "";
    return;
  }

  const latest = requests[requests.length - 1];
  const extraCount = requests.length - 1;
  dom.incomingModalContent.innerHTML = `
    ${
      extraCount > 0
        ? `<p class="mb-3 text-[11px] text-amber-300 bg-amber-500/10 border border-amber-500/25 rounded-lg px-3 py-1.5">+${extraCount} permintaan masuk lainnya menunggu di tab Terima</p>`
        : ""
    }
    ${renderRequestCardInner(latest, { compact: true })}
  `;
}

async function handleIncomingRequestAction(action, sessionId) {
  if (!sessionId) return;
  const req = state.pendingRequests.get(sessionId);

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
      state.pendingRequests.delete(sessionId);
      state.expandedRequestFiles.delete(sessionId);

      if (!state.transfers.has(sessionId)) {
        upsertTransfer({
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
        });
      }
      showToast(`Menerima transfer dari ${req.sender_name || req.sender_ip}`, "info");
    } catch (err) {
      showToast(`Gagal menerima transfer: ${extractErrorMessage(err)}`, "error");
    } finally {
      state.busyRequests.delete(sessionId);
      renderIncomingRequests();
    }
  } else if (action === "reject") {
    state.busyRequests.add(sessionId);
    renderIncomingRequests();
    try {
      await safeInvoke("reject_transfer", { sessionId });
      state.pendingRequests.delete(sessionId);
      state.expandedRequestFiles.delete(sessionId);
      showToast(`Permintaan dari ${req.sender_name || req.sender_ip} ditolak`, "info");
    } catch (err) {
      showToast(`Gagal menolak transfer: ${extractErrorMessage(err)}`, "error");
    } finally {
      state.busyRequests.delete(sessionId);
      renderIncomingRequests();
    }
  }
}

// Active transfer cards (updated in-place to avoid flicker)
function upsertTransfer(payload) {
  if (!payload || !payload.session_id) return;
  const sid = payload.session_id;
  const prev = state.transfers.get(sid) || {};
  const status = normalizeStatus(payload.status ?? prev.status ?? "pending");

  const totalFiles =
    payload.total_files !== undefined ? Number(payload.total_files) || 0 : prev.total_files || 0;
  const rawFileIndex =
    payload.file_index !== undefined ? Number(payload.file_index) : prev.file_index ?? 0;

  let zeroBasedIndex = Boolean(prev._zeroBasedIndex);
  if (payload.file_index === 0 && totalFiles > 0) {
    zeroBasedIndex = true;
  }

  const next = {
    ...prev,
    ...payload,
    session_id: sid,
    status,
    total_files: totalFiles,
    file_index: Number.isFinite(rawFileIndex) ? rawFileIndex : 0,
    _zeroBasedIndex: zeroBasedIndex,
    error_message:
      status === "error"
        ? payload.error_message || payload.message || prev.error_message || ""
        : null,
  };

  state.transfers.set(sid, next);
  renderTransfers();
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
      const candidate = t._zeroBasedIndex ? idx + 1 : idx || 1;
      displayFileNum = Math.min(totalFiles, Math.max(1, candidate));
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

  const bytesDone = status === "completed" && t.total_bytes ? t.total_bytes : t.bytes_transferred || 0;
  const bytesText = `${formatBytes(bytesDone)} / ${formatBytes(t.total_bytes || 0)}`;
  const speedText = status === "transferring" ? formatSpeed(t.speed_mbps) : status === "completed" ? "Selesai" : "0.0 MB/s";
  const etaText = status === "transferring" ? formatEta(t.eta_secs) : "—";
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
    percent,
    percentText: `${percent.toFixed(1)}%`,
    bytesText,
    speedText,
    etaText,
    fileProgressText,
    currentFile,
    peerName: t.peer_name || "Perangkat LAN",
    errorMessage: t.error_message || "",
  };
}

function getStatusBadgeConfig(status) {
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
        label: "Paused",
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
  const cfg = getStatusBadgeConfig(f.status);
  const sid = escapeHtml(t.session_id);
  const busy = state.busyTransferActions.has(t.session_id);
  const finished = isFinishedStatus(f.status);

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
  if (f.status === "transferring") {
    actionButtons.push(`
      <button type="button" data-transfer-action="pause" data-session-id="${sid}" ${busy ? "disabled" : ""}
        class="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11px] font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700/80 transition-colors disabled:opacity-50"
        title="Jeda transfer">
        <svg class="w-3 h-3" viewBox="0 0 24 24" fill="currentColor"><rect x="6" y="4" width="4" height="16" rx="1"/><rect x="14" y="4" width="4" height="16" rx="1"/></svg>
        <span>Pause</span>
      </button>
    `);
  }
  if (f.status === "paused" || f.status === "reconnecting") {
    actionButtons.push(`
      <button type="button" data-transfer-action="resume" data-session-id="${sid}" ${busy ? "disabled" : ""}
        class="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11px] font-medium bg-indigo-600/90 hover:bg-indigo-500 text-white transition-colors disabled:opacity-50"
        title="Lanjutkan transfer">
        <svg class="w-3 h-3" viewBox="0 0 24 24" fill="currentColor"><polygon points="6 4 20 12 6 20 6 4"/></svg>
        <span>Resume</span>
      </button>
    `);
  }
  if (!finished) {
    actionButtons.push(`
      <button type="button" data-transfer-action="cancel" data-session-id="${sid}" ${busy ? "disabled" : ""}
        class="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11px] font-medium bg-slate-800 hover:bg-rose-500/20 hover:text-rose-300 hover:border-rose-500/40 text-slate-300 border border-slate-700/80 transition-colors disabled:opacity-50"
        title="Batalkan transfer">
        <svg class="w-3 h-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
        <span>Cancel</span>
      </button>
    `);
  } else {
    actionButtons.push(`
      <button type="button" data-transfer-action="dismiss" data-session-id="${sid}"
        class="inline-flex items-center gap-1 px-2 py-1 rounded-lg text-[11px] font-medium text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition-colors"
        title="Hapus dari daftar">
        <svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button>
    `);
  }

  const reconnectHint =
    f.status === "reconnecting"
      ? `<p class="text-[11px] text-amber-300/90 mt-1 flex items-center gap-1.5">
           <svg class="w-3.5 h-3.5 animate-spin shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg>
           <span>Koneksi terputus sementara — mencoba menyambung ulang otomatis...</span>
         </p>`
      : "";

  const saveDirLine =
    f.status === "completed" && t.save_dir && !f.sending
      ? `<p class="text-[11px] text-emerald-300/85 mt-1 font-mono truncate select-text" title="${escapeHtml(t.save_dir)}">Tersimpan di: ${escapeHtml(t.save_dir)}</p>`
      : "";

  const errorLine =
    f.status === "error" && f.errorMessage
      ? `<p data-field="error" class="text-[11px] text-rose-300 mt-1 truncate" title="${escapeHtml(f.errorMessage)}">${escapeHtml(f.errorMessage)}</p>`
      : `<p data-field="error" class="hidden"></p>`;

  return `
    <article
      data-transfer-card="${sid}"
      data-status="${escapeHtml(f.status)}"
      data-busy="${busy ? "1" : "0"}"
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

function updateTransferCardInPlace(cardEl, t) {
  const f = getTransferDisplayFields(t);
  const peerEl = cardEl.querySelector('[data-field="peer"]');
  const fileEl = cardEl.querySelector('[data-field="file"]');
  const fileCountEl = cardEl.querySelector('[data-field="file-count"]');
  const barEl = cardEl.querySelector('[data-field="bar"]');
  const percentEl = cardEl.querySelector('[data-field="percent"]');
  const bytesEl = cardEl.querySelector('[data-field="bytes"]');
  const speedEl = cardEl.querySelector('[data-field="speed"]');
  const etaEl = cardEl.querySelector('[data-field="eta"]');
  const errorEl = cardEl.querySelector('[data-field="error"]');

  if (peerEl) peerEl.textContent = f.peerName;
  if (fileEl) {
    fileEl.textContent = f.currentFile;
    fileEl.title = f.currentFile;
  }
  if (fileCountEl) fileCountEl.textContent = f.fileProgressText;
  if (barEl) barEl.style.width = `${f.percent.toFixed(1)}%`;
  if (percentEl) percentEl.textContent = f.percentText;
  if (bytesEl) bytesEl.textContent = f.bytesText;
  if (speedEl) speedEl.textContent = f.speedText;
  if (etaEl) etaEl.textContent = f.etaText;
  if (errorEl && f.status === "error" && f.errorMessage) {
    errorEl.textContent = f.errorMessage;
    errorEl.title = f.errorMessage;
    errorEl.classList.remove("hidden");
  }
}

function renderTransfers() {
  const sessions = Array.from(state.transfers.values()).reverse(); // newest first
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

  // Index existing DOM cards by session_id
  const existingMap = new Map();
  for (const child of Array.from(dom.transferList.children)) {
    const sid = child.getAttribute("data-transfer-card");
    if (sid) existingMap.set(sid, child);
  }

  const validIds = new Set(sessions.map((s) => s.session_id));
  for (const [sid, el] of existingMap.entries()) {
    if (!validIds.has(sid)) {
      el.remove();
      existingMap.delete(sid);
    }
  }

  // Reconcile in order: update in-place when status & busy state unchanged
  sessions.forEach((session, idx) => {
    const sid = session.session_id;
    const status = normalizeStatus(session.status);
    const busyFlag = state.busyTransferActions.has(sid) ? "1" : "0";
    let cardEl = existingMap.get(sid);

    if (
      cardEl &&
      cardEl.getAttribute("data-status") === status &&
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

    // Ensure exact ordering if needed
    const currentAtIndex = dom.transferList.children[idx];
    if (currentAtIndex !== cardEl) {
      dom.transferList.insertBefore(cardEl, currentAtIndex || null);
    }
  });
}

async function handleTransferAction(action, sessionId) {
  if (!sessionId) return;

  if (action === "dismiss") {
    state.transfers.delete(sessionId);
    renderTransfers();
    return;
  }

  if (state.busyTransferActions.has(sessionId)) return;

  const commandMap = {
    pause: "pause_transfer",
    resume: "resume_transfer",
    cancel: "cancel_transfer",
  };
  const cmd = commandMap[action];
  if (!cmd) return;

  state.busyTransferActions.add(sessionId);
  renderTransfers();

  try {
    await safeInvoke(cmd, { sessionId });
    if (action === "cancel") {
      const existing = state.transfers.get(sessionId);
      if (existing && !isFinishedStatus(existing.status)) {
        upsertTransfer({ ...existing, status: "cancelled", speed_mbps: 0, eta_secs: null });
      }
      showToast("Transfer dibatalkan", "info");
    }
  } catch (err) {
    showToast(`Gagal menjalankan ${action}: ${extractErrorMessage(err)}`, "error");
  } finally {
    state.busyTransferActions.delete(sessionId);
    renderTransfers();
  }
}

// Native OS drag-and-drop (Tauri v2)
function setDropzoneActive(active) {
  if (state.isDragging === active) return;
  state.isDragging = active;
  dom.dropzone.classList.toggle("dropzone-active", active);
  if (active) {
    dom.dropzoneTitle.textContent = "Lepaskan untuk menambahkan ke antrean";
    dom.dropzoneSubtitle.textContent = "File dan folder akan langsung siap dikirim";
  } else {
    dom.dropzoneTitle.textContent = "Tarik & lepas file atau folder di sini";
    dom.dropzoneSubtitle.textContent =
      "Mendukung banyak file sekaligus dan struktur folder bertingkat";
  }
}

async function setupNativeDragDrop() {
  // Always prevent default browser file navigation on dragover/drop
  window.addEventListener("dragover", (e) => e.preventDefault());
  window.addEventListener("drop", (e) => e.preventDefault());

  const getWebviewWindow = window.__TAURI__?.webviewWindow?.getCurrentWebviewWindow;
  const getWebview = window.__TAURI__?.webview?.getCurrentWebview;

  let webview = null;
  try {
    if (typeof getWebviewWindow === "function") {
      webview = getWebviewWindow();
    }
    if ((!webview || typeof webview.onDragDropEvent !== "function") && typeof getWebview === "function") {
      webview = getWebview();
    }
  } catch (err) {
    console.warn("Gagal mengakses webview untuk drag-and-drop:", err);
  }

  if (!webview || typeof webview.onDragDropEvent !== "function") {
    console.warn("API Tauri onDragDropEvent tidak tersedia.");
    return;
  }

  try {
    await webview.onDragDropEvent((event) => {
      const payload = event?.payload;
      if (!payload) return;

      if (payload.type === "enter" || payload.type === "over") {
        setDropzoneActive(true);
      } else if (payload.type === "leave" || payload.type === "cancel") {
        setDropzoneActive(false);
      } else if (payload.type === "drop") {
        setDropzoneActive(false);
        const paths = Array.isArray(payload.paths) ? payload.paths : [];
        if (paths.length > 0) {
          if (state.mode !== "send") {
            setMode("send");
          }
          const added = addPathsToQueue(paths);
          if (added > 0) {
            showToast(`${added} item ditambahkan ke antrean kirim`, "success", 2800);
          } else {
            showToast("Item sudah ada di antrean", "info", 2400);
          }
        }
      }
    });
  } catch (err) {
    console.error("Gagal mendaftarkan listener onDragDropEvent:", err);
  }
}

// Backend event listeners
async function setupTauriListeners() {
  if (typeof listen !== "function") {
    console.warn("Tauri event.listen tidak tersedia.");
    return;
  }

  await listen("peers-updated", (event) => {
    updatePeers(event.payload);
  });

  await listen("incoming-transfer-request", (event) => {
    const req = event.payload;
    if (!req || !req.session_id) return;
    state.pendingRequests.set(req.session_id, req);
    renderIncomingRequests();
    showToast(
      `Permintaan masuk dari ${req.sender_name || req.sender_ip} (${req.file_count ?? 0} file, ${formatBytes(req.total_bytes)})`,
      "info",
      5000
    );
  });

  await listen("transfer-progress", (event) => {
    const progress = event.payload;
    if (!progress || !progress.session_id) return;

    const status = normalizeStatus(progress.status);
    if (status !== "pending" && state.pendingRequests.has(progress.session_id)) {
      state.pendingRequests.delete(progress.session_id);
      state.expandedRequestFiles.delete(progress.session_id);
      renderIncomingRequests();
    }

    upsertTransfer(progress);
  });

  await listen("transfer-completed", (event) => {
    const data = event.payload;
    if (!data || !data.session_id) return;

    if (state.pendingRequests.has(data.session_id)) {
      state.pendingRequests.delete(data.session_id);
      state.expandedRequestFiles.delete(data.session_id);
      renderIncomingRequests();
    }

    const existing = state.transfers.get(data.session_id) || {};
    const totalFiles = data.file_count ?? existing.total_files ?? 0;
    const totalBytes = data.total_bytes ?? existing.total_bytes ?? 0;
    const direction = data.direction ?? existing.direction ?? "send";
    const peerName = data.peer_name ?? existing.peer_name ?? "Perangkat LAN";

    upsertTransfer({
      ...existing,
      session_id: data.session_id,
      direction,
      peer_name: peerName,
      file_index: totalFiles,
      total_files: totalFiles,
      bytes_transferred: totalBytes,
      total_bytes: totalBytes,
      percent: 100,
      speed_mbps: 0,
      eta_secs: 0,
      save_dir: data.save_dir || existing.save_dir,
      status: "completed",
    });

    const summary = `${totalFiles} file (${formatBytes(totalBytes)})`;
    if (isSendDirection(direction)) {
      showToast(`Pengiriman ke ${peerName} selesai — ${summary}`, "success", 5200);
    } else {
      const dest = data.save_dir ? ` di ${data.save_dir}` : "";
      showToast(`Transfer dari ${peerName} selesai — ${summary}${dest}`, "success", 5600);
    }
  });

  await listen("transfer-error", (event) => {
    const data = event.payload;
    if (!data) return;

    const sid = data.session_id;
    const message = data.message || "Terjadi kesalahan saat transfer.";

    if (sid && state.pendingRequests.has(sid)) {
      state.pendingRequests.delete(sid);
      state.expandedRequestFiles.delete(sid);
      renderIncomingRequests();
    }

    if (sid) {
      const existing = state.transfers.get(sid) || {};
      upsertTransfer({
        ...existing,
        session_id: sid,
        direction: data.direction ?? existing.direction ?? "send",
        peer_name: existing.peer_name || "Perangkat LAN",
        speed_mbps: 0,
        eta_secs: null,
        status: "error",
        error_message: message,
      });
    }

    showToast(message, "error", 6000);
  });
}

// UI event listeners
function bindUIEvents() {
  // Mode tabs
  dom.tabSend.addEventListener("click", () => setMode("send"));
  dom.tabReceive.addEventListener("click", () => setMode("receive"));
  dom.btnModalGoReceive.addEventListener("click", () => setMode("receive"));

  // Pick files
  dom.btnPickFiles.addEventListener("click", async () => {
    try {
      const picked = await safeInvoke("pick_files");
      if (Array.isArray(picked) && picked.length > 0) {
        const added = addPathsToQueue(picked);
        if (added > 0) {
          showToast(`${added} file ditambahkan ke antrean`, "success", 2500);
        } else {
          showToast("File yang dipilih sudah ada di antrean", "info", 2200);
        }
      }
    } catch (err) {
      showToast(`Gagal memilih file: ${extractErrorMessage(err)}`, "error");
    }
  });

  // Pick folder
  dom.btnPickFolder.addEventListener("click", async () => {
    try {
      const picked = await safeInvoke("pick_folder");
      if (typeof picked === "string" && picked.trim()) {
        const added = addPathsToQueue([picked], { markAsFolder: true });
        if (added > 0) {
          showToast(`Folder "${getBaseName(picked)}" ditambahkan ke antrean`, "success", 2500);
        } else {
          showToast("Folder tersebut sudah ada di antrean", "info", 2200);
        }
      }
    } catch (err) {
      showToast(`Gagal memilih folder: ${extractErrorMessage(err)}`, "error");
    }
  });

  // Queue remove item (delegated) & clear all
  dom.queueList.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-remove-index]");
    if (!btn) return;
    const idx = Number(btn.getAttribute("data-remove-index"));
    if (Number.isInteger(idx)) {
      removeQueueItem(idx);
    }
  });
  dom.btnClearQueue.addEventListener("click", clearQueue);

  // Peer card selection (delegated)
  dom.peerList.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-peer-id]");
    if (!btn) return;
    const peerId = btn.getAttribute("data-peer-id");
    state.selectedPeerId = state.selectedPeerId === peerId ? null : peerId;
    renderPeers();
    updateSendButton();
  });

  // Start send
  dom.btnSendNow.addEventListener("click", async () => {
    if (state.isStartingSend || state.queue.length === 0 || !state.selectedPeerId) return;

    const peer = state.peers.find((p) => p.id === state.selectedPeerId);
    const pathsToSend = [...state.queue];
    const peerId = state.selectedPeerId;

    state.isStartingSend = true;
    updateSendButton();

    try {
      const sessionId = await safeInvoke("start_send", { peerId, paths: pathsToSend });
      if (sessionId && !state.transfers.has(sessionId)) {
        upsertTransfer({
          session_id: sessionId,
          direction: "send",
          peer_name: peer?.name || "Penerima",
          current_file: getBaseName(pathsToSend[0]),
          file_index: 0,
          total_files: pathsToSend.length,
          bytes_transferred: 0,
          total_bytes: 0,
          percent: 0,
          speed_mbps: 0,
          eta_secs: null,
          status: "pending",
        });
      }
      clearQueue();
      showToast(`Permintaan kirim dikirim ke ${peer?.name || "penerima"}`, "info", 3200);
    } catch (err) {
      showToast(`Gagal memulai transfer: ${extractErrorMessage(err)}`, "error", 5200);
    } finally {
      state.isStartingSend = false;
      updateSendButton();
    }
  });

  // Copy local IP
  dom.btnCopyIp.addEventListener("click", async () => {
    const ip = state.localInfo.ip;
    if (!ip) return;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(ip);
      } else {
        const temp = document.createElement("textarea");
        temp.value = ip;
        temp.style.position = "fixed";
        temp.style.opacity = "0";
        document.body.appendChild(temp);
        temp.select();
        document.execCommand("copy");
        temp.remove();
      }
      showToast(`IP lokal ${ip} disalin ke clipboard`, "success", 2200);
    } catch {
      showToast("Gagal menyalin IP ke clipboard", "error");
    }
  });

  // Change receive directory
  dom.btnPickReceiveDir.addEventListener("click", async () => {
    try {
      const picked = await safeInvoke("pick_receive_dir");
      if (typeof picked === "string" && picked.trim()) {
        const saved = await safeInvoke("set_receive_dir", { path: picked });
        state.localInfo.receive_dir = saved || picked;
        renderLocalInfo();
        showToast("Folder tujuan simpan diperbarui", "success", 2800);
      }
    } catch (err) {
      showToast(`Gagal mengubah folder tujuan: ${extractErrorMessage(err)}`, "error");
    }
  });

  // Toggle auto-accept
  dom.toggleAutoAccept.addEventListener("click", async () => {
    const nextEnabled = !Boolean(state.localInfo.auto_accept);
    dom.toggleAutoAccept.disabled = true;
    try {
      const confirmed = await safeInvoke("set_auto_accept", { enabled: nextEnabled });
      state.localInfo.auto_accept = Boolean(confirmed);
      renderLocalInfo();
      showToast(
        state.localInfo.auto_accept
          ? "Auto-Accept diaktifkan"
          : "Auto-Accept dinonaktifkan",
        "info",
        2400
      );
    } catch (err) {
      showToast(`Gagal mengubah Auto-Accept: ${extractErrorMessage(err)}`, "error");
    } finally {
      dom.toggleAutoAccept.disabled = false;
    }
  });

  // Incoming transfer request actions (both Receive tab list & Send tab modal)
  const onIncomingClick = (e) => {
    const btn = e.target.closest("[data-request-action]");
    if (!btn) return;
    const action = btn.getAttribute("data-request-action");
    const sessionId = btn.getAttribute("data-session-id");
    handleIncomingRequestAction(action, sessionId);
  };
  dom.incomingRequestsList.addEventListener("click", onIncomingClick);
  dom.incomingModalContent.addEventListener("click", onIncomingClick);

  // Transfer panel actions (delegated)
  dom.transferList.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-transfer-action]");
    if (!btn) return;
    const action = btn.getAttribute("data-transfer-action");
    const sessionId = btn.getAttribute("data-session-id");
    handleTransferAction(action, sessionId);
  });

  // Clear finished transfers
  dom.btnClearFinished.addEventListener("click", () => {
    for (const [sid, t] of Array.from(state.transfers.entries())) {
      if (isFinishedStatus(normalizeStatus(t.status))) {
        state.transfers.delete(sid);
      }
    }
    renderTransfers();
  });
}

// Init
async function init() {
  bindUIEvents();
  setMode("send");
  renderQueue();
  renderPeers();
  renderIncomingRequests();
  renderTransfers();
  updateSendButton();

  await setupNativeDragDrop();
  await setupTauriListeners();

  if (typeof invoke !== "function") {
    dom.headerDeviceName.textContent = "Preview Mode";
    dom.headerDeviceAddr.textContent = "No Tauri IPC";
    return;
  }

  try {
    const info = await safeInvoke("get_local_info");
    if (info && typeof info === "object") {
      state.localInfo = { ...state.localInfo, ...info };
      renderLocalInfo();
    }
  } catch (err) {
    showToast(`Gagal memuat info perangkat lokal: ${extractErrorMessage(err)}`, "error");
  }

  try {
    const peers = await safeInvoke("get_peers");
    updatePeers(peers);
  } catch (err) {
    console.warn("Gagal memuat daftar peer awal:", err);
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", init);
} else {
  init();
}
