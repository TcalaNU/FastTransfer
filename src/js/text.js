// Separate OS Text Window controller (strictly DOM textContent/createElement, zero innerHTML with peer/user data)

import { extractErrorMessage, formatClockTime } from "./format.js";

const invoke = window.__TAURI__?.core?.invoke;
const listen = window.__TAURI__?.event?.listen;

const MAX_TEXT_CHARS = 10_000;

const dom = {
  deviceCount: document.getElementById("text-device-count"),
  threadEmpty: document.getElementById("text-thread-empty"),
  threadList: document.getElementById("text-thread-list"),
  noSelection: document.getElementById("text-no-selection"),
  chatPane: document.getElementById("text-chat-pane"),
  headerIcon: document.getElementById("text-header-icon"),
  headerName: document.getElementById("text-header-name"),
  headerStatus: document.getElementById("text-header-status"),
  headerSub: document.getElementById("text-header-sub"),
  btnToggleBlock: document.getElementById("btn-toggle-block"),
  btnClearChat: document.getElementById("btn-clear-chat"),
  messagesScroll: document.getElementById("text-messages-scroll"),
  messagesEmpty: document.getElementById("text-messages-empty"),
  messagesList: document.getElementById("text-messages-list"),
  composerBanner: document.getElementById("text-composer-banner"),
  sendError: document.getElementById("text-send-error"),
  textInput: document.getElementById("text-input"),
  charCounter: document.getElementById("text-char-counter"),
  btnSendText: document.getElementById("btn-send-text"),
  btnSendTextLabel: document.getElementById("btn-send-text-label"),
};

const state = {
  localId: "",
  peers: [],
  mobileClients: [],
  snapshot: {
    selected_device_id: null,
    total_unread: 0,
    threads: [],
    messages_by_device: {},
  },
  selectedDeviceId: null,
  lastServerSelectedId: null,
  blockedOverrides: new Map(),
  isSending: false,
  isTogglingBlock: false,
  isClearing: false,
  copiedMessageId: null,
  copyResetTimer: null,
  unlistenFns: [],
};

function hasInvoke() {
  return typeof invoke === "function";
}

async function safeInvoke(command, args) {
  if (!hasInvoke()) {
    throw new Error("Tauri IPC tidak tersedia di lingkungan ini.");
  }
  return args !== undefined ? invoke(command, args) : invoke(command);
}

function createSvgElement(kind, className) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("class", className);
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.9");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");

  if (kind === "mobile") {
    const rect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    rect.setAttribute("x", "5");
    rect.setAttribute("y", "2");
    rect.setAttribute("width", "14");
    rect.setAttribute("height", "20");
    rect.setAttribute("rx", "2");
    rect.setAttribute("ry", "2");
    const line = document.createElementNS("http://www.w3.org/2000/svg", "line");
    line.setAttribute("x1", "12");
    line.setAttribute("y1", "18");
    line.setAttribute("x2", "12.01");
    line.setAttribute("y2", "18");
    svg.appendChild(rect);
    svg.appendChild(line);
  } else {
    const rect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    rect.setAttribute("x", "2");
    rect.setAttribute("y", "3");
    rect.setAttribute("width", "20");
    rect.setAttribute("height", "14");
    rect.setAttribute("rx", "2");
    rect.setAttribute("ry", "2");
    const l1 = document.createElementNS("http://www.w3.org/2000/svg", "line");
    l1.setAttribute("x1", "8");
    l1.setAttribute("y1", "21");
    l1.setAttribute("x2", "16");
    l1.setAttribute("y2", "21");
    const l2 = document.createElementNS("http://www.w3.org/2000/svg", "line");
    l2.setAttribute("x1", "12");
    l2.setAttribute("y1", "17");
    l2.setAttribute("x2", "12");
    l2.setAttribute("y2", "21");
    svg.appendChild(rect);
    svg.appendChild(l1);
    svg.appendChild(l2);
  }
  return svg;
}

function buildMergedDevices() {
  const map = new Map();

  for (const peer of state.peers) {
    if (!peer || !peer.id || (state.localId && peer.id === state.localId)) continue;
    const caps = Array.isArray(peer.capabilities) ? peer.capabilities : [];
    map.set(peer.id, {
      device_id: peer.id,
      device_name: peer.name || "Perangkat PC",
      device_kind: "pc",
      ip: peer.ip || "",
      online: true,
      supportsText: caps.includes("text-v1"),
      unread_count: 0,
      blocked: state.blockedOverrides.get(peer.id) ?? false,
      last_message_preview: null,
      last_activity_unix: 0,
    });
  }

  for (const client of state.mobileClients) {
    if (!client || !client.client_id || client.status !== "approved") continue;
    map.set(client.client_id, {
      device_id: client.client_id,
      device_name: client.device_label || "Perangkat HP",
      device_kind: "mobile",
      ip: client.peer_ip || "",
      online: true,
      supportsText: true,
      unread_count: 0,
      blocked: state.blockedOverrides.get(client.client_id) ?? false,
      last_message_preview: null,
      last_activity_unix: 0,
    });
  }

  const threads = Array.isArray(state.snapshot?.threads) ? state.snapshot.threads : [];
  for (const t of threads) {
    if (!t || !t.device_id) continue;
    const existing = map.get(t.device_id);
    const blocked = Boolean(t.blocked);
    state.blockedOverrides.set(t.device_id, blocked);

    if (existing) {
      if (!existing.device_name && t.device_name) existing.device_name = t.device_name;
      if (!existing.ip && t.ip) existing.ip = t.ip;
      existing.unread_count = Number(t.unread_count) || 0;
      existing.blocked = blocked;
      existing.last_message_preview = t.last_message_preview || null;
      existing.last_activity_unix = Number(t.last_activity_unix) || 0;
    } else {
      map.set(t.device_id, {
        device_id: t.device_id,
        device_name: t.device_name || (t.device_kind === "mobile" ? "Perangkat HP" : "Perangkat PC"),
        device_kind: t.device_kind === "mobile" ? "mobile" : "pc",
        ip: t.ip || "",
        online: false,
        supportsText: true,
        unread_count: Number(t.unread_count) || 0,
        blocked,
        last_message_preview: t.last_message_preview || null,
        last_activity_unix: Number(t.last_activity_unix) || 0,
      });
    }
  }

  const list = Array.from(map.values()).sort((a, b) => {
    if (a.online !== b.online) return a.online ? -1 : 1;
    if (a.last_activity_unix !== b.last_activity_unix) {
      return b.last_activity_unix - a.last_activity_unix;
    }
    return String(a.device_name).localeCompare(String(b.device_name), undefined, {
      sensitivity: "base",
    });
  });

  return { map, list };
}

function getDeviceStatusInfo(device) {
  if (device.blocked) {
    return {
      label: "Diblokir",
      dotClass: "bg-rose-400",
      pillClass: "bg-rose-500/15 text-rose-300 border border-rose-500/35",
      canSend: false,
      reason: "Perangkat ini diblokir. Buka blokir terlebih dahulu untuk mengirim atau menerima teks.",
    };
  }
  if (!device.online) {
    return {
      label: "Offline",
      dotClass: "bg-slate-500",
      pillClass: "bg-slate-800 text-slate-400 border border-slate-700/70",
      canSend: false,
      reason: "Perangkat sedang offline. Riwayat pesan di sesi ini tetap dapat dibaca dan disalin.",
    };
  }
  if (device.device_kind === "pc" && !device.supportsText) {
    return {
      label: "Versi Lama",
      dotClass: "bg-amber-400",
      pillClass: "bg-amber-500/15 text-amber-300 border border-amber-500/35",
      canSend: false,
      reason: "Perangkat PC ini memakai versi lama yang belum mendukung fitur Kirim Teks.",
    };
  }
  if (device.device_kind === "mobile") {
    return {
      label: "HP Terhubung",
      dotClass: "bg-emerald-400",
      pillClass: "bg-emerald-500/15 text-emerald-300 border border-emerald-500/25",
      canSend: true,
      reason: "",
    };
  }
  return {
    label: "Online",
    dotClass: "bg-emerald-400",
    pillClass: "bg-emerald-500/15 text-emerald-300 border border-emerald-500/25",
    canSend: true,
    reason: "",
  };
}

function renderSidebar(devices) {
  if (dom.deviceCount) {
    dom.deviceCount.textContent = String(devices.length);
  }

  const hasDevices = devices.length > 0;
  dom.threadEmpty?.classList.toggle("hidden", hasDevices);
  dom.threadList?.classList.toggle("hidden", !hasDevices);
  if (!dom.threadList) return;

  dom.threadList.replaceChildren();
  if (!hasDevices) return;

  const frag = document.createDocumentFragment();
  for (const dev of devices) {
    const selected = dev.device_id === state.selectedDeviceId;
    const statusInfo = getDeviceStatusInfo(dev);

    const btn = document.createElement("button");
    btn.type = "button";
    btn.setAttribute("role", "option");
    btn.setAttribute("aria-selected", String(selected));
    btn.dataset.deviceId = dev.device_id;
    btn.className = selected
      ? "w-full text-left p-2.5 rounded-xl bg-indigo-600/15 border border-indigo-500/80 ring-1 ring-indigo-500/40 transition-colors flex items-start gap-2.5"
      : "w-full text-left p-2.5 rounded-xl bg-slate-900/60 border border-slate-800/80 hover:border-slate-700 hover:bg-slate-900/95 transition-colors flex items-start gap-2.5";

    const iconBox = document.createElement("div");
    iconBox.className = selected
      ? "relative w-8 h-8 rounded-lg bg-indigo-500/25 border border-indigo-400/40 text-indigo-300 flex items-center justify-center shrink-0 mt-0.5"
      : "relative w-8 h-8 rounded-lg bg-slate-900 border border-slate-800 text-slate-400 flex items-center justify-center shrink-0 mt-0.5";
    iconBox.appendChild(createSvgElement(dev.device_kind, "w-4 h-4"));

    const dot = document.createElement("span");
    dot.className = `absolute -bottom-0.5 -right-0.5 w-2.5 h-2.5 rounded-full ${statusInfo.dotClass} ring-2 ring-slate-900`;
    iconBox.appendChild(dot);

    const info = document.createElement("div");
    info.className = "flex-1 min-w-0";

    const topRow = document.createElement("div");
    topRow.className = "flex items-center justify-between gap-1.5 min-w-0";

    const nameEl = document.createElement("p");
    nameEl.className = "text-xs font-semibold text-slate-100 truncate";
    nameEl.textContent = dev.device_name;
    topRow.appendChild(nameEl);

    if (dev.unread_count > 0) {
      const unreadPill = document.createElement("span");
      unreadPill.className =
        "px-1.5 py-0.5 rounded-full text-[10px] font-semibold bg-indigo-500 text-white shrink-0 tabular-nums";
      unreadPill.textContent = dev.unread_count > 99 ? "99+" : String(dev.unread_count);
      topRow.appendChild(unreadPill);
    } else if (dev.online && dev.device_kind === "pc" && !dev.supportsText) {
      const legacyPill = document.createElement("span");
      legacyPill.className =
        "px-1.5 py-0.5 rounded text-[10px] font-medium bg-amber-500/15 text-amber-300 border border-amber-500/30 shrink-0";
      legacyPill.textContent = "Lama";
      topRow.appendChild(legacyPill);
    } else if (dev.blocked) {
      const blkPill = document.createElement("span");
      blkPill.className =
        "px-1.5 py-0.5 rounded text-[10px] font-medium bg-rose-500/15 text-rose-300 border border-rose-500/30 shrink-0";
      blkPill.textContent = "Blokir";
      topRow.appendChild(blkPill);
    }

    const subEl = document.createElement("p");
    subEl.className = "text-[10px] font-mono text-slate-400 truncate mt-0.5";
    const kindLabel = dev.device_kind === "mobile" ? "HP Browser" : "PC";
    subEl.textContent = dev.ip ? `${kindLabel} • ${dev.ip}` : kindLabel;

    info.appendChild(topRow);
    info.appendChild(subEl);

    if (dev.last_message_preview) {
      const previewEl = document.createElement("p");
      previewEl.className = "text-[11px] text-slate-400 truncate mt-1";
      previewEl.textContent = dev.last_message_preview;
      info.appendChild(previewEl);
    }

    btn.appendChild(iconBox);
    btn.appendChild(info);
    frag.appendChild(btn);
  }

  dom.threadList.appendChild(frag);
}

async function copyMessageText(text, messageId) {
  let copied = false;
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      copied = true;
    } catch {
      copied = false;
    }
  }
  if (!copied) {
    const temp = document.createElement("textarea");
    temp.value = text;
    temp.setAttribute("readonly", "");
    temp.style.position = "fixed";
    temp.style.opacity = "0";
    document.body.appendChild(temp);
    temp.select();
    try {
      copied = document.execCommand("copy");
    } catch {
      copied = false;
    }
    temp.remove();
  }

  if (!copied) return;

  state.copiedMessageId = messageId;
  if (state.copyResetTimer) {
    window.clearTimeout(state.copyResetTimer);
  }
  updateCopyButtonsUI();
  state.copyResetTimer = window.setTimeout(() => {
    state.copiedMessageId = null;
    state.copyResetTimer = null;
    updateCopyButtonsUI();
  }, 1500);
}

function updateCopyButtonsUI() {
  if (!dom.messagesList) return;
  const buttons = dom.messagesList.querySelectorAll("[data-copy-msg-id]");
  for (const btn of buttons) {
    const msgId = btn.dataset.copyMsgId;
    const isCopied = Boolean(msgId && msgId === state.copiedMessageId);
    btn.textContent = isCopied ? "Tersalin ✓" : "Salin";
    btn.className = isCopied
      ? "px-2 py-0.5 rounded-md text-[10px] font-semibold bg-emerald-500/20 text-emerald-300 border border-emerald-500/35 transition-colors"
      : "px-2 py-0.5 rounded-md text-[10px] font-medium bg-slate-800/90 hover:bg-slate-700 text-slate-300 border border-slate-700/80 transition-colors";
  }
}

function renderMessages(messages, { scrollToBottom = false } = {}) {
  const scrollEl = dom.messagesScroll;
  const wasNearBottom = scrollEl
    ? scrollEl.scrollHeight - scrollEl.scrollTop - scrollEl.clientHeight < 48
    : true;

  const hasMessages = Array.isArray(messages) && messages.length > 0;
  dom.messagesEmpty?.classList.toggle("hidden", hasMessages);
  dom.messagesList?.classList.toggle("hidden", !hasMessages);

  if (!dom.messagesList) return;
  dom.messagesList.replaceChildren();

  if (!hasMessages) return;

  const frag = document.createDocumentFragment();
  for (const msg of messages) {
    const isOutgoing = msg.direction === "outgoing";

    const row = document.createElement("div");
    row.className = isOutgoing ? "flex justify-end" : "flex justify-start";

    const bubble = document.createElement("div");
    bubble.className = isOutgoing
      ? "max-w-[78%] rounded-2xl rounded-br-sm px-3.5 py-2.5 bg-indigo-600/25 border border-indigo-500/40 text-slate-100 space-y-1.5"
      : "max-w-[78%] rounded-2xl rounded-bl-sm px-3.5 py-2.5 bg-slate-800/90 border border-slate-700/80 text-slate-100 space-y-1.5";

    const bodyEl = document.createElement("p");
    bodyEl.className = "text-xs leading-relaxed whitespace-pre-wrap break-words select-text";
    bodyEl.textContent = String(msg.text ?? "");

    const metaRow = document.createElement("div");
    metaRow.className = "flex items-center justify-between gap-3 pt-0.5";

    const timeEl = document.createElement("span");
    timeEl.className = "text-[10px] font-mono text-slate-400 tabular-nums";
    timeEl.textContent = formatClockTime(msg.sent_at_unix);

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.dataset.copyMsgId = msg.id;
    const isCopied = Boolean(msg.id && msg.id === state.copiedMessageId);
    copyBtn.textContent = isCopied ? "Tersalin ✓" : "Salin";
    copyBtn.className = isCopied
      ? "px-2 py-0.5 rounded-md text-[10px] font-semibold bg-emerald-500/20 text-emerald-300 border border-emerald-500/35 transition-colors"
      : "px-2 py-0.5 rounded-md text-[10px] font-medium bg-slate-800/90 hover:bg-slate-700 text-slate-300 border border-slate-700/80 transition-colors";
    copyBtn.addEventListener("click", () => {
      void copyMessageText(String(msg.text ?? ""), msg.id);
    });

    metaRow.appendChild(timeEl);
    metaRow.appendChild(copyBtn);

    bubble.appendChild(bodyEl);
    bubble.appendChild(metaRow);
    row.appendChild(bubble);
    frag.appendChild(row);
  }

  dom.messagesList.appendChild(frag);

  if (scrollEl && (scrollToBottom || wasNearBottom)) {
    scrollEl.scrollTop = scrollEl.scrollHeight;
  }
}

function updateComposerState(selectedDevice) {
  const rawText = dom.textInput ? dom.textInput.value : "";
  const charCount = Array.from(rawText).length;
  const trimmedNonEmpty = rawText.trim().length > 0;

  if (dom.charCounter) {
    dom.charCounter.textContent = `${charCount.toLocaleString("id-ID")} / 10.000`;
    dom.charCounter.className =
      charCount > MAX_TEXT_CHARS
        ? "font-mono text-rose-400 tabular-nums shrink-0"
        : "font-mono text-slate-400 tabular-nums shrink-0";
  }

  if (!selectedDevice) {
    if (dom.textInput) dom.textInput.disabled = true;
    if (dom.btnSendText) dom.btnSendText.disabled = true;
    dom.composerBanner?.classList.add("hidden");
    return;
  }

  const statusInfo = getDeviceStatusInfo(selectedDevice);
  const composerEnabled = statusInfo.canSend && !state.isSending;

  if (dom.textInput) {
    dom.textInput.disabled = !statusInfo.canSend;
  }

  if (dom.composerBanner) {
    if (!statusInfo.canSend && statusInfo.reason) {
      dom.composerBanner.className = selectedDevice.blocked
        ? "shrink-0 mx-4 mb-2 px-3 py-2 rounded-xl border bg-rose-500/15 border-rose-500/35 text-rose-300 text-[11px] flex items-center gap-2"
        : "shrink-0 mx-4 mb-2 px-3 py-2 rounded-xl border bg-amber-500/15 border-amber-500/30 text-amber-300 text-[11px] flex items-center gap-2";
      dom.composerBanner.textContent = statusInfo.reason;
      dom.composerBanner.classList.remove("hidden");
    } else {
      dom.composerBanner.textContent = "";
      dom.composerBanner.classList.add("hidden");
    }
  }

  if (dom.btnSendText && dom.btnSendTextLabel) {
    dom.btnSendTextLabel.textContent = state.isSending ? "Mengirim..." : "Kirim";
    dom.btnSendText.disabled =
      !composerEnabled || !trimmedNonEmpty || charCount > MAX_TEXT_CHARS;
  }
}

function showSendError(message) {
  if (!dom.sendError) return;
  if (!message) {
    dom.sendError.textContent = "";
    dom.sendError.classList.add("hidden");
    return;
  }
  dom.sendError.textContent = message;
  dom.sendError.classList.remove("hidden");
}

function renderAll({ scrollToBottom = false } = {}) {
  const { map, list } = buildMergedDevices();

  if (state.selectedDeviceId && !map.has(state.selectedDeviceId)) {
    state.selectedDeviceId = null;
  }

  renderSidebar(list);

  const selectedDevice = state.selectedDeviceId ? map.get(state.selectedDeviceId) || null : null;
  const hasSelection = Boolean(selectedDevice);

  dom.noSelection?.classList.toggle("hidden", hasSelection);
  dom.chatPane?.classList.toggle("hidden", !hasSelection);

  if (!selectedDevice) {
    updateComposerState(null);
    return;
  }

  const statusInfo = getDeviceStatusInfo(selectedDevice);
  const messages = Array.isArray(state.snapshot?.messages_by_device?.[selectedDevice.device_id])
    ? state.snapshot.messages_by_device[selectedDevice.device_id]
    : [];

  if (dom.headerIcon) {
    dom.headerIcon.replaceChildren(createSvgElement(selectedDevice.device_kind, "w-4 h-4"));
  }
  if (dom.headerName) {
    dom.headerName.textContent = selectedDevice.device_name;
  }
  if (dom.headerStatus) {
    dom.headerStatus.textContent = statusInfo.label;
    dom.headerStatus.className = `inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-semibold shrink-0 ${statusInfo.pillClass}`;
  }
  if (dom.headerSub) {
    const kindLabel = selectedDevice.device_kind === "mobile" ? "HP Browser" : "PC LAN";
    dom.headerSub.textContent = selectedDevice.ip
      ? `${kindLabel} • ${selectedDevice.ip}`
      : kindLabel;
  }

  if (dom.btnToggleBlock) {
    const showBlock = selectedDevice.device_kind === "pc";
    dom.btnToggleBlock.classList.toggle("hidden", !showBlock);
    dom.btnToggleBlock.disabled = state.isTogglingBlock;
    if (selectedDevice.blocked) {
      dom.btnToggleBlock.textContent = "Buka Blokir";
      dom.btnToggleBlock.className =
        "px-2.5 py-1.5 rounded-lg text-[11px] font-medium bg-emerald-600/90 hover:bg-emerald-500 text-white transition-colors shrink-0 disabled:opacity-40 disabled:cursor-not-allowed";
    } else {
      dom.btnToggleBlock.textContent = "Blokir";
      dom.btnToggleBlock.className =
        "px-2.5 py-1.5 rounded-lg text-[11px] font-medium bg-slate-800 hover:bg-rose-500/20 hover:text-rose-300 hover:border-rose-500/40 text-slate-300 border border-slate-700/80 transition-colors shrink-0 disabled:opacity-40 disabled:cursor-not-allowed";
    }
  }

  if (dom.btnClearChat) {
    dom.btnClearChat.disabled = state.isClearing || messages.length === 0;
  }

  renderMessages(messages, { scrollToBottom });
  updateComposerState(selectedDevice);
}

function applySnapshot(snapshot, { scrollToBottom = false } = {}) {
  if (!snapshot || typeof snapshot !== "object") return;
  state.snapshot = snapshot;
  const serverSelected = snapshot.selected_device_id ?? null;
  if (serverSelected && serverSelected !== state.lastServerSelectedId) {
    state.selectedDeviceId = serverSelected;
  } else if (!state.selectedDeviceId && serverSelected) {
    state.selectedDeviceId = serverSelected;
  }
  state.lastServerSelectedId = serverSelected;
  renderAll({ scrollToBottom });
}

async function selectThread(deviceId) {
  if (!deviceId) return;
  state.selectedDeviceId = deviceId;
  showSendError("");
  renderAll({ scrollToBottom: true });

  if (hasInvoke()) {
    try {
      const snap = await safeInvoke("select_text_thread", { deviceId });
      if (snap) applySnapshot(snap, { scrollToBottom: true });
    } catch (err) {
      showSendError(extractErrorMessage(err));
    }
  }

  if (dom.textInput && !dom.textInput.disabled) {
    dom.textInput.focus();
  }
}

async function handleSend() {
  if (state.isSending || !state.selectedDeviceId || !dom.textInput) return;

  const { map } = buildMergedDevices();
  const device = map.get(state.selectedDeviceId);
  if (!device) return;

  const statusInfo = getDeviceStatusInfo(device);
  if (!statusInfo.canSend) return;

  const text = dom.textInput.value;
  const charCount = Array.from(text).length;
  if (text.trim().length === 0 || charCount > MAX_TEXT_CHARS) return;

  state.isSending = true;
  showSendError("");
  updateComposerState(device);

  try {
    const snap = await safeInvoke("send_text_message", {
      deviceId: device.device_id,
      deviceKind: device.device_kind,
      text,
    });
    dom.textInput.value = "";
    if (snap) {
      applySnapshot(snap, { scrollToBottom: true });
    } else {
      renderAll({ scrollToBottom: true });
    }
    dom.textInput.focus();
  } catch (err) {
    showSendError(`Gagal mengirim teks: ${extractErrorMessage(err)}`);
  } finally {
    state.isSending = false;
    const updated = buildMergedDevices().map.get(state.selectedDeviceId) || null;
    updateComposerState(updated);
  }
}

async function handleToggleBlock() {
  if (state.isTogglingBlock || !state.selectedDeviceId) return;
  const { map } = buildMergedDevices();
  const device = map.get(state.selectedDeviceId);
  if (!device || device.device_kind !== "pc") return;

  const nextBlocked = !device.blocked;
  state.isTogglingBlock = true;
  showSendError("");
  renderAll();

  try {
    state.blockedOverrides.set(device.device_id, nextBlocked);
    const snap = await safeInvoke("set_text_peer_blocked", {
      deviceId: device.device_id,
      blocked: nextBlocked,
    });
    if (snap) {
      applySnapshot(snap);
    } else {
      renderAll();
    }
  } catch (err) {
    state.blockedOverrides.set(device.device_id, device.blocked);
    showSendError(`Gagal mengubah status blokir: ${extractErrorMessage(err)}`);
  } finally {
    state.isTogglingBlock = false;
    renderAll();
  }
}

async function handleClearChat() {
  if (state.isClearing || !state.selectedDeviceId) return;
  const deviceId = state.selectedDeviceId;

  state.isClearing = true;
  showSendError("");
  renderAll();

  try {
    const snap = await safeInvoke("clear_text_thread", { deviceId });
    if (snap) {
      applySnapshot(snap);
    } else {
      renderAll();
    }
  } catch (err) {
    showSendError(`Gagal membersihkan chat: ${extractErrorMessage(err)}`);
  } finally {
    state.isClearing = false;
    renderAll();
  }
}

function cleanup() {
  while (state.unlistenFns.length > 0) {
    const fn = state.unlistenFns.pop();
    try {
      if (typeof fn === "function") fn();
    } catch {
      // Ignore cleanup errors
    }
  }
  if (state.copyResetTimer) {
    window.clearTimeout(state.copyResetTimer);
    state.copyResetTimer = null;
  }
}

function bindEvents() {
  window.addEventListener("beforeunload", cleanup);

  window.addEventListener("focus", () => {
    if (!state.selectedDeviceId || !hasInvoke()) return;
    const { map } = buildMergedDevices();
    const dev = map.get(state.selectedDeviceId);
    if (dev && dev.unread_count > 0) {
      void safeInvoke("select_text_thread", { deviceId: state.selectedDeviceId })
        .then((snap) => {
          if (snap) applySnapshot(snap);
        })
        .catch(() => {});
    }
  });

  dom.threadList?.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-device-id]");
    if (!btn) return;
    const deviceId = btn.dataset.deviceId;
    if (deviceId) void selectThread(deviceId);
  });

  dom.btnToggleBlock?.addEventListener("click", () => void handleToggleBlock());
  dom.btnClearChat?.addEventListener("click", () => void handleClearChat());
  dom.btnSendText?.addEventListener("click", () => void handleSend());

  dom.textInput?.addEventListener("input", () => {
    showSendError("");
    const { map } = buildMergedDevices();
    const dev = state.selectedDeviceId ? map.get(state.selectedDeviceId) || null : null;
    updateComposerState(dev);
  });

  dom.textInput?.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      void handleSend();
    }
  });
}

async function setupListeners() {
  if (typeof listen !== "function") return;

  const register = async (name, handler) => {
    const unlisten = await listen(name, handler);
    if (typeof unlisten === "function") {
      state.unlistenFns.push(unlisten);
    }
  };

  await register("text-chat-updated", (event) => {
    applySnapshot(event.payload, { scrollToBottom: false });
  });

  await register("peers-updated", (event) => {
    state.peers = Array.isArray(event.payload) ? event.payload : [];
    renderAll();
  });

  await register("mobile-portal-updated", (event) => {
    const clients = event.payload?.clients;
    state.mobileClients = Array.isArray(clients) ? clients : [];
    renderAll();
  });
}

async function init() {
  bindEvents();
  renderAll();

  try {
    await setupListeners();
  } catch (err) {
    showSendError(`Gagal menyiapkan listener Tauri: ${extractErrorMessage(err)}`);
  }

  if (!hasInvoke()) return;

  const [localRes, peersRes, mobileRes, chatRes] = await Promise.allSettled([
    safeInvoke("get_local_info"),
    safeInvoke("get_peers"),
    safeInvoke("get_mobile_portal_status"),
    safeInvoke("get_text_chat_snapshot"),
  ]);

  if (localRes.status === "fulfilled" && localRes.value?.id) {
    state.localId = localRes.value.id;
  }
  if (peersRes.status === "fulfilled") {
    const p = peersRes.value;
    state.peers = Array.isArray(p?.items) ? p.items : Array.isArray(p) ? p : [];
  }
  if (mobileRes.status === "fulfilled") {
    const clients = mobileRes.value?.clients;
    state.mobileClients = Array.isArray(clients) ? clients : [];
  }
  if (chatRes.status === "fulfilled" && chatRes.value) {
    applySnapshot(chatRes.value, { scrollToBottom: true });
  } else {
    renderAll();
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", init);
} else {
  init();
}
