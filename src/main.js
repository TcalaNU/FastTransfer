// FastTransfer v2 frontend entry point (native ES modules, offline-ready)
// Author: TcalaNU (https://github.com/TcalaNU)

import {
  extractErrorMessage,
  formatBytes,
  getBaseName,
  isFinishedStatus,
  isSendDirection,
  normalizedDirection,
  normalizePathKey,
  normalizeStatus,
  transferKey,
} from "./js/format.js";
import { addBoundedTombstone, dom, hasInvoke, listen, safeInvoke, state } from "./js/state.js";
import {
  handleTransferAction,
  renderTransfersNow,
  showToast,
  upsertTransfer,
} from "./js/transfers.js";
import {
  addMobileSharedPaths,
  addPathsToQueue,
  clearQueue,
  handleIncomingRequestAction,
  handleMobileBatchAction,
  handleMobileClientAction,
  openTextWindow,
  removePendingRequestLocal,
  removeQueueItem,
  removeSpecificPathsFromQueue,
  renderIncomingModal,
  renderIncomingRequests,
  renderLocalInfo,
  renderMobileShareList,
  renderPeers,
  renderQueue,
  setMode,
  startMobilePortal,
  stopMobilePortal,
  syncMobileSharedPaths,
  trapModalFocus,
  updateDiscoveryStatusUI,
  updateMobilePortalUI,
  updatePeers,
  updateSendButton,
  updateTextChatBadge,
} from "./js/ui.js";

function isDropAllowed() {
  if (
    !dom.incomingModal.classList.contains("hidden") ||
    !dom.exitConfirmModal.classList.contains("hidden")
  ) {
    return false;
  }
  if (state.mode === "send") return !state.isStartingSend;
  if (state.mode === "mobile") return !state.isSyncingMobileShare;
  return false;
}

function setDropzoneActive(active) {
  if (state.isDragging === active) return;
  state.isDragging = active;

  if (!active) {
    dom.dropzone.classList.remove("dropzone-active");
    dom.dropzoneTitle.textContent = "Tarik & lepas file atau folder di sini";
    dom.dropzoneSubtitle.textContent =
      "Mendukung banyak file sekaligus dan struktur folder bertingkat";
    dom.mobileDropzone?.classList.remove("dropzone-active");
    if (dom.mobileDropzoneTitle) {
      dom.mobileDropzoneTitle.textContent = "Bagikan File atau Folder ke HP";
    }
    if (dom.mobileDropzoneSubtitle) {
      dom.mobileDropzoneSubtitle.textContent =
        "File yang Anda pilih di sini bisa langsung diunduh satu per satu dari browser HP.";
    }
    return;
  }

  if (state.mode === "mobile" && dom.mobileDropzone) {
    dom.mobileDropzone.classList.add("dropzone-active");
    if (dom.mobileDropzoneTitle) {
      dom.mobileDropzoneTitle.textContent = "Lepaskan untuk membagikan ke HP";
    }
    if (dom.mobileDropzoneSubtitle) {
      dom.mobileDropzoneSubtitle.textContent = "File siap diunduh dari browser HP";
    }
  } else if (state.mode === "send") {
    dom.dropzone.classList.add("dropzone-active");
    dom.dropzoneTitle.textContent = "Lepaskan untuk menambahkan ke antrean";
    dom.dropzoneSubtitle.textContent = "File dan folder akan langsung siap dikirim";
  }
}

async function setupNativeDragDrop() {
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
    return;
  }

  try {
    const unlistenDrop = await webview.onDragDropEvent((event) => {
      const payload = event?.payload;
      if (!payload) return;
      if (payload.type === "enter" || payload.type === "over") {
        setDropzoneActive(isDropAllowed());
      } else if (payload.type === "leave" || payload.type === "cancel" || payload.type === "drop") {
        setDropzoneActive(false);
      }
    });
    if (typeof unlistenDrop === "function") {
      state.unlistenFns.push(unlistenDrop);
    }
  } catch (err) {
    console.error("Gagal mendaftarkan listener onDragDropEvent:", err);
  }
}

function cleanupListeners() {
  while (state.unlistenFns.length > 0) {
    const fn = state.unlistenFns.pop();
    try {
      if (typeof fn === "function") fn();
    } catch {
      // Ignore cleanup errors on unload
    }
  }
  if (state.transferRenderRaf !== null) {
    window.cancelAnimationFrame(state.transferRenderRaf);
    state.transferRenderRaf = null;
  }
  if (state.modalSafetyTimer !== null) {
    window.clearTimeout(state.modalSafetyTimer);
    state.modalSafetyTimer = null;
  }
  state.modalSafetyLockActive = false;
  state.listenersInitialized = false;
}

async function setupTauriListeners() {
  if (typeof listen !== "function" || state.listenersInitialized) {
    return;
  }

  const register = async (eventName, handler) => {
    const unlisten = await listen(eventName, handler);
    if (typeof unlisten === "function") {
      state.unlistenFns.push(unlisten);
    }
  };

  try {
    await register("peers-updated", (event) => {
      state.peerEventSeq += 1;
      updatePeers(event.payload);
    });

    await register("local-info-updated", (event) => {
      const updated = event.payload;
      if (!updated || typeof updated !== "object") return;
      state.localInfo = { ...state.localInfo, ...updated };
      renderLocalInfo();
    });

    await register("discovery-status-updated", (event) => {
      const st = event.payload;
      updateDiscoveryStatusUI(st);
      if (st?.udp_degraded && st?.message) {
        showToast(st.message, "warning", 5200);
      }
    });

    await register("mobile-portal-updated", (event) => {
      updateMobilePortalUI(event.payload);
    });

    await register("text-chat-updated", (event) => {
      updateTextChatBadge(event.payload);
    });

    await register("text-message-toast", (event) => {
      showTextMessageToast(event.payload);
    });

    await register("native-files-dropped", async (event) => {
      if (
        (state.mode !== "send" && state.mode !== "mobile") ||
        !dom.incomingModal.classList.contains("hidden") ||
        !dom.exitConfirmModal.classList.contains("hidden")
      ) {
        return;
      }

      const items = Array.isArray(event.payload) ? event.payload : [];
      if (items.length === 0) return;

      const validPaths = [];
      const folderPaths = [];
      for (const item of items) {
        if (item && typeof item.path === "string" && item.path.trim()) {
          validPaths.push(item.path);
          if (item.is_dir) {
            folderPaths.push(item.path);
          }
        }
      }
      if (validPaths.length === 0) return;

      if (state.mode === "mobile") {
        if (state.isSyncingMobileShare) {
          showToast("Sedang memperbarui daftar bagikan HP, tunggu sebentar...", "warning", 2400);
          return;
        }
        await addMobileSharedPaths(validPaths, { folderPaths });
        return;
      }

      if (state.isStartingSend) {
        showToast("Sedang memulai transfer, tunggu sebentar...", "warning", 2400);
        return;
      }

      const added = addPathsToQueue(validPaths, { folderPaths });
      if (added > 0) {
        showToast(`${added} item ditambahkan ke antrean kirim`, "success", 2800);
      } else {
        showToast("Item sudah ada di antrean", "info", 2400);
      }
    });

    await register("incoming-transfer-request", (event) => {
      state.pendingEventSeq += 1;
      const req = event.payload;
      if (!req || !req.session_id) return;
      state.closedPendingIds.delete(req.session_id);
      state.pendingRequests.set(req.session_id, req);
      renderIncomingRequests();
      showToast(
        `Permintaan masuk dari ${req.sender_name || req.sender_ip} (${req.file_count ?? 0} file, ${formatBytes(req.total_bytes)})`,
        "info",
        5000
      );
    });

    await register("incoming-transfer-closed", (event) => {
      state.pendingEventSeq += 1;
      const sid = event.payload;
      if (typeof sid === "string") {
        addBoundedTombstone(state.closedPendingIds, sid);
        if (state.pendingRequests.has(sid)) {
          removePendingRequestLocal(sid);
          renderIncomingRequests();
        }
      }
    });

    await register("transfer-warning", (event) => {
      if (typeof event.payload === "string" && event.payload.trim()) {
        showToast(extractErrorMessage(event.payload), "warning", 5200);
      }
    });

    await register("transfer-progress", (event) => {
      state.transferEventSeq += 1;
      const progress = event.payload;
      if (!progress || !progress.session_id) return;

      const status = normalizeStatus(progress.status);
      if (status !== "pending") {
        state.pendingEventSeq += 1;
        addBoundedTombstone(state.closedPendingIds, progress.session_id);
        if (state.pendingRequests.has(progress.session_id)) {
          removePendingRequestLocal(progress.session_id);
          renderIncomingRequests();
        }
      }

      upsertTransfer(progress);
    });

    await register("transfer-completed", (event) => {
      state.transferEventSeq += 1;
      const data = event.payload;
      if (!data || !data.session_id) return;

      state.pendingEventSeq += 1;
      addBoundedTombstone(state.closedPendingIds, data.session_id);
      if (state.pendingRequests.has(data.session_id)) {
        removePendingRequestLocal(data.session_id);
        renderIncomingRequests();
      }

      const direction = normalizedDirection(data.direction);
      const key = transferKey(data.session_id, direction);
      const existing = state.transfers.get(key) || {};
      const totalFiles = data.file_count ?? existing.total_files ?? 0;
      const totalBytes = data.total_bytes ?? existing.total_bytes ?? 0;
      const peerName = data.peer_name ?? existing.peer_name ?? "Perangkat LAN";

      upsertTransfer(
        {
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
        },
        { immediate: true }
      );

      const summary = `${totalFiles} file (${formatBytes(totalBytes)})`;
      if (isSendDirection(direction)) {
        showToast(`Pengiriman ke ${peerName} selesai — ${summary}`, "success", 5200);
      } else {
        const dest = data.save_dir ? ` di ${data.save_dir}` : "";
        showToast(`Transfer dari ${peerName} selesai — ${summary}${dest}`, "success", 5600);
      }
    });

    await register("transfer-error", (event) => {
      state.transferEventSeq += 1;
      const data = event.payload;
      if (!data) return;

      const sid = data.session_id;
      const isRejection = Boolean(data.is_rejection);
      const message = data.message || "Terjadi kesalahan saat transfer.";

      if (sid) {
        state.pendingEventSeq += 1;
        addBoundedTombstone(state.closedPendingIds, sid);
        if (state.pendingRequests.has(sid)) {
          removePendingRequestLocal(sid);
          renderIncomingRequests();
        }
      }

      if (sid) {
        const dir = normalizedDirection(data.direction);
        const key = transferKey(sid, dir);
        const existing = state.transfers.get(key);
        const existingStatus = existing ? normalizeStatus(existing.status) : null;

        if (
          state.dismissedTransferKeys.has(key) ||
          state.cancelledTransferKeys.has(key) ||
          existingStatus === "cancelled" ||
          existingStatus === "completed"
        ) {
          return;
        }

        if (isRejection) {
          addBoundedTombstone(state.cancelledTransferKeys, key);
        }

        upsertTransfer(
          {
            ...(existing || {}),
            session_id: sid,
            direction: dir,
            peer_name: existing?.peer_name || "Perangkat LAN",
            speed_mbps: 0,
            eta_secs: null,
            status: isRejection ? "cancelled" : "error",
            error_message: extractErrorMessage(message),
          },
          { immediate: true }
        );
      }

      showToast(extractErrorMessage(message), isRejection ? "warning" : "error", 6000);
    });

    await register("close-requested-with-active", () => {
      if (
        dom.exitConfirmModal.classList.contains("hidden") &&
        document.activeElement &&
        !dom.exitConfirmModal.contains(document.activeElement)
      ) {
        state.previousExitFocus = document.activeElement;
      }
      dom.exitConfirmModal.classList.remove("hidden");
      dom.btnExitCancel?.focus();
    });

    state.listenersInitialized = true;
  } catch (err) {
    cleanupListeners();
    throw err;
  }
}

function showTextMessageToast(payload) {
  if (!payload || !dom.toastContainer) return;

  const senderName = String(payload.sender_name || "Perangkat LAN");
  const preview = String(payload.preview || "");
  const deviceId = typeof payload.device_id === "string" ? payload.device_id : null;

  const toastEl = document.createElement("div");
  toastEl.className =
    "toast-enter pointer-events-auto flex items-start gap-2.5 p-3 rounded-xl bg-slate-900/95 backdrop-blur-md border border-indigo-500/40 shadow-xl shadow-black/40 text-xs text-slate-100";

  const iconWrap = document.createElement("span");
  iconWrap.className =
    "w-7 h-7 rounded-lg bg-indigo-500/15 text-indigo-400 flex items-center justify-center shrink-0 mt-0.5";
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("class", "w-4 h-4");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "2");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
  path.setAttribute("d", "M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z");
  svg.appendChild(path);
  iconWrap.appendChild(svg);

  const body = document.createElement("div");
  body.className = "flex-1 min-w-0 space-y-1";

  const titleEl = document.createElement("p");
  titleEl.className = "text-xs font-semibold text-white truncate";
  titleEl.textContent = `Pesan dari ${senderName}`;

  const previewEl = document.createElement("p");
  previewEl.className = "text-[11px] text-slate-300 leading-relaxed break-words line-clamp-2";
  previewEl.textContent = preview;

  body.appendChild(titleEl);
  if (preview) {
    body.appendChild(previewEl);
  }

  const actions = document.createElement("div");
  actions.className = "flex items-center gap-1 shrink-0";

  const openBtn = document.createElement("button");
  openBtn.type = "button";
  openBtn.className =
    "px-2.5 py-1 rounded-lg text-[11px] font-semibold bg-indigo-600 hover:bg-indigo-500 text-white transition-colors";
  openBtn.textContent = "Buka";

  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.className =
    "text-slate-500 hover:text-slate-300 p-1 rounded transition-colors";
  closeBtn.setAttribute("aria-label", "Tutup notifikasi");
  const closeSvg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  closeSvg.setAttribute("class", "w-3.5 h-3.5");
  closeSvg.setAttribute("viewBox", "0 0 24 24");
  closeSvg.setAttribute("fill", "none");
  closeSvg.setAttribute("stroke", "currentColor");
  closeSvg.setAttribute("stroke-width", "2");
  closeSvg.setAttribute("stroke-linecap", "round");
  closeSvg.setAttribute("stroke-linejoin", "round");
  const l1 = document.createElementNS("http://www.w3.org/2000/svg", "line");
  l1.setAttribute("x1", "18");
  l1.setAttribute("y1", "6");
  l1.setAttribute("x2", "6");
  l1.setAttribute("y2", "18");
  const l2 = document.createElementNS("http://www.w3.org/2000/svg", "line");
  l2.setAttribute("x1", "6");
  l2.setAttribute("y1", "6");
  l2.setAttribute("x2", "18");
  l2.setAttribute("y2", "18");
  closeSvg.appendChild(l1);
  closeSvg.appendChild(l2);
  closeBtn.appendChild(closeSvg);

  let removed = false;
  const remove = () => {
    if (removed) return;
    removed = true;
    toastEl.style.opacity = "0";
    toastEl.style.transform = "translateY(6px)";
    toastEl.style.transition = "opacity 160ms ease, transform 160ms ease";
    window.setTimeout(() => toastEl.remove(), 170);
  };

  openBtn.addEventListener("click", () => {
    remove();
    void openTextWindow(deviceId);
  });
  closeBtn.addEventListener("click", remove);

  actions.appendChild(openBtn);
  actions.appendChild(closeBtn);

  toastEl.appendChild(iconWrap);
  toastEl.appendChild(body);
  toastEl.appendChild(actions);

  dom.toastContainer.appendChild(toastEl);
  while (dom.toastContainer.children.length > 5) {
    dom.toastContainer.firstElementChild?.remove();
  }

  window.setTimeout(remove, 6000);
}

function closeExitConfirmModal() {
  dom.exitConfirmModal.classList.add("hidden");
  const prev = state.previousExitFocus;
  state.previousExitFocus = null;
  if (prev && document.contains(prev) && typeof prev.focus === "function") {
    prev.focus();
  }
}

function bindUIEvents() {
  window.addEventListener("beforeunload", cleanupListeners);

  window.addEventListener("keydown", (e) => {
    if (!dom.exitConfirmModal.classList.contains("hidden")) {
      if (e.key === "Escape") {
        closeExitConfirmModal();
      } else {
        trapModalFocus(dom.exitConfirmModal, e);
      }
      return;
    }
    if (!dom.incomingModal.classList.contains("hidden")) {
      if (e.key === "Escape" && state.lastModalSessionId) {
        state.snoozedModalRequests.add(state.lastModalSessionId);
        renderIncomingModal();
      } else {
        trapModalFocus(dom.incomingModal, e);
      }
    }
  });

  dom.btnExitCancel?.addEventListener("click", closeExitConfirmModal);

  dom.btnExitConfirm?.addEventListener("click", async () => {
    dom.btnExitConfirm.disabled = true;
    try {
      await safeInvoke("confirm_exit");
    } catch (err) {
      dom.btnExitConfirm.disabled = false;
      showToast(`Gagal menutup aplikasi: ${extractErrorMessage(err)}`, "error");
    }
  });

  dom.btnLandingSend?.addEventListener("click", () => setMode("send"));
  dom.btnLandingReceive?.addEventListener("click", () => setMode("receive"));
  dom.btnLandingMobile?.addEventListener("click", () => setMode("mobile"));
  dom.tabSend.addEventListener("click", () => setMode("send"));
  dom.tabReceive.addEventListener("click", () => setMode("receive"));
  dom.tabMobile?.addEventListener("click", () => setMode("mobile"));
  dom.btnOpenTextWindow?.addEventListener("click", () => void openTextWindow(null));
  dom.btnModalGoReceive.addEventListener("click", () => setMode("receive"));

  dom.btnPickFiles.addEventListener("click", async () => {
    if (state.isPickerBusy || state.isStartingSend) return;
    state.isPickerBusy = true;
    updateSendButton();
    try {
      const picked = await safeInvoke("pick_files");
      if (state.isStartingSend) {
        showToast("Transfer sedang dimulai, coba tambahkan setelah selesai.", "warning");
        return;
      }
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
    } finally {
      state.isPickerBusy = false;
      updateSendButton();
    }
  });

  dom.btnPickFolder.addEventListener("click", async () => {
    if (state.isPickerBusy || state.isStartingSend) return;
    state.isPickerBusy = true;
    updateSendButton();
    try {
      const picked = await safeInvoke("pick_folder");
      if (state.isStartingSend) {
        showToast("Transfer sedang dimulai, coba tambahkan setelah selesai.", "warning");
        return;
      }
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
    } finally {
      state.isPickerBusy = false;
      updateSendButton();
    }
  });

  dom.queueList.addEventListener("click", (e) => {
    if (state.isStartingSend) return;
    const btn = e.target.closest("[data-remove-index]");
    if (!btn || btn.disabled) return;
    const idx = Number(btn.getAttribute("data-remove-index"));
    if (Number.isInteger(idx)) {
      removeQueueItem(idx);
    }
  });
  dom.btnClearQueue.addEventListener("click", () => {
    if (state.isStartingSend) return;
    clearQueue();
  });

  dom.peerList.addEventListener("click", (e) => {
    const textBtn = e.target.closest('[data-action="open-text"]');
    if (textBtn) {
      e.stopPropagation();
      const peerId = textBtn.getAttribute("data-peer-id");
      if (peerId) void openTextWindow(peerId);
      return;
    }
    const btn = e.target.closest("[data-peer-id]");
    if (!btn) return;
    const peerId = btn.getAttribute("data-peer-id");
    state.selectedPeerId = state.selectedPeerId === peerId ? null : peerId;
    renderPeers();
    updateSendButton();
  });

  dom.peerList.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" && e.key !== " ") return;
    if (e.target.closest('[data-action="open-text"]')) return;
    const card = e.target.closest("[data-peer-id]");
    if (!card) return;
    e.preventDefault();
    const peerId = card.getAttribute("data-peer-id");
    state.selectedPeerId = state.selectedPeerId === peerId ? null : peerId;
    renderPeers();
    updateSendButton();
  });

  dom.btnSendNow.addEventListener("click", async () => {
    if (state.isStartingSend || state.queue.length === 0 || !state.selectedPeerId) return;

    const peer = state.peers.find((p) => p.id === state.selectedPeerId);
    if (!peer) return;
    const pathsToSend = [...state.queue];
    const peerId = state.selectedPeerId;

    state.isStartingSend = true;
    renderQueue();
    updateSendButton();

    try {
      const sessionId = await safeInvoke("start_send", { peerId, paths: pathsToSend });
      const key = transferKey(sessionId, "send");
      if (sessionId && !state.transfers.has(key)) {
        upsertTransfer(
          {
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
          },
          { immediate: true }
        );
      }
      removeSpecificPathsFromQueue(pathsToSend);
      showToast(`Permintaan kirim dikirim ke ${peer?.name || "penerima"}`, "info", 3200);
    } catch (err) {
      showToast(`Gagal memulai transfer: ${extractErrorMessage(err)}`, "error", 5200);
    } finally {
      state.isStartingSend = false;
      renderQueue();
      updateSendButton();
    }
  });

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

  dom.btnPickReceiveDir.addEventListener("click", async () => {
    if (state.isPickerBusy) return;
    state.isPickerBusy = true;
    dom.btnPickReceiveDir.disabled = true;
    try {
      const picked = await safeInvoke("pick_receive_dir");
      if (typeof picked === "string" && picked.trim()) {
        state.localInfo.receive_dir = picked;
        renderLocalInfo();
        showToast("Folder tujuan simpan diperbarui", "success", 2800);
      }
    } catch (err) {
      showToast(`Gagal mengubah folder tujuan: ${extractErrorMessage(err)}`, "error");
    } finally {
      state.isPickerBusy = false;
      dom.btnPickReceiveDir.disabled = false;
    }
  });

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

  const onIncomingClick = (e) => {
    const btn = e.target.closest("[data-request-action]");
    if (!btn) return;
    const action = btn.getAttribute("data-request-action");
    const sessionId = btn.getAttribute("data-session-id");
    handleIncomingRequestAction(action, sessionId);
  };
  dom.incomingRequestsList.addEventListener("click", onIncomingClick);
  dom.incomingModalContent.addEventListener("click", onIncomingClick);

  dom.transferList.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-transfer-action]");
    if (!btn) return;
    const action = btn.getAttribute("data-transfer-action");
    const sessionId = btn.getAttribute("data-session-id");
    const direction = btn.getAttribute("data-direction");
    const key = btn.getAttribute("data-transfer-key");
    handleTransferAction(action, sessionId, direction, key);
  });

  dom.btnClearFinished.addEventListener("click", () => {
    for (const [key, t] of Array.from(state.transfers.entries())) {
      if (isFinishedStatus(normalizeStatus(t.status))) {
        addBoundedTombstone(state.dismissedTransferKeys, key);
        state.transfers.delete(key);
      }
    }
    renderTransfersNow();
  });

  dom.btnMobileTogglePortal?.addEventListener("click", () => {
    if (state.mobilePortal?.active) {
      void stopMobilePortal();
    } else {
      void startMobilePortal();
    }
  });

  dom.mobileIpSelect?.addEventListener("change", async (e) => {
    const ip = e.target.value;
    if (!ip) return;
    try {
      const snap = await safeInvoke("set_mobile_selected_ip", { ip });
      if (snap) updateMobilePortalUI(snap);
    } catch (err) {
      showToast(`Gagal mengganti IP portal: ${extractErrorMessage(err)}`, "error");
    }
  });

  dom.btnMobileCopyUrl?.addEventListener("click", async () => {
    const url = state.mobilePortal?.url;
    if (!url) return;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(url);
      } else {
        const temp = document.createElement("textarea");
        temp.value = url;
        temp.style.position = "fixed";
        temp.style.opacity = "0";
        document.body.appendChild(temp);
        temp.select();
        document.execCommand("copy");
        temp.remove();
      }
      showToast("Link Portal HP disalin ke clipboard", "success", 2200);
    } catch {
      showToast("Gagal menyalin link ke clipboard", "error");
    }
  });

  dom.mobileClientsList?.addEventListener("click", (e) => {
    const textBtn = e.target.closest('[data-client-action="text"]');
    if (textBtn) {
      const clientId = textBtn.getAttribute("data-client-id");
      if (clientId) void openTextWindow(clientId);
      return;
    }
    const clientBtn = e.target.closest("[data-mobile-client-action]");
    if (clientBtn) {
      const action = clientBtn.getAttribute("data-mobile-client-action");
      const clientId = clientBtn.getAttribute("data-client-id");
      void handleMobileClientAction(action, clientId);
      return;
    }
    const batchBtn = e.target.closest("[data-mobile-batch-action]");
    if (batchBtn) {
      const action = batchBtn.getAttribute("data-mobile-batch-action");
      const batchId = batchBtn.getAttribute("data-batch-id");
      void handleMobileBatchAction(action, batchId);
    }
  });

  dom.btnMobilePickReceiveDir?.addEventListener("click", async () => {
    if (state.isPickerBusy) return;
    state.isPickerBusy = true;
    dom.btnMobilePickReceiveDir.disabled = true;
    if (dom.btnPickReceiveDir) dom.btnPickReceiveDir.disabled = true;
    try {
      const picked = await safeInvoke("pick_receive_dir");
      if (typeof picked === "string" && picked.trim()) {
        state.localInfo.receive_dir = picked;
        renderLocalInfo();
        showToast("Folder tujuan simpan diperbarui", "success", 2800);
      }
    } catch (err) {
      showToast(`Gagal mengubah folder tujuan: ${extractErrorMessage(err)}`, "error");
    } finally {
      state.isPickerBusy = false;
      dom.btnMobilePickReceiveDir.disabled = false;
      if (dom.btnPickReceiveDir) dom.btnPickReceiveDir.disabled = false;
    }
  });

  dom.toggleMobileAutoAccept?.addEventListener("click", async () => {
    const nextEnabled = !Boolean(state.mobilePortal?.auto_accept_uploads);
    dom.toggleMobileAutoAccept.disabled = true;
    try {
      const snap = await safeInvoke("set_mobile_auto_accept", { enabled: nextEnabled });
      if (snap) updateMobilePortalUI(snap);
      showToast(
        nextEnabled
          ? "Terima otomatis dari HP diaktifkan"
          : "Terima otomatis dari HP dinonaktifkan",
        "info",
        2400
      );
    } catch (err) {
      showToast(`Gagal mengubah pengaturan HP: ${extractErrorMessage(err)}`, "error");
    } finally {
      dom.toggleMobileAutoAccept.disabled = false;
    }
  });

  dom.btnMobilePickFiles?.addEventListener("click", async () => {
    if (state.isPickerBusy || state.isSyncingMobileShare) return;
    state.isPickerBusy = true;
    renderMobileShareList();
    try {
      const picked = await safeInvoke("pick_files");
      if (Array.isArray(picked) && picked.length > 0) {
        await addMobileSharedPaths(picked);
      }
    } catch (err) {
      showToast(`Gagal memilih file: ${extractErrorMessage(err)}`, "error");
    } finally {
      state.isPickerBusy = false;
      renderMobileShareList();
    }
  });

  dom.btnMobilePickFolder?.addEventListener("click", async () => {
    if (state.isPickerBusy || state.isSyncingMobileShare) return;
    state.isPickerBusy = true;
    renderMobileShareList();
    try {
      const picked = await safeInvoke("pick_folder");
      if (typeof picked === "string" && picked.trim()) {
        await addMobileSharedPaths([picked], { markAsFolder: true });
      }
    } catch (err) {
      showToast(`Gagal memilih folder: ${extractErrorMessage(err)}`, "error");
    } finally {
      state.isPickerBusy = false;
      renderMobileShareList();
    }
  });

  dom.mobileShareList?.addEventListener("click", (e) => {
    if (state.isSyncingMobileShare) return;
    const btn = e.target.closest("[data-mobile-remove-index]");
    if (!btn || btn.disabled) return;
    const idx = Number(btn.getAttribute("data-mobile-remove-index"));
    if (!Number.isInteger(idx) || idx < 0 || idx >= state.mobileSharedPaths.length) return;
    const nextPaths = state.mobileSharedPaths.slice();
    const [removed] = nextPaths.splice(idx, 1);
    const nextFolderKeys = new Set(state.mobileKnownFolderPaths);
    if (removed) {
      nextFolderKeys.delete(normalizePathKey(removed));
    }
    void syncMobileSharedPaths(nextPaths, nextFolderKeys);
  });

  dom.btnMobileClearShare?.addEventListener("click", () => {
    if (state.isSyncingMobileShare) return;
    void syncMobileSharedPaths([], new Set(), "Daftar bagikan HP dikosongkan");
  });
}

async function init() {
  bindUIEvents();
  setMode("landing");
  renderQueue();
  renderPeers();
  renderIncomingRequests();
  renderTransfersNow();
  renderMobileShareList();
  updateSendButton();

  try {
    await setupTauriListeners();
    await setupNativeDragDrop();
  } catch (err) {
    showToast(`Gagal menyiapkan listener Tauri: ${extractErrorMessage(err)}`, "error");
  }

  if (!hasInvoke()) {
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
    const dStatus = await safeInvoke("get_discovery_status");
    if (dStatus) {
      updateDiscoveryStatusUI(dStatus);
      if (dStatus.udp_degraded && dStatus.message) {
        showToast(dStatus.message, dStatus.mdns_active ? "warning" : "error", 5200);
      }
    }
  } catch {
    // Optional discovery diagnostic status
  }

  const peerSeqBefore = state.peerEventSeq;
  try {
    const peersSnap = await safeInvoke("get_peers");
    if (state.peerEventSeq === peerSeqBefore) {
      updatePeers(peersSnap?.items ?? peersSnap);
    }
  } catch (err) {
    console.warn("Gagal memuat daftar peer awal:", err);
  }

  const pendingSeqBefore = state.pendingEventSeq;
  try {
    const pendingSnap = await safeInvoke("get_pending_requests");
    if (pendingSnap?.items && Array.isArray(pendingSnap.items)) {
      let changed = false;
      for (const req of pendingSnap.items) {
        if (
          req?.session_id &&
          !state.closedPendingIds.has(req.session_id) &&
          !state.pendingRequests.has(req.session_id)
        ) {
          state.pendingRequests.set(req.session_id, req);
          changed = true;
        }
      }
      if (changed || state.pendingEventSeq === pendingSeqBefore) {
        renderIncomingRequests();
      }
    }
  } catch (err) {
    console.warn("Gagal memuat permintaan tertunda:", err);
  }

  try {
    const activeSnap = await safeInvoke("get_active_transfers");
    if (activeSnap?.items && Array.isArray(activeSnap.items)) {
      for (const item of activeSnap.items) {
        if (item?.session_id) {
          const key = transferKey(item.session_id, item.direction);
          if (
            !state.dismissedTransferKeys.has(key) &&
            !state.cancelledTransferKeys.has(key) &&
            !state.transfers.has(key)
          ) {
            upsertTransfer(item, { immediate: true });
          }
        }
      }
    }
  } catch (err) {
    console.warn("Gagal memuat transfer aktif:", err);
  }

  try {
    const mobileSnap = await safeInvoke("get_mobile_portal_status");
    if (mobileSnap) {
      updateMobilePortalUI(mobileSnap);
    }
  } catch {
    // Mobile portal status optional during early startup
  }

  try {
    const textSnap = await safeInvoke("get_text_chat_snapshot");
    if (textSnap) {
      updateTextChatBadge(textSnap);
    }
  } catch {
    // Text chat snapshot optional during early startup
  }

  if (state.mode === "landing" && state.transfers.size > 0) {
    const transfers = Array.from(state.transfers.values());
    const activeTransfers = transfers.filter((t) => !isFinishedStatus(normalizeStatus(t.status)));
    const targetList = activeTransfers.length > 0 ? activeTransfers : transfers;
    const hasMobile = targetList.some((t) => String(t.session_id || "").startsWith("mob-"));
    if (hasMobile) {
      setMode("mobile");
    } else {
      const hasSend = targetList.some((t) => isSendDirection(t.direction));
      setMode(hasSend ? "send" : "receive");
    }
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", init);
} else {
  init();
}
