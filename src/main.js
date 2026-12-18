// FastTransfer v2 frontend entry point (native ES modules, offline-ready)
// Author: TcalaNU (https://github.com/TcalaNU)

import {
  extractErrorMessage,
  formatBytes,
  getBaseName,
  isFinishedStatus,
  isSendDirection,
  normalizedDirection,
  normalizeStatus,
  transferKey,
} from "./js/format.js";
import { dom, hasInvoke, listen, safeInvoke, state } from "./js/state.js";
import {
  handleTransferAction,
  renderTransfersNow,
  showToast,
  upsertTransfer,
} from "./js/transfers.js";
import {
  addPathsToQueue,
  clearQueue,
  handleIncomingRequestAction,
  removePendingRequestLocal,
  removeQueueItem,
  removeSpecificPathsFromQueue,
  renderIncomingModal,
  renderIncomingRequests,
  renderLocalInfo,
  renderPeers,
  renderQueue,
  setMode,
  trapModalFocus,
  updateDiscoveryStatusUI,
  updatePeers,
  updateSendButton,
} from "./js/ui.js";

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
        setDropzoneActive(true);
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
  state.listenersInitialized = false;
}

async function setupTauriListeners() {
  if (typeof listen !== "function" || state.listenersInitialized) {
    return;
  }
  state.listenersInitialized = true;

  const register = async (eventName, handler) => {
    const unlisten = await listen(eventName, handler);
    if (typeof unlisten === "function") {
      state.unlistenFns.push(unlisten);
    }
  };

  await register("peers-updated", (event) => {
    state.lastEventSeq += 1;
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

  await register("native-files-dropped", (event) => {
    if (!dom.incomingModal.classList.contains("hidden") || !dom.exitConfirmModal.classList.contains("hidden")) {
      return;
    }
    const items = Array.isArray(event.payload) ? event.payload : [];
    if (items.length === 0) return;

    if (state.mode !== "send") {
      setMode("send");
    }
    let added = 0;
    for (const item of items) {
      if (item && typeof item.path === "string" && item.path.trim()) {
        added += addPathsToQueue([item.path], { markAsFolder: Boolean(item.is_dir) });
      }
    }
    if (added > 0) {
      showToast(`${added} item ditambahkan ke antrean kirim`, "success", 2800);
    } else {
      showToast("Item sudah ada di antrean", "info", 2400);
    }
  });

  await register("incoming-transfer-request", (event) => {
    state.lastEventSeq += 1;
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

  await register("incoming-transfer-closed", (event) => {
    state.lastEventSeq += 1;
    const sid = event.payload;
    if (typeof sid === "string" && state.pendingRequests.has(sid)) {
      removePendingRequestLocal(sid);
      renderIncomingRequests();
    }
  });

  await register("transfer-warning", (event) => {
    if (typeof event.payload === "string" && event.payload.trim()) {
      showToast(event.payload, "warning", 5200);
    }
  });

  await register("transfer-progress", (event) => {
    state.lastEventSeq += 1;
    const progress = event.payload;
    if (!progress || !progress.session_id) return;

    const status = normalizeStatus(progress.status);
    if (status !== "pending" && state.pendingRequests.has(progress.session_id)) {
      removePendingRequestLocal(progress.session_id);
      renderIncomingRequests();
    }

    upsertTransfer(progress);
  });

  await register("transfer-completed", (event) => {
    state.lastEventSeq += 1;
    const data = event.payload;
    if (!data || !data.session_id) return;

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
    state.lastEventSeq += 1;
    const data = event.payload;
    if (!data) return;

    const sid = data.session_id;
    const isRejection = Boolean(data.is_rejection);
    const message = data.message || "Terjadi kesalahan saat transfer.";

    if (sid && state.pendingRequests.has(sid)) {
      removePendingRequestLocal(sid);
      renderIncomingRequests();
    }

    if (sid) {
      const dir = normalizedDirection(data.direction);
      const key = transferKey(sid, dir);
      const existing = state.transfers.get(key) || {};
      upsertTransfer(
        {
          ...existing,
          session_id: sid,
          direction: dir,
          peer_name: existing.peer_name || "Perangkat LAN",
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
    dom.exitConfirmModal.classList.remove("hidden");
    dom.btnExitCancel?.focus();
  });
}

function bindUIEvents() {
  window.addEventListener("beforeunload", cleanupListeners);

  window.addEventListener("keydown", (e) => {
    if (!dom.exitConfirmModal.classList.contains("hidden")) {
      if (e.key === "Escape") {
        dom.exitConfirmModal.classList.add("hidden");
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

  dom.btnExitCancel?.addEventListener("click", () => {
    dom.exitConfirmModal.classList.add("hidden");
  });

  dom.btnExitConfirm?.addEventListener("click", async () => {
    dom.btnExitConfirm.disabled = true;
    try {
      await safeInvoke("confirm_exit");
    } catch (err) {
      dom.btnExitConfirm.disabled = false;
      showToast(`Gagal menutup aplikasi: ${extractErrorMessage(err)}`, "error");
    }
  });

  dom.tabSend.addEventListener("click", () => setMode("send"));
  dom.tabReceive.addEventListener("click", () => setMode("receive"));
  dom.btnModalGoReceive.addEventListener("click", () => setMode("receive"));

  dom.btnPickFiles.addEventListener("click", async () => {
    if (state.isPickerBusy) return;
    state.isPickerBusy = true;
    dom.btnPickFiles.disabled = true;
    dom.btnPickFolder.disabled = true;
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
    } finally {
      state.isPickerBusy = false;
      dom.btnPickFiles.disabled = false;
      dom.btnPickFolder.disabled = false;
    }
  });

  dom.btnPickFolder.addEventListener("click", async () => {
    if (state.isPickerBusy) return;
    state.isPickerBusy = true;
    dom.btnPickFiles.disabled = true;
    dom.btnPickFolder.disabled = true;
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
    } finally {
      state.isPickerBusy = false;
      dom.btnPickFiles.disabled = false;
      dom.btnPickFolder.disabled = false;
    }
  });

  dom.queueList.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-remove-index]");
    if (!btn) return;
    const idx = Number(btn.getAttribute("data-remove-index"));
    if (Number.isInteger(idx)) {
      removeQueueItem(idx);
    }
  });
  dom.btnClearQueue.addEventListener("click", clearQueue);

  dom.peerList.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-peer-id]");
    if (!btn) return;
    if (btn.hasAttribute("data-legacy-v2")) {
      showToast("Perangkat ini masih menjalankan FastTransfer v0.2 — harap update ke v0.3.", "warning");
      return;
    }
    const peerId = btn.getAttribute("data-peer-id");
    state.selectedPeerId = state.selectedPeerId === peerId ? null : peerId;
    renderPeers();
    updateSendButton();
  });

  dom.btnSendNow.addEventListener("click", async () => {
    if (state.isStartingSend || state.queue.length === 0 || !state.selectedPeerId) return;

    const peer = state.peers.find((p) => p.id === state.selectedPeerId && !p.legacy_v2);
    if (!peer) return;
    const pathsToSend = [...state.queue];
    const peerId = state.selectedPeerId;

    state.isStartingSend = true;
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
        state.transfers.delete(key);
      }
    }
    renderTransfersNow();
  });
}

async function init() {
  bindUIEvents();
  setMode("send");
  renderQueue();
  renderPeers();
  renderIncomingRequests();
  renderTransfersNow();
  updateSendButton();

  try {
    await setupNativeDragDrop();
    await setupTauriListeners();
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
    if (dStatus) updateDiscoveryStatusUI(dStatus);
  } catch {
    // Optional discovery diagnostic status
  }

  const seqBefore = state.lastEventSeq;
  try {
    const peersSnap = await safeInvoke("get_peers");
    if (state.lastEventSeq === seqBefore) {
      updatePeers(peersSnap?.items ?? peersSnap);
    }
  } catch (err) {
    console.warn("Gagal memuat daftar peer awal:", err);
  }

  try {
    const pendingSnap = await safeInvoke("get_pending_requests");
    if (pendingSnap?.items && Array.isArray(pendingSnap.items)) {
      for (const req of pendingSnap.items) {
        if (req?.session_id && !state.pendingRequests.has(req.session_id)) {
          state.pendingRequests.set(req.session_id, req);
        }
      }
      renderIncomingRequests();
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
          if (!state.transfers.has(key)) {
            upsertTransfer(item, { immediate: true });
          }
        }
      }
    }
  } catch (err) {
    console.warn("Gagal memuat transfer aktif:", err);
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", init);
} else {
  init();
}
