// Shared frontend state, DOM refs, and safe Tauri IPC wrapper

const invoke = window.__TAURI__?.core?.invoke;
export const listen = window.__TAURI__?.event?.listen;

export const MAX_OFFER_PREVIEW_ITEMS = 80;
export const MAX_TRANSFER_HISTORY = 50;

export const state = {
  mode: "send",
  localInfo: {
    id: "",
    name: "",
    ip: "",
    port: 0,
    pubkey_hex: "",
    receive_dir: "",
    auto_accept: false,
  },
  queue: [],
  knownFolderPaths: new Set(),
  peers: [],
  selectedPeerId: null,
  isStartingSend: false,
  isPickerBusy: false,
  pendingRequests: new Map(),
  snoozedModalRequests: new Set(),
  expandedRequestFiles: new Set(),
  busyRequests: new Set(),
  lastModalSessionId: null,
  modalSafetyLockActive: false,
  modalSafetyTimer: null,
  transfers: new Map(),
  busyTransferActions: new Set(),
  transferRenderRaf: null,
  isDragging: false,
  lastEventSeq: 0,
  unlistenFns: [],
  listenersInitialized: false,
};

export const dom = {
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

  exitConfirmModal: document.getElementById("exit-confirm-modal"),
  btnExitCancel: document.getElementById("btn-exit-cancel"),
  btnExitConfirm: document.getElementById("btn-exit-confirm"),

  toastContainer: document.getElementById("toast-container"),
};

export function hasInvoke() {
  return typeof invoke === "function";
}

export async function safeInvoke(command, args) {
  if (typeof invoke !== "function") {
    throw new Error("Tauri IPC tidak tersedia di lingkungan ini.");
  }
  return args !== undefined ? invoke(command, args) : invoke(command);
}
