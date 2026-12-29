// Shared frontend state, DOM refs, and safe Tauri IPC wrapper

const invoke = window.__TAURI__?.core?.invoke;
export const listen = window.__TAURI__?.event?.listen;

export const MAX_OFFER_PREVIEW_ITEMS = 80;
export const MAX_TRANSFER_HISTORY = 50;
export const MAX_TOMBSTONES = 200;

export const state = {
  mode: "landing",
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
  closedPendingIds: new Set(),
  lastModalSessionId: null,
  lastModalRenderSig: "",
  modalSafetyLockActive: false,
  modalSafetyTimer: null,
  previouslyFocusedElement: null,
  previousExitFocus: null,
  transfers: new Map(),
  busyTransferActions: new Set(),
  dismissedTransferKeys: new Set(),
  cancelledTransferKeys: new Set(),
  transferRenderRaf: null,
  isDragging: false,
  peerEventSeq: 0,
  pendingEventSeq: 0,
  transferEventSeq: 0,
  unlistenFns: [],
  listenersInitialized: false,

  mobilePortal: {
    active: false,
    port: 0,
    selected_ip: "",
    url: "",
    qr_data_url: "",
    auto_accept_uploads: true,
    interfaces: [],
    shared_files: [],
    shared_total_bytes: 0,
    clients: [],
    pending_upload_batches: [],
  },
  mobileSharedPaths: [],
  mobileKnownFolderPaths: new Set(),
  isStartingMobilePortal: false,
  isSyncingMobileShare: false,
  busyMobileClients: new Set(),
  busyMobileBatches: new Set(),
  textUnreadCount: 0,
};

export function addBoundedTombstone(set, value, max = MAX_TOMBSTONES) {
  if (!value) return;
  if (set.has(value)) {
    set.delete(value);
  }
  set.add(value);
  while (set.size > max) {
    const oldest = set.values().next().value;
    if (oldest === undefined) break;
    set.delete(oldest);
  }
}

export const dom = {
  tabSend: document.getElementById("tab-send"),
  tabReceive: document.getElementById("tab-receive"),
  tabMobile: document.getElementById("tab-mobile"),
  receiveBadge: document.getElementById("receive-badge"),
  receiveBadgeCount: document.getElementById("receive-badge-count"),
  mobileBadge: document.getElementById("mobile-badge"),
  mobileBadgeCount: document.getElementById("mobile-badge-count"),
  btnOpenTextWindow: document.getElementById("btn-open-text-window"),
  textUnreadBadge: document.getElementById("text-unread-badge"),
  textUnreadCount: document.getElementById("text-unread-count"),
  headerDeviceName: document.getElementById("header-device-name"),
  headerDeviceAddr: document.getElementById("header-device-addr"),

  viewLanding: document.getElementById("view-landing"),
  btnLandingSend: document.getElementById("btn-landing-send"),
  btnLandingReceive: document.getElementById("btn-landing-receive"),
  btnLandingMobile: document.getElementById("btn-landing-mobile"),
  viewSend: document.getElementById("view-send"),
  viewReceive: document.getElementById("view-receive"),
  viewMobile: document.getElementById("view-mobile"),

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
  receiveDiscoveryStatus: document.getElementById("receive-discovery-status"),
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

  mobilePortalStatus: document.getElementById("mobile-portal-status"),
  btnMobileTogglePortal: document.getElementById("btn-mobile-toggle-portal"),
  mobileQrBox: document.getElementById("mobile-qr-box"),
  mobileQrImg: document.getElementById("mobile-qr-img"),
  mobileQrPlaceholder: document.getElementById("mobile-qr-placeholder"),
  mobileIpRow: document.getElementById("mobile-ip-row"),
  mobileIpSelect: document.getElementById("mobile-ip-select"),
  mobilePortalUrl: document.getElementById("mobile-portal-url"),
  btnMobileCopyUrl: document.getElementById("btn-mobile-copy-url"),

  mobileClientsCount: document.getElementById("mobile-clients-count"),
  mobileClientsEmpty: document.getElementById("mobile-clients-empty"),
  mobileClientsList: document.getElementById("mobile-clients-list"),

  mobileReceiveDirPath: document.getElementById("mobile-receive-dir-path"),
  btnMobilePickReceiveDir: document.getElementById("btn-mobile-pick-receive-dir"),
  toggleMobileAutoAccept: document.getElementById("toggle-mobile-auto-accept"),
  toggleMobileAutoAcceptThumb: document.getElementById("toggle-mobile-auto-accept-thumb"),
  toggleMobileAutoAcceptLabel: document.getElementById("toggle-mobile-auto-accept-label"),

  mobileDropzone: document.getElementById("mobile-dropzone"),
  mobileDropzoneTitle: document.getElementById("mobile-dropzone-title"),
  mobileDropzoneSubtitle: document.getElementById("mobile-dropzone-subtitle"),
  btnMobilePickFiles: document.getElementById("btn-mobile-pick-files"),
  btnMobilePickFolder: document.getElementById("btn-mobile-pick-folder"),
  mobileShareCountBadge: document.getElementById("mobile-share-count-badge"),
  btnMobileClearShare: document.getElementById("btn-mobile-clear-share"),
  mobileShareSummary: document.getElementById("mobile-share-summary"),
  mobileShareEmpty: document.getElementById("mobile-share-empty"),
  mobileShareList: document.getElementById("mobile-share-list"),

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
