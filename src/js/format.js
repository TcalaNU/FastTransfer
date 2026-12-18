// Pure formatting, path normalization, status & error translation helpers

export function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function formatBytes(bytes) {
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

export function formatSpeed(speedMbps) {
  const num = Number(speedMbps);
  if (!Number.isFinite(num) || num <= 0) return "0.0 MB/s";
  if (num < 0.1) return `${num.toFixed(2)} MB/s`;
  return `${num.toFixed(1)} MB/s`;
}

export function formatEta(secs, speedMbps) {
  if (secs === null || secs === undefined) return "—";
  const speed = Number(speedMbps);
  if (!Number.isFinite(speed) || speed <= 0.001) return "Menghitung...";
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

export function getBaseName(filePath) {
  const raw = String(filePath ?? "").trim();
  if (!raw) return "";
  const trimmed = raw.replace(/[\\/]+$/, "");
  if (!trimmed) return raw;
  const parts = trimmed.split(/[\\/]/);
  return parts[parts.length - 1] || raw;
}

export function normalizePathKey(filePath) {
  const cleaned = String(filePath ?? "").trim().replace(/[\\/]+$/, "");
  return /^[a-zA-Z]:/.test(cleaned) ? cleaned.toLowerCase() : cleaned;
}

export function normalizeStatus(status) {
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

export function isFinishedStatus(status) {
  return status === "completed" || status === "cancelled" || status === "error";
}

export function isSendDirection(direction) {
  const d = String(direction ?? "").toLowerCase();
  return d === "send" || d === "sending" || d === "outgoing" || d === "upload";
}

export function normalizedDirection(direction) {
  return isSendDirection(direction) ? "send" : "receive";
}

export function transferKey(sessionId, direction) {
  return `${sessionId}::${normalizedDirection(direction)}`;
}

export function extractErrorMessage(err) {
  const raw = (() => {
    if (!err) return "Terjadi kesalahan yang tidak diketahui.";
    if (typeof err === "string") return err;
    if (typeof err.message === "string") return err.message;
    try {
      return JSON.stringify(err);
    } catch {
      return String(err);
    }
  })();

  if (raw.includes("PermissionDenied") || raw.includes("os error 5")) {
    return "Akses file atau folder ditolak oleh Windows (izin tidak cukup).";
  }
  if (raw.includes("os error 32")) {
    return "File sedang digunakan atau dikunci oleh aplikasi lain.";
  }
  if (raw.includes("os error 112") || raw.toLowerCase().includes("disk full")) {
    return "Ruang penyimpanan disk di penerima penuh.";
  }
  if (raw.includes("Timed out connecting")) {
    return "Koneksi timeout — pastikan kedua perangkat di Wi-Fi privat yang sama.";
  }
  if (raw.includes("TLS 1.3 handshake failed")) {
    return "Verifikasi keamanan perangkat gagal atau versi aplikasi tidak cocok.";
  }
  return raw;
}
