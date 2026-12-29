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
  const speed = Number(speedMbps);
  if (!Number.isFinite(speed) || speed <= 0.001) return "Menghitung...";
  if (secs === null || secs === undefined) return "Menghitung...";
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

export function formatClockTime(unixSecs) {
  const num = Number(unixSecs);
  if (!Number.isFinite(num) || num <= 0) return "--:--";
  const d = new Date(num * 1000);
  if (Number.isNaN(d.getTime())) return "--:--";
  const pad = (n) => String(n).padStart(2, "0");
  return `${pad(d.getHours())}:${pad(d.getMinutes())}`;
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

export function rawErrorString(err) {
  if (!err) return "Terjadi kesalahan yang tidak diketahui.";
  if (typeof err === "string") return err;
  if (typeof err.message === "string") return err.message;
  try {
    return JSON.stringify(err);
  } catch {
    return String(err);
  }
}

function redactFilesystemPaths(text) {
  return String(text)
    // Windows verbatim or standard drive paths (e.g. \\?\C:\Users\...\file.txt or C:\Users\...)
    .replace(/(?:\\\\\?\\)?[A-Za-z]:\\[^'"\r\n]+/g, (match) => {
      const base = getBaseName(match);
      return base && !/^[A-Za-z]:$/.test(base) ? base : "[lokasi lokal]";
    })
    // UNC paths (\\server\share\...)
    .replace(/\\\\[^\\'"\r\n]+\\[^'"\r\n]+/g, "[jalur jaringan]")
    // Unix-like user/system absolute paths (/Users/..., /home/..., /var/..., etc.)
    .replace(/(?:^|(?<=[\s'"(]))\/(?:Users|home|var|etc|tmp|mnt|Volumes|opt|root)\/[^'"\s)\r\n]+/g, (match) => {
      const base = getBaseName(match);
      return base || "[lokasi lokal]";
    });
}

export function extractErrorMessage(err) {
  const raw = rawErrorString(err);
  const lower = raw.toLowerCase();

  if (
    raw.includes("PermissionDenied") ||
    raw.includes("os error 5") ||
    lower.includes("access is denied")
  ) {
    return "Akses file atau folder ditolak oleh Windows (izin tidak cukup).";
  }
  if (
    raw.includes("os error 32") ||
    raw.includes("os error 33") ||
    lower.includes("sharing violation") ||
    lower.includes("being used by another process")
  ) {
    return "File sedang digunakan atau dikunci oleh aplikasi lain.";
  }
  if (
    raw.includes("os error 112") ||
    lower.includes("disk full") ||
    lower.includes("not enough space") ||
    lower.includes("storagefull")
  ) {
    return "Ruang penyimpanan disk di penerima penuh.";
  }
  if (
    raw.includes("Timed out connecting") ||
    lower.includes("timed out") ||
    lower.includes("connection timeout")
  ) {
    return "Koneksi timeout — pastikan kedua perangkat di jaringan LAN/Wi-Fi privat yang sama.";
  }
  if (lower.includes("connectionrefused") || raw.includes("os error 10061")) {
    return "Koneksi ditolak oleh penerima — pastikan FastTransfer terbuka dan tidak terblokir firewall.";
  }
  if (
    lower.includes("connectionreset") ||
    lower.includes("brokenpipe") ||
    lower.includes("unexpectedeof") ||
    raw.includes("os error 10054")
  ) {
    return "Koneksi jaringan terputus di tengah proses transfer.";
  }
  if (
    raw.includes("TLS 1.3 handshake failed") ||
    lower.includes("public key mismatch") ||
    lower.includes("identity mismatch") ||
    lower.includes("invalid or missing public key")
  ) {
    return "Verifikasi keamanan perangkat gagal atau versi aplikasi tidak cocok.";
  }
  if (lower.includes("is not online")) {
    return "Perangkat penerima sedang offline atau tidak terjangkau di jaringan LAN.";
  }
  if (lower.includes("no files or folders selected")) {
    return "Tidak ada file atau folder yang dipilih.";
  }
  if (lower.includes("too many files selected")) {
    return "Jumlah file melebihi batas maksimal dalam satu kali pengiriman.";
  }
  if (lower.includes("exceeds 4 mb protocol offer limit")) {
    return "Daftar file terlalu besar untuk batas manifest protokol.";
  }
  if (
    lower.includes("only absolute local paths") ||
    lower.includes("unc network paths") ||
    lower.includes("parent directory traversal") ||
    lower.includes("points outside allowed local folders")
  ) {
    return "Lokasi path tidak diizinkan (gunakan folder atau file lokal standar).";
  }
  if (
    lower.includes("restricted system paths") ||
    lower.includes("protected system directory") ||
    lower.includes("protected directory")
  ) {
    return "Folder sistem yang dilindungi tidak dapat digunakan.";
  }
  if (lower.includes("symlink") || lower.includes("junction")) {
    return "Symlink atau junction tidak diizinkan untuk transfer demi keamanan.";
  }
  if (lower.includes("not authorized via file picker")) {
    return "File atau folder harus dipilih ulang melalui tombol pemilih atau drag-and-drop.";
  }
  if (lower.includes("is not writable")) {
    return "Folder tujuan tidak dapat ditulisi (read-only atau izin akses ditolak).";
  }
  if (
    lower.includes("no pending transfer offer") ||
    lower.includes("no longer waiting for response")
  ) {
    return "Permintaan transfer sudah kedaluwarsa atau tidak lagi menunggu respons.";
  }
  if (lower.includes("no active transfer session")) {
    return "Sesi transfer sudah berakhir atau tidak ditemukan.";
  }
  if (lower.includes("transfer has already been cancelled")) {
    return "Transfer sudah dibatalkan.";
  }
  if (lower.includes("transfer session not found on receiver")) {
    return "Sesi transfer tidak ditemukan atau sudah kedaluwarsa di penerima.";
  }
  if (lower.includes("rejected by receiver")) {
    return "Permintaan transfer ditolak oleh penerima.";
  }
  if (lower.includes("checksum mismatch") || lower.includes("digest mismatch")) {
    return "Verifikasi integritas data (BLAKE3) gagal.";
  }
  if (lower.includes("cannot transfer files to this same fasttransfer instance")) {
    return "Tidak dapat mengirim file ke instance FastTransfer yang sama.";
  }
  if (lower.includes("is not a valid local directory")) {
    return "Lokasi yang dipilih bukan folder lokal yang valid.";
  }
  if (lower.includes("tidak ditemukan pada antarmuka lan aktif")) {
    return "Antarmuka jaringan LAN yang dipilih tidak lagi aktif.";
  }
  if (lower.includes("perangkat ponsel") && lower.includes("tidak ditemukan")) {
    return "Perangkat HP tersebut tidak lagi terhubung ke portal.";
  }
  if (lower.includes("permintaan upload") && lower.includes("tidak ditemukan")) {
    return "Permintaan unggahan dari HP sudah kedaluwarsa atau tidak ditemukan.";
  }
  if (lower.includes("sesi transfer ponsel") && lower.includes("tidak aktif")) {
    return "Sesi transfer HP sudah selesai atau dibatalkan.";
  }
  if (lower.includes("gagal memindai file untuk ponsel")) {
    return "Gagal memindai file atau folder untuk dibagikan ke HP.";
  }
  if (lower.includes("no files found") || lower.includes("folder kosong") || lower.includes("empty folder")) {
    return "Folder yang dipilih kosong atau tidak berisi file yang dapat dibagikan.";
  }
  return redactFilesystemPaths(raw);
}
