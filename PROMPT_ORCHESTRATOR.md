# PROMPT ORCHESTRATOR — FastTransfer v2 (Rust + Tokio + Tauri v2)

## Aturan Terkunci (DILARANG MENGUBAH TANPA IZIN)
1. **Konfigurasi Tauri v2:** `src-tauri/tauri.conf.json` (`identifier: "com.fasttransfer.app"`, `dragDropEnabled: true`, `installMode: "perMachine"`), `src-tauri/capabilities/default.json`, dan `src-tauri/windows/hooks.nsh` (sudah *idempotent* untuk *in-place upgrade* NSIS) **sudah terkunci**. Jangan ubah `identifier` agar fitur patch/update langsung tanpa uninstall tetap berfungsi.
2. **Arsitektur Streaming:** Dilarang keras memuat file penuh ke RAM. Semua transfer wajib menggunakan `u64` dan streaming chunk `256 KB`–`512 KB`.
3. **Verifikasi Build:** Setelah semua Worker selesai, Orchestrator wajib menjalankan `cargo check` di `src-tauri/` dan memastikan `npm run tauri dev` / `npm run tauri build` berjalan tanpa error.

---

## Pembagian Tugas Worker

### Worker 1 — Auto-Discovery (`src-tauri/src/discovery.rs`)
* Implementasikan auto-discovery peer di jaringan lokal menggunakan `mdns-sd` (`_fasttransfer._tcp.local.`) **dan** fallback UDP Broadcast agar tetap terdeteksi meski router memblokir mDNS.
* Broadcast info perangkat: `id` (UUID), `name` (hostname), `ip` (IP lokal aktif), `port` (port TCP listener).
* Kelola daftar peer aktif dengan *heartbeat/TTL* (hapus otomatis peer yang tidak merespons >10 detik) dan kirim sinyal pembaruan ke `AppState`.

### Worker 2 — Binary Protocol & Streaming Engine (`src-tauri/src/protocol.rs`, `src-tauri/src/transfer.rs`)
* **TCP Tuning:** Gunakan `socket2` untuk mengatur `TCP_NODELAY = true` dan buffer socket OS `1–4 MB`.
* **Binary Framing (`protocol.rs`):** Buat protokol framing biner terstruktur mendukung: `OFFER`, `ACCEPT`, `REJECT`, `FILE_START`, `CHUNK`, `FILE_END`, `PAUSE`, `RESUME_REQ`, `RESUME_ACK(offset)`, `CANCEL`, `VERIFY_OK`, `VERIFY_ERR`.
* **Streaming & Anti-Korup (`transfer.rs`):**
  * Dukung file tunggal, multi-file, dan folder bersarang (`walkdir`) dengan menjaga struktur path relatif.
  * Penerima menulis ke file sementara `<nama>.part` dan metadata `<nama>.part.meta`.
  * Hitung hash **BLAKE3** secara *on-the-fly*. File `.part` baru boleh di-rename ke nama asli dan `.part.meta` dihapus jika hash BLAKE3 100% cocok.
* **Pause, Resume & Disconnect Recovery (WAJIB v2):**
  * **Soft Pause:** Gunakan `tokio::sync::watch` / `Notify` untuk menjeda loop streaming sementara koneksi TCP tetap hidup dan state `blake3::Hasher` aman di RAM.
  * **Hard Resume (Disconnect Recovery):** Jika koneksi putus di tengah jalan, **jangan hapus `.part` dan `.part.meta`**. Saat menyambung kembali (auto-reconnect dengan *exponential backoff* atau tombol Resume manual):
    1. Penerima memotong (*truncate*) file `.part` mundur ke kelipatan `CHUNK_SIZE` terakhir yang valid.
    2. Penerima membaca ulang `.part` hingga `offset` tersebut untuk membangun kembali state `blake3::Hasher` (verifikasi integritas sebelum lanjut).
    3. Penerima mengirim `RESUME_ACK(offset)` ke pengirim; pengirim melakukan `seek(SeekFrom::Start(offset))` dan melanjutkan streaming sisa file.

### Worker 3 — Tauri v2 Bridge & State (`src-tauri/src/lib.rs`, `src-tauri/src/main.rs`)
* Integrasikan Worker 1 (`discovery`) dan Worker 2 (`transfer`) ke dalam `AppState` yang aman untuk akses asinkron (`Arc<RwLock<...>>` / `Mutex`).
* Daftarkan Tauri IPC commands: `get_local_info`, `get_peers`, `set_receive_dir`, `set_auto_accept`, `start_send`, `accept_transfer`, `reject_transfer`, `pause_transfer`, `resume_transfer`, `cancel_transfer`.
* Emit event real-time ke frontend: `peers-updated`, `incoming-transfer-request`, `transfer-progress` (persentase, MB/s, ETA, status: `transferring`/`paused`/`reconnecting`), `transfer-completed`, `transfer-error`.
* Pastikan integrasi `tauri-plugin-dialog` berjalan untuk pemilihan file/folder manual dan pemilihan folder tujuan simpan.

### Worker 4 — Frontend UI (`src/index.html`, `src/main.js`)
* Bangun antarmuka desktop modern (dark mode, bersih, tanpa emoji berlebihan) menggunakan HTML + Tailwind CSS + Vanilla JS.
* **2 Mode Utama:** Tab/Toggle **Kirim (Send)** dan **Terima (Receive)**.
* **Mode Kirim:** Zona *Native OS Drag-and-Drop* menggunakan event Tauri v2 (`onDragDropEvent` agar mendapat path OS asli), tombol pilih file/folder manual, daftar antrean file, dan daftar perangkat penerima aktif.
* **Mode Terima:** Menampilkan nama perangkat, IP lokal, tombol ubah folder simpan, toggle *Auto-Accept*, dan modal/kartu konfirmasi Terima/Tolak saat ada permintaan masuk.
* **Kontrol Transfer:** Progress bar real-time (kecepatan MB/s, ETA, persentase) lengkap dengan tombol **Pause**, **Resume**, dan **Cancel**, serta indikator status *Reconnecting* jika koneksi terputus sementara.
