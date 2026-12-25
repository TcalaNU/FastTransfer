# FastTransfer v2

Aplikasi desktop Windows untuk kirim-terima file dan folder lewat jaringan lokal (LAN Gigabit / Wi-Fi) secara langsung tanpa setup IP manual, SMB sharing, atau ribet konfigurasi firewall.

Dibuat dengan backend **Rust + Tokio** dan UI ringan **Tauri v2**, fokus ke throughput maksimal dan pemakaian RAM yang tetap kecil meskipun kirim file puluhan hingga ratusan GB.

---

## Fitur Utama

- **Auto-Discovery LAN (Zero-Config):** Otomatis mendeteksi perangkat lain di subnet yang sama lewat mDNS (`_fasttransfer._tcp.local.`) dan multi-NIC UDP Broadcast (`45888`) bertanda tangan Ed25519.
- **Terenkripsi End-to-End (Mutual TLS 1.3):** Koneksi TCP antar-perangkat dilindungi TLS 1.3 (AES-GCM / ChaCha20 via `ring`) dengan Ed25519 identity pinning tanpa konfigurasi sertifikat manual.
- **High-Throughput Streaming:** TCP socket di-tuning (`TCP_NODELAY`, OS buffer 4 MB, keepalive) dan streaming chunk 512 KB menggunakan offset `u64` — file tidak pernah dimuat penuh ke RAM.
- **Anti-Korup & Integritas BLAKE3 Block-Root:** Penerima menulis di folder staging terisolasi (`.ft-tmp/`) dan memverifikasi 2-level BLAKE3 Block-Root (blok 16 MiB). File dipindahkan atomik (`MoveFileExW`) ke nama asli hanya jika integritas 100% valid.
- **Pause, Resume & Disconnect Recovery:**
  - *Soft Pause* menjeda transfer dua arah sambil menjaga koneksi tetap hidup (`Heartbeat`).
  - *Hard Resume* menyimpan checkpoint terotentikasi di AppData lokal dan memverifikasi blok ekor `O(1)` tanpa membaca ulang seluruh file multi-GB dari awal.
- **Startup Mode Picker & Native Drag-and-Drop:** Halaman awal memungkinkan pilihan langsung mode **Kirim File** atau **Terima File** (dapat diganti kapan saja lewat tab header). Mendukung file tunggal, multi-file, folder bersarang (termasuk sub-folder kosong) dengan struktur path relatif.
- **Mode HP (Browser & QR Code):** Kirim dan terima file langsung lewat browser Android/iOS dengan scan QR Code offline tanpa install APK di HP, dilengkapi persetujuan 1 klik di PC, streaming tanpa membebani RAM, dan unduhan langsung per file.
- **Windows NSIS Installer:** Otomatis mendaftarkan aturan Windows Defender Firewall (`FastTransfer.exe`, profil `Domain`/`Private`) secara idempotent untuk upgrade langsung tanpa uninstall.

---

## Cara Build & Menjalankan

Pastikan sudah terpasang **Rust (MSVC toolchain)** dan **Node.js (v18+)**.

```powershell
# 1. Install dependencies
npm install

# 2. Generate ikon Tauri (jika folder src-tauri/icons belum ada)
npm run icons

# 3. Jalankan mode development
npm run tauri dev

# 4. Jalankan unit & integration tests + Clippy lint
npm test
npm run lint

# 5. Build installer Windows (NSIS)
npm run tauri build
```

Hasil installer NSIS (`FastTransfer_0.2.4_x64-setup.exe`) akan tersedia di `src-tauri/target/release/bundle/nsis/`.

---

## Struktur Singkat

```text
├── src/                      # Frontend UI (HTML + offline CSS + native ES Modules)
│   └── js/                   # Modular state, transfer renderer, formatter & UI controller
├── src-tauri/
│   ├── src/
│   │   ├── crypto.rs         # Ed25519 identity, Mutual TLS 1.3 (ring) & BLAKE3 Block-Root
│   │   ├── session_store.rs  # Private session store terotentikasi (blake3::keyed_hash)
│   │   ├── discovery.rs      # Multi-NIC mDNS + signed UDP beacon & peer reaper
│   │   ├── protocol.rs       # Binary framing protocol (FTV3) & path/name sanitizer
│   │   ├── transfer.rs       # TransferManager, kontrol sesi & reaper
│   │   ├── transfer/         # fs_ops, sender, receiver & loopback TLS integration tests
│   │   ├── lib.rs            # Tauri v2 state, allowlist IPC commands & event bridge
│   │   └── main.rs           # Desktop entry point
│   └── windows/hooks.nsh     # NSIS Windows Defender Firewall hooks
└── scripts/make-icon.mjs     # Generator PNG ikon lokal (zero-dependency)
```

---

## Keamanan & Batasan Jaringan

- **Mutual TLS 1.3 & Autentikasi Peer:** Setiap sesi transfer memakai TLS 1.3 dengan verifikasi kunci publik Ed25519 peer dan resume token CSPRNG. Tetap gunakan aplikasi di jaringan tepercaya, dan **jangan aktifkan Auto-Accept saat terhubung ke Wi-Fi publik**.
- **Anti-Path Traversal, Symlink & Non-Overwrite:** Setiap path disanitasi ketat (menolak `..`, path absolut, drive/NTFS ADS, reserved names Windows, karakter BiDi, dan staging `.ft-tmp`). Symlink/reparse point pada tujuan ditolak, dan file yang sudah ada tidak ditimpa (`nama (1).ext`).
- **Verifikasi Manifest & Integritas:** Penerima hanya menerima file dari manifest `Offer` yang disetujui user dan memverifikasi BLAKE3 Block-Root sebelum memindahkan file dari staging.
- **100% Offline UI & Strict CSP:** Frontend memakai stylesheet dan ES Modules lokal (`src/styles.css`, `src/js/*.js`) dengan Content Security Policy ketat tanpa remote CDN.

---

## Credits

Created and maintained by **[TcalaNU](https://github.com/TcalaNU)**.

Licensed under the [MIT License](LICENSE).
