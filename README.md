# FastTransfer v2

Aplikasi desktop Windows untuk kirim-terima file dan folder lewat jaringan lokal (LAN Gigabit / Wi-Fi) secara langsung tanpa setup IP manual, SMB sharing, atau ribet konfigurasi firewall.

Dibuat dengan backend **Rust + Tokio** dan UI ringan **Tauri v2**, fokus ke throughput maksimal dan pemakaian RAM yang tetap kecil meskipun kirim file puluhan hingga ratusan GB.

---

## Fitur Utama

- **Auto-Discovery LAN (Zero-Config):** Otomatis mendeteksi perangkat lain di subnet yang sama lewat mDNS (`_fasttransfer._tcp.local.`) dengan fallback UDP Broadcast (`45888`) kalau router memblokir multicast.
- **High-Throughput Streaming:** TCP socket di-tuning via `socket2` (`TCP_NODELAY`, OS send/recv buffer hingga 4 MB) dan streaming chunk 512 KB langsung dari/ke disk menggunakan offset `u64` — file tidak pernah dimuat penuh ke RAM.
- **Anti-Korup & Integritas BLAKE3:** Penerima menulis dulu ke `<file>.part` + `<file>.part.meta` dan menghitung hash BLAKE3 secara *on-the-fly*. File baru di-rename ke nama asli kalau hash cocok 100%.
- **Pause, Resume & Disconnect Recovery:**
  - *Soft Pause* menjeda transfer tanpa memutus koneksi TCP.
  - *Hard Resume* tetap menyimpan file `.part` jika jaringan putus sementara, mencoba reconnect otomatis (*exponential backoff*), memotong ke batas chunk valid terakhir, memverifikasi ulang hash prefix, lalu lanjut dari offset tersebut.
- **Native Drag-and-Drop:** Mendukung file tunggal, multi-file, dan folder bersarang dengan menjaga struktur path relatif.
- **Windows NSIS Installer:** Otomatis mendaftarkan aturan Windows Defender Firewall secara idempotent (aman untuk upgrade langsung tanpa uninstall).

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

# 4. Build installer Windows (NSIS)
npm run tauri build
```

Hasil installer NSIS akan tersedia di `src-tauri/target/release/bundle/nsis/`.

---

## Struktur Singkat

```text
├── src/                      # Frontend UI (HTML + Tailwind + Vanilla JS)
├── src-tauri/
│   ├── src/
│   │   ├── discovery.rs      # mDNS + UDP Broadcast peer discovery & TTL reaper
│   │   ├── protocol.rs       # Binary framing protocol (FTV2) & path sanitizer
│   │   ├── transfer.rs       # TCP streaming engine, BLAKE3 verify, pause/resume
│   │   ├── lib.rs            # Tauri v2 state, IPC commands & event bridge
│   │   └── main.rs           # Desktop entry point
│   └── windows/hooks.nsh     # NSIS Windows Defender Firewall hooks
└── scripts/make-icon.mjs     # Generator PNG ikon lokal (zero-dependency)
```

---

## Credits

Created and maintained by **[TcalaNU](https://github.com/TcalaNU)**.

Licensed under the [MIT License](LICENSE).
