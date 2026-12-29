# FastTransfer v2

**Stop uploading 40 GB folders to the cloud just to move them across the room.**

FastTransfer v2 is a lightweight Windows desktop app built with **Rust + Tokio + Tauri v2** that blasts massive files, nested folders, and instant text snippets straight across your Wi-Fi or Gigabit LAN—and directly to or from your phone via offline QR + browser. Zero cloud caps, zero USB cables, zero IP hunting, tiny RAM footprint, 100% free and MIT open-source.

> **[Download FastTransfer v0.2.5 for Windows (`FastTransfer_0.2.5_x64-setup.exe` — Windows x64 NSIS Installer)](https://github.com/TcalaNU/FastTransfer/releases/tag/v0.2.5)**
>
> One-click NSIS installer • Auto-configures Windows Defender Firewall (`Domain`/`Private`) • Clean in-place upgrades

---

## Why Ditch the Workarounds?

- **Cloud drives & chat apps:** Waiting hours to upload 30 GB to the internet just to download it three feet away—or hitting 2 GB file caps, compressed media, and cluttered chat logs just to pass a URL or API snippet to your own device.
- **USB cables & flaky MTP:** Hunting for the right cable, watching Windows Explorer freeze mid-copy on 10,000 tiny files, or restarting from scratch when it disconnects.
- **Windows SMB & manual IP sharing:** Typing `\\192.168.x.x`, wrestling with network credentials, and debugging cryptic share permissions.
- **Sketchy mobile transfer apps:** Ad-filled APKs, mandatory account logins, and bloated background services on your phone just to pull a video or link off your PC.

FastTransfer skips the middlemen and turns your local network into an instant, direct pipe.

---

## Built Different — Features That Actually Work

- **Instant Text Chat (Zero-Temp-File Messaging):** Need to beam a long token, terminal command, or link across devices without creating throwaway `.txt` files or emailing yourself? Open the dedicated **Kirim Teks** OS window on PC (or jump in from per-device shortcuts with unread badges and non-intrusive toast alerts) or switch to **Tab 3 (`Teks`)** in the Phone Mode browser portal.
  - Send up to **10,000 characters** across **PC-to-PC** (on-demand short-lived Mutual TLS 1.3 + Ed25519 verification, `"text-v1"` capability advertisement, per-peer rate limiting, and 1-click **Block**) and **PC-to-Phone** (approved browser session + CSRF/cookie protection, plus 1-click **Copy** with a mobile HTTP clipboard fallback).
  - Strictly **RAM-only** bounded storage (up to `64` device threads, `200` messages per thread) that wipes cleanly on exit—zero `.txt` or temp files written to disk.
- **Phone Mode (Browser + Offline QR Code):** Spin up a local portal on your PC, scan the offline QR code with any Android or iPhone camera, and approve the device in **1 click on your PC**. Stream files directly in your phone's browser with per-file HTTP `Range` downloads—no giant `.zip` waits and zero APK or App Store installs. Phone uploads default to manual batch approval, with an optional 1-click **Auto-Accept** toggle when you're on trusted home Wi-Fi.
- **Startup Mode Picker & Native Drag-and-Drop:** Launch straight into **Send Files**, **Receive Files**, or **Phone Mode** (and switch tabs anytime from the header). Drop single files, multi-file queues, or deeply nested folders—empty subfolders inside non-empty folders preserve their exact directory structure, while empty-folder-only transfers are rejected safely.
- **Zero-Config LAN Discovery:** Signed mDNS (`_fasttransfer._tcp.local.`) paired with multi-NIC UDP broadcasts (`45888`) means two Windows PCs on the same network find each other automatically.
- **Massive-File Streaming (Flat RAM):** Streams in `512 KB` chunks using `u64` offsets over tuned TCP sockets (`TCP_NODELAY`, `4 MB` OS buffers, TCP keepalive). Whether you're moving a 4 GB ISO or a 100+ GB project folder, memory stays flat.
- **Pause & `O(1)` Hard Resume:** Need to step away or switch rooms? Use bidirectional *Soft Pause* with `Heartbeat` keepalives, or let *Hard Resume* recover from a drop using authenticated local checkpoints (`blake3::keyed_hash`) and `O(1)` tail-block verification—so a Wi-Fi hiccup at 87% picks right back up without re-hashing gigabytes from zero.
- **Anti-Corruption & Non-Overwriting:** Incoming files land in an isolated `.ft-tmp/` staging directory, get verified against a 2-level **BLAKE3 Block-Root** (`16 MiB` blocks), and finalize atomically via `MoveFileExW`. Existing files are never silently overwritten—collisions safely rename to `file (1).ext`.
- **Mutual TLS 1.3 by Default:** All PC-to-PC transfers run over Mutual TLS 1.3 (AES-GCM / ChaCha20 via `ring`) with automatic Ed25519 identity pinning—no manual cert setup required.
- **1-Click Windows NSIS Installer:** `FastTransfer_0.2.5_x64-setup.exe` registers idempotent Windows Defender Firewall rules for `FastTransfer.exe` (scoped strictly to `Domain`/`Private` profiles and `localsubnet` for TCP transfers/Phone Mode plus UDP `45888` & `5353`) and upgrades cleanly in-place without uninstalling first.

---

## Quick Network Tip

On Windows, make sure your Wi-Fi or Ethernet network profile is set to **Private** (not **Public**). Windows blocks inbound local discovery and Phone Mode connections by default on Public profiles.

> **Settings → Network & internet → Wi-Fi (or Ethernet) → Network profile type → Private**

---

## Build From Source

Make sure **Rust (MSVC toolchain)** and **Node.js (v18+)** are installed.

```powershell
# 1. Install Node dependencies
npm install

# 2. Generate Tauri icons (if src-tauri/icons is not already populated)
npm run icons

# 3. Run in development mode
npm run tauri dev

# 4. Run unit & loopback integration tests + Clippy lint
npm test
npm run lint

# 5. Build the Windows NSIS installer
npm run tauri build
```

The compiled installer will be generated at:
`src-tauri/target/release/bundle/nsis/FastTransfer_0.2.5_x64-setup.exe`

---

## Under the Hood (Project Structure)

```text
├── src/                      # 100% offline UI (HTML + local CSS + native ES Modules)
│   ├── text.html             # Dedicated Instant Text Chat ("Kirim Teks") OS window
│   └── js/                   # Modular state, transfer renderer, formatter, UI & text chat controller
│       └── text.js           # Instant Text Chat window client logic
├── src-tauri/
│   ├── capabilities/
│   │   ├── default.json      # Minimal main-window permissions
│   │   └── text-window.json  # Scoped permissions for the dedicated text-window
│   ├── src/
│   │   ├── crypto.rs         # Ed25519 identity, Mutual TLS 1.3 (ring) & BLAKE3 Block-Root
│   │   ├── session_store.rs  # Authenticated local session checkpoints (blake3::keyed_hash)
│   │   ├── discovery.rs      # Multi-NIC mDNS + signed UDP beacon & peer reaper
│   │   ├── protocol.rs       # Binary framing protocol (FTV3) & path/name sanitizer
│   │   ├── text_chat.rs      # Bounded RAM-only text thread store, rate limiter & blocklist
│   │   ├── transfer.rs       # TransferManager, session control & reaper
│   │   ├── transfer/
│   │   │   ├── fs_ops.rs     # Isolated .ft-tmp/ staging, \\?\ long-path & MoveFileExW
│   │   │   ├── sender.rs     # 512 KB streaming sender & O(1) resume responder
│   │   │   ├── receiver.rs   # Manifest enforcement, BLAKE3 verification & resume
│   │   │   ├── mobile.rs     # Embedded HTTP/1.1 Phone Mode portal, Range streaming & /api/text
│   │   │   └── tests.rs      # Loopback TLS 1.3 & end-to-end integration tests
│   │   ├── mobile_portal.html# Self-contained mobile browser UI served over LAN
│   │   ├── lib.rs            # Tauri v2 state, allowlist IPC commands & event bridge
│   │   └── main.rs           # Desktop entry point
│   └── windows/hooks.nsh     # Idempotent NSIS Windows Defender Firewall hooks
└── scripts/make-icon.mjs     # Zero-dependency 1024x1024 RGBA PNG icon generator
```

---

## Security & Trust Model

- **PC-to-PC (Mutual TLS 1.3 + Ed25519 Pinning):** Every PC-to-PC transfer runs over Mutual TLS 1.3 with peer Ed25519 public-key verification, signed discovery beacons, CSPRNG resume tokens, and manifest-locked transfers verified with BLAKE3 Block-Root before leaving staging.
- **Instant Text Chat:** PC-to-PC messages travel over on-demand Mutual TLS 1.3 with per-peer rate limiting and 1-click blocking; Phone Mode text sync requires an approved browser session + CSRF token. Messages render strictly via `textContent` (anti-XSS) and live strictly in bounded RAM (`64` threads / `200` messages per thread) with a clean wipe on exit.
- **Phone Mode (Hardened LAN HTTP):** Because mobile browsers can't trust self-signed certs without friction, Phone Mode serves over local LAN HTTP (`45890`) with layered guards: a 128-bit `#t=` URL-fragment token (never sent in `Referer` or server logs), `HttpOnly; SameSite=Strict` session cookies, `X-FT-CSRF` headers, strict `Host` & `Origin` validation against DNS rebinding/CSRF, auth rate-limit lockouts, LAN subnet IP filtering, and mandatory 1-click PC approval per phone. Use it on trusted local networks only—and **never enable Auto-Accept on public Wi-Fi**.
- **Path, Symlink & Overwrite Safety:** Relative paths are strictly sanitized (blocking `..`, absolute paths, drive letters/NTFS ADS, Windows reserved names, BiDi overrides, and `.ft-tmp`). Destination symlinks/reparse points are rejected, and existing files are auto-renamed (`file (1).ext`) instead of overwritten.
- **100% Offline CSP UI:** The desktop interface loads zero remote scripts, fonts, or CDNs—everything ships locally under a strict Content Security Policy (`script-src 'self'`).

---

## Credits & License

Built and maintained by **[TcalaNU](https://github.com/TcalaNU)**.

Licensed under the [MIT License](LICENSE).

---

**Ready to stop waiting on cloud uploads?** **[Grab FastTransfer v0.2.5 for Windows](https://github.com/TcalaNU/FastTransfer/releases/tag/v0.2.5)** and move your next multi-GB folder—or quick text snippet—at full LAN speed.
