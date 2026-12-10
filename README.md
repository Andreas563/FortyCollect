<p align="center"><img src="assets/logo.svg" width="96" alt="FortyCollect logo"></p>

# FortyCollect

A desktop app for network engineers who look after FortiGates (FortiOS 7.4 and later). It gives an overview of configuration, FortiSwitch topology, FortiAP performance and security posture, and helps with troubleshooting and best-practice cleanup.

**Read-only by default.** Changes can be sent, but only after a pop-up shows exactly what will be sent and you confirm it with write mode on.

Runs locally on Windows and macOS. Built with [Tauri 2](https://v2.tauri.app) (Rust backend, React + TypeScript UI).

## Status

| Step | Scope | State |
|---|---|---|
| 1 | Secure foundation: encrypted vault, read-only guard, confirmation pop-up, audit log, installers | **this branch** |
| 2 | REST API + SSH connectors, config parser, overview dashboard | planned |
| 3 | Switch topology, AP performance view, FortiGate-style session view | planned |
| 4 | Troubleshooting helpers, best-practice cleanup, guided fixes | planned |

## Security model

* **No master password.** A random 256-bit root key is created on first start and stored in the OS key store: Windows Credential Manager (protected with DPAPI and bound to your Windows account) or the macOS login Keychain. Other users on the PC cannot read it.
* **Encrypted vault.** Customers, sites, FortiGates and their credentials live in `vault.fcv` in the app data folder. It is AES-256-GCM encrypted. Every save uses a new data key, which is wrapped with a **hybrid X25519 + ML-KEM-768** (FIPS 203) key exchange and HKDF-SHA256, so unwrapping requires breaking both the classical and the post-quantum algorithm.
* **Secrets never return to the UI.** Passwords, API tokens and SSH keys go into Rust and stay there. The UI only sees "stored" flags.
* **Read-only guard in Rust.** REST `GET` and an allow-list of CLI reads (`get`, `show`, and specific `diagnose` / `execute` commands) are reads. Everything else is a write and must be *staged*. Rust renders the exact HTTP request or CLI text and its SHA-256. It is released only if write mode is on (time-limited, max 30 minutes), the item has not expired (5 minutes), and the UI confirms with the digest of the text it showed. The connector then sends the stored action, so nothing can change in between.
* **Audit log.** Every write-mode change and every staged, confirmed, cancelled or rejected write is appended to `audit.fcl`: encrypted and hash-chained, so removed or edited entries are detected.
* **Locked-down web view.** Strict CSP, frozen prototypes, and only Tauri's core permissions. The web view has no shell, file system or HTTP access; all device and file I/O happens in Rust.
* **Backups.** Export an encrypted backup for this PC, or for another PC by pasting its public key (also hybrid post-quantum).
* **Device identity pinning** (step 2): the FortiGate HTTPS certificate and SSH host key are pinned on first connect.

Data folder: `%APPDATA%\dk.fortycollect.app\` on Windows, `~/Library/Application Support/dk.fortycollect.app/` on macOS.

## Develop

Requirements: Rust (stable), Node.js 22, and the [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) for your OS.

```sh
npm ci
npm run tauri dev          # run the app
cargo test -p forty-core   # crypto, vault, guard and audit tests
npm run tauri build        # build installers for your OS
```

## Installers

The **Build installers** GitHub Actions workflow produces a Windows MSI and NSIS setup and a universal macOS DMG. Run it from the Actions tab, or push a `v*` tag to also create a draft release.

The installers are not code-signed yet, so Windows SmartScreen and macOS Gatekeeper will warn on first launch. Signing can be added to the workflow once certificates are available.

## Never commit customer data

`.gitignore` excludes `*.conf` (FortiGate backups), `*.fcv`, `*.fcb` and `*.fcl`. Keep it that way.

## License

GPL-3.0-or-later. "FortiGate", "FortiSwitch", "FortiAP" and "FortiOS" are trademarks of Fortinet, Inc. FortyCollect is not affiliated with Fortinet.
