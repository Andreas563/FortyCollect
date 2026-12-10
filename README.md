<p align="center"><img src="assets/logo.svg" width="96" alt="FortyCollect logo"></p>

# FortyCollect

A desktop app for network engineers who look after FortiGates (FortiOS 7.4 and later). It gives an overview of configuration, FortiSwitch topology, FortiAP performance and security posture, and helps with troubleshooting and best-practice cleanup.

**Read-only by default.** Changes can be sent, but only after a pop-up shows exactly what will be sent and you confirm it with write mode on.

Runs locally on Windows and macOS. Built with [Tauri 2](https://v2.tauri.app) (Rust backend, React + TypeScript UI).

## Features

* **Fleet view** for many customers and sites (tested layout for 100+ FortiGates): collect all with one click, six devices at a time.
* **Offline config analysis**: open a FortiGate backup or `show` output and get the same overview and findings without connecting.
* **Overview**: system, HA, routing, SD-WAN, VPN, firewall objects, interfaces, and live CPU, memory and sessions.
* **Switch topology**: FortiGate → FortiSwitch tree from live FortiLink/ISL data, per-port view (link, PoE, VLANs, peers) and suggestions (single uplinks, PoE budget, firmware drift, offline switches).
* **Wi-Fi AP fan**: every FortiAP as a blade grouped by location, length = clients, colour = health (channel load, noise, clients, offline), with co-channel and 2.4 GHz suggestions.
* **Sessions**: FortiGate-style session table with filters, top talkers and suggestions (port scans, SMB/RDP to or from the internet, public DNS bypass, traffic on any/any policies).
* **Write mode and change list**: turning on write mode sends nothing; it shows edit fields and Push buttons. Every edit or fix lands in the **Changes** list at the top, which can be **saved** (encrypted, no push) and **pushed** per selection. The push pop-up shows the exact CLI per FortiGate, and the result view flags FortiOS errors (`entry not found in datasource`, `Command fail` …) with the full output for debugging.
* **Editing**: firewall policies (name, status, action, NAT, log, addresses, services, schedule, comments), interfaces (alias, description, admin access, role, status) and FortiSwitch ports (native, tagged and untagged VLANs, 802.1X security policy, status, PoE, bulk edit). Only changed attributes are sent, wrapped in `config vdom` / `config global` on multi-VDOM FortiGates.
* **Policies** in FortiGate order with collapsible sections (global labels) and a VDOM selector. **All tables** sort (↑/↓), resize, reorder and hide columns.
* **LLDP check** across all FortiSwitches: compares neighbours with what FortiOS expects and draws unknown switches in the topology.
* **Clients**: fan of APs and switches with every client (IP, VLAN, SSID, AP, switch port), merged by MAC address from several sources.
* **Logs**: forward, local, event and security logs from memory, disk or FortiAnalyzer, with server-side filters.
* **Best practice & cleanup**: admin exposure (HTTP is not flagged when HTTPS redirect is on or a local-in deny/negate policy covers the interface), 2FA, any/any and shadowed policies, logging, unused objects, HA, wireless, IPsec crypto, live health. Each fix comes with the exact CLI.
* **Troubleshoot**: about 50 commands (system, routing, sessions, policy lookup, VPN, FortiSwitch, Wi-Fi), ping/traceroute, playbooks, and debug/sniffer commands that push in write mode and keep the session open to capture output.

## Security model

* **No master password.** A random 256-bit root key is created on first start and stored in the OS key store: Windows Credential Manager (protected with DPAPI and bound to your Windows account) or the macOS login Keychain. Other users on the PC cannot read it.
* **Encrypted vault.** Customers, sites, FortiGates and their credentials live in `vault.fcv` in the app data folder. It is AES-256-GCM encrypted. Every save uses a new data key, which is wrapped with a **hybrid X25519 + ML-KEM-768** (FIPS 203) key exchange and HKDF-SHA256, so unwrapping requires breaking both the classical and the post-quantum algorithm.
* **Secrets never return to the UI.** Passwords, API tokens and SSH keys go into Rust and stay there. The UI only sees "stored" flags.
* **Read-only guard in Rust.** REST `GET` and an allow-list of CLI reads (`get`, `show`, and specific `diagnose` / `execute` commands) are reads. Everything else is a write and must be *staged*. Rust renders the exact HTTP request or CLI text and its SHA-256. It is released only if write mode is on (time-limited, max 8 hours), the item has not expired (5 minutes), and the UI confirms with the digest of the text it showed. The connector then sends the stored action, so nothing can change in between.
* **Audit log.** Every write-mode change and every staged, confirmed, cancelled or rejected write is appended to `audit.fcl`: encrypted and hash-chained, so removed or edited entries are detected.
* **Locked-down web view.** Strict CSP, frozen prototypes, and only Tauri's core permissions. The web view has no shell, file system or HTTP access; all device and file I/O happens in Rust.
* **Backups.** Export an encrypted backup for this PC, or for another PC by pasting its public key (also hybrid post-quantum).
* **Device identity pinning**: the FortiGate HTTPS certificate and SSH host key are shown for approval on first connect and pinned. A changed identity blocks the connection with a warning.
* **Post-quantum TLS where available**: HTTPS uses rustls with aws-lc-rs, which offers the hybrid X25519MLKEM768 key exchange first. FortiOS uses it if the firmware supports it, otherwise a classical group.
* **Live data stays in memory**: collected snapshots are never written to disk.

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

The **Build installers** GitHub Actions workflow produces four zip files: Windows installer (NSIS setup + MSI), Windows portable (`FortyCollect.exe`), macOS installer (universal DMG) and macOS portable (`FortyCollect.app`). Run it from the Actions tab, or push a `v*` tag to also create a draft release.

The installers are not code-signed yet, so Windows SmartScreen and macOS Gatekeeper will warn on first launch. Signing can be added to the workflow once certificates are available.

## Never commit customer data

`.gitignore` excludes `*.conf` (FortiGate backups), `*.fcv`, `*.fcb` and `*.fcl`. Keep it that way.

## License

GPL-3.0-or-later. "FortiGate", "FortiSwitch", "FortiAP" and "FortiOS" are trademarks of Fortinet, Inc. FortyCollect is not affiliated with Fortinet.
