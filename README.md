<p align="center"><img src="assets/logo.svg" width="96" alt="FortyCollect logo"></p>

# FortyCollect

An app for network engineers who look after FortiGates (FortiOS 7.4 and later). It gives an overview of configuration, FortiSwitch topology, FortiAP performance and security posture, and helps with troubleshooting and best-practice cleanup.

**Read-only by default.** Changes can be sent, but only after a pop-up shows exactly what will be sent and you confirm it with write mode on.

Runs locally on Windows, or in [Docker](#docker) on a server of your own. Built with [Tauri 2](https://v2.tauri.app) (Rust backend, React + TypeScript UI).

## Features

* **Setup in two clicks**: type the address and login and press Connect. FortyCollect reads name, version, ports and configuration, then shows the exact commands that create a read-only API user. Press Send and it switches to the API.
* **Dashboard** for many customers and sites (tested layout for 100+ FortiGates): collect all with one click, six devices at a time.
* **Health**: SD-WAN quality, licences, certificates, HA synchronisation, BGP and OSPF neighbours, hardware sensors and unknown access points, with what needs attention first.
* **Path check**: which route and policy a connection would use, and why it is blocked. The FortiGate does the lookup; no traffic is generated.
* **Firmware & upgrade**: known vulnerabilities and whether this configuration is exposed, support dates, and what a newer release changes for this configuration. Works offline; the page shows the date of its data.
* **Offline config analysis**: open a FortiGate backup or `show` output and get the same overview and findings without connecting.
* **Overview**: system, HA, routing, SD-WAN, VPN, firewall objects, interfaces, and live CPU, memory and sessions.
* **Switch topology**: FortiGate → FortiSwitch tree from live FortiLink/ISL data, per-port view (link, PoE, VLANs, peers) and suggestions (single uplinks, PoE budget, firmware drift, offline switches).
* **Wi-Fi AP fan**: every FortiAP as a blade grouped by location, length = clients, colour = health (channel load, noise, clients, offline), with co-channel and 2.4 GHz suggestions.
* **Sessions**: FortiGate-style session table for IPv4 and IPv6, over every VDOM or one of them, with filters, top talkers and suggestions (port scans, SMB/RDP to or from the internet, public DNS bypass, traffic on any/any policies).
* **Write mode and change list**: turning on write mode sends nothing; it shows edit fields and Push buttons. Every edit or fix lands in the **Changes** list at the top, which can be **saved** (encrypted, no push) and **pushed** per selection. The push pop-up shows the exact CLI per FortiGate, and the result view flags FortiOS errors (`entry not found in datasource`, `Command fail` …) with the full output for debugging.
* **Editing**: firewall policies (name, status, action, NAT, log, addresses, services, schedule, comments), interfaces (alias, description, admin access, role, status) and FortiSwitch ports (native, tagged and untagged VLANs, 802.1X security policy, status, PoE, bulk edit). Only changed attributes are sent, wrapped in `config vdom` / `config global` on multi-VDOM FortiGates.
* **Policies** in FortiGate order with collapsible sections (global labels) and a VDOM selector. **All tables** sort (↑/↓), resize, reorder and hide columns.
* **LLDP check** across all FortiSwitches: compares neighbours with what FortiOS expects and draws unknown switches in the topology.
* **Clients**: fan of APs and switches with every client (IP, VLAN, SSID, AP, switch port), merged by MAC address from several sources.
* **Logs**: forward, local, event and security logs from memory, disk or FortiAnalyzer, with server-side filters.
* **Best practice & cleanup**: admin exposure (HTTP is not flagged when HTTPS redirect is on or a local-in deny/negate policy covers the interface), 2FA, any/any and shadowed policies, logging, unused objects, HA, wireless, IPsec crypto, live health. Each fix comes with the exact CLI.
* **Customer report**: one HTML file to hand over, with the parts you choose and a preview of exactly what is saved. It never holds passwords, keys, comments or CLI, and it loads nothing from the internet.
* **Troubleshoot**: about 50 commands (system, routing, sessions, policy lookup, VPN, FortiSwitch, Wi-Fi), ping/traceroute, playbooks, and debug/sniffer commands that push in write mode and keep the session open to capture output.

## Security model

* **No master password on the desktop.** A random 256-bit root key is created on first start and stored in Windows Credential Manager (protected with DPAPI and bound to your Windows account). Other users on the PC cannot read it. The Docker version has no such key store and wraps the root key with your passphrase (Argon2id).
* **Encrypted vault.** Customers, sites, FortiGates and their credentials live in `vault.fcv` in the app data folder. It is AES-256-GCM encrypted. Every save uses a new data key, which is wrapped with a **hybrid X25519 + ML-KEM-768** (FIPS 203) key exchange and HKDF-SHA256, so unwrapping requires breaking both the classical and the post-quantum algorithm.
* **Secrets never return to the UI.** Passwords, API tokens and SSH keys go into Rust and stay there. The UI only sees "stored" flags.
* **Read-only guard in Rust.** REST `GET` and an allow-list of CLI reads (`get`, `show`, and specific `diagnose` / `execute` commands) are reads. Everything else is a write and must be *staged*. Rust renders the exact HTTP request or CLI text and its SHA-256. It is released only if write mode is on (time-limited, max 8 hours), the item has not expired (5 minutes), and the UI confirms with the digest of the text it showed. The connector then sends the stored action, and only if the FortiGate's address, port, username and name are still the ones shown, so nothing can change in between. Text with tabs, invisible or direction-changing characters is refused, because it would not be sent as it looks. Creating the read-only API user is the one write that does not need write mode; it goes through the same pop-up, and nothing else can take that route.
* **Line by line.** CLI changes are typed one line at a time and stop at the first line FortiOS rejects. Questions from FortiOS are never answered unless the answer was in the pop-up; only the request for the current administrator password is answered, with the stored one.
* **Audit log.** Every write-mode change and every staged, confirmed, cancelled or rejected write is appended to `audit.fcl`: encrypted and hash-chained, so removed or edited entries are detected. The vault remembers the newest entry, so entries missing at the end are noticed too. Passwords and keys are masked in the log; the SHA-256 is of the exact text.
* **Locked-down web view.** Strict CSP, frozen prototypes, and only Tauri's core permissions. The web view has no shell, file system or HTTP access; all device and file I/O happens in Rust.
* **Backups.** Export an encrypted backup for this PC, or for another PC by pasting its public key (also hybrid post-quantum). Importing one keeps the vault it replaces, still encrypted, as `.before-import`.
* **Device identity**: the HTTPS certificate and SSH host key are stored on first connect. New and changed ones are accepted automatically; a change shows a notice and is written to the audit log.
* **Post-quantum TLS where available**: HTTPS uses rustls with aws-lc-rs, which offers the hybrid X25519MLKEM768 key exchange first. FortiOS uses it if the firmware supports it, otherwise a classical group.
* **Live data stays in memory**: collected snapshots are never written to disk.

Data folder: `%APPDATA%\dk.fortycollect.app\` on Windows, the volume `fortycollect_data` in Docker.

## Docker

```sh
docker compose up -d --build
```

Open <http://localhost:8088> and choose a passphrase. It cannot be recovered.

The port is only published on the machine itself. From another PC, open a tunnel and use the same address:

```sh
ssh -N -L 8088:127.0.0.1:8088 user@server
```

* The container runs without root, capabilities or a writable file system, and its image has no shell.
* The vault is locked until someone signs in. It locks again with **Lock**, an hour after the last tab was closed, after 12 hours, and when the container restarts.
* Do not publish the port on the internet. Behind your own HTTPS proxy, set `FORTY_ALLOWED_HOSTS=name.example.com` and `FORTY_SECURE_COOKIE=1`.
* Back up the volume, or use **Security > Export backup**. A backup can be made for the desktop app too, and the other way round.

## Develop

Requirements: Rust (stable), Node.js 22, and the [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) for your OS.

```sh
npm ci
npm run tauri dev          # run the app
cargo test                 # crypto, vault, guard, FortiOS and app tests
npm run tauri build        # build the installers
```

Without installing anything: `docker/dev.sh cargo test -p forty-core` runs a command in a container with the tools.

`tests/e2e/run.sh` starts the Docker version with three simulated FortiGates (7.4, 7.6 with VDOMs, 8.0 with HA) and a real browser, and compares what the FortiGates received with what the pop-ups showed.

| Folder | What |
| --- | --- |
| `crates/forty-core` | vault, crypto, guard, audit log, FortiOS configuration and checks |
| `crates/forty-net` | REST and SSH |
| `crates/forty-app` | everything the UI can call, shared by both versions |
| `src-tauri` | desktop app |
| `crates/forty-server` | Docker version |

## Updates

The Windows app looks for a new version at start and every 6 hours (can be turned off under **Security**). When there is one, a bar shows what changed and an **Update now** button: it downloads, verifies, installs and starts again.

* **Checked.** Updates come only from this repository's GitHub releases, over HTTPS. Each release has an `update.json` with the version and the size and SHA-256 of each download, and nothing is unpacked or run before they match. An older version is never installed.
* **Not signed.** These checks catch a damaged or swapped download. They do not protect against someone who gains control of this repository or a maintainer's GitHub account, because that person could publish a release of their own. Use two-factor authentication or a passkey on the account.
* **Your data is not touched.** The vault, audit log and key are outside the program folder. A change that is being sent to a FortiGate is finished before the app closes.
* **Setup** installs without administrator rights, the **MSI** asks Windows for them, and the **portable** file is replaced in its folder.
* **Docker** does not update itself, because that needs control over Docker on the host. Run `git pull --ff-only && docker compose up -d --build`.

## Publish a version

1. Set the version in `Cargo.toml`, `package.json`, `src-tauri/tauri.conf.json` and `docker-compose.yml`, and add a section to `CHANGELOG.md`.
2. Merge to `main` and run the **Build installers** workflow. It builds and publishes the release. A published version is never replaced.

`tests/update/run.ps1` runs real updates on Windows.

The installers are not code-signed yet, so Windows SmartScreen will warn on first launch.

## Never commit customer data

`.gitignore` excludes `*.conf` (FortiGate backups), `*.fcv`, `*.fcb` and `*.fcl`. Keep it that way.

## License

GPL-3.0-or-later. "FortiGate", "FortiSwitch", "FortiAP" and "FortiOS" are trademarks of Fortinet, Inc. FortyCollect is not affiliated with Fortinet.
