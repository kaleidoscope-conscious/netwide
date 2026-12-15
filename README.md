# Netwide v4.9.0

[![Release v4.9.0](https://img.shields.io/badge/release-v4.9.0-10b981?style=for-the-badge)](https://github.com/kaleidoscope-conscious/netwide/releases/tag/v4.9.0)
[![Tests](https://img.shields.io/badge/pytest-139%2F139_passing-34d399?style=for-the-badge)](https://github.com/kaleidoscope-conscious/netwide/actions)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776ab?style=for-the-badge)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-source--available%20%2B%20commercial_tiers-crimson?style=for-the-badge)](LICENSE.md)
[![Storefront](https://img.shields.io/badge/Storefront-Founder's_Lifetime_%24149-7c3aed?style=for-the-badge)](https://kaleidoscope-conscious.github.io/netwide/)
[![Android APK](https://img.shields.io/badge/Android-15-APK-0284c7?style=for-the-badge&logo=android)](https://github.com/kaleidoscope-conscious/netwide/releases/download/v4.9.0/Netwide-Mobile-v4.9.0.apk)
[![PyPI](https://img.shields.io/badge/pypi-netPulse-4.6.0-3775ab?style=for-the-badge&logo=pypi&logoColor=white)](https://pypi.org/project/netwide/)
[![Docker](https://img.shields.io/badge/docker-ghcr.io%2Fkaleidoscope-conscious%2Fnetwide-2496ed?style=for-the-badge&logo=docker&logoColor=white)](https://github.com/kaleidoscope-conscious/netwide/pkgs/container/netwide)
[![Discussions](https://img.shields.io/badge/discussions-Q%26A%20%2B%20roadmap-6e40c9?style=for-the-badge&logo=github&logoColor=white)](https://github.com/kaleidoscope-conscious/netwide/discussions)
[![GitHub Sponsors](https://img.shields.io/badge/Sponsor_♥-GitHub-db61fc?style=for-the-badge&logo=githubsponsors)](https://github.com/sponsors/kaleidoscopeAI)
[![Donate via PayPal](https://img.shields.io/badge/PayPal-Donate-00457C?style=for-the-badge&logo=paypal)](https://paypal.me/jgraham1000)

> **See every device on your network — and who's really behind it.**
> Netwide is a 100% on-device network intelligence suite: it unmasks hidden & spoofed Wi-Fi gadgets, fingerprints 47,035+ hardware vendors, audits the cryptographic protocols your devices actually speak, watches live wire traffic (DPI/JA3/SNI), and lets you **quarantine the freeloader in one click**.
> No cloud. No account. No telemetry. Your network stays yours.

![Netwide Banner](play_store_assets/feature_graphic_1024x500.png)

| | |
|---|---|
| 🔍 **What it finds** | Hidden BSSIDs, cloned/cloaked SSIDs, randomized MACs, rogue APs, cameras, stale DHCP leases, exposed services |
| 🧬 **How it identifies** | IEEE OUI (47,035+), SSHv2 HASSH, SMB2/3 dialects, DNSSEC/DoT, NTPv4, X.509, JA3 TLS fingerprints, p0f OS detection |
| ⚡ **What it does** | Host quarantine (ARP + iptables/nft), DNS sinkhole, smart-home/TV/console control, Wi-Fi wake, ARP-spoof detection |
| 🧾 **Why you can trust it** | Every verdict links to the exact packets that produced it — plus a tamper-evident hash-chained ledger |
| 🏠 **Where it runs** | Linux desktop app (PyQt6), FastAPI daemon, Docker, Android APK — all offline-first |

---

## ⚡ Quick Start

```bash
git clone https://github.com/kaleidoscope-conscious/netwide.git && cd netwide && ./install.sh
```

```bash
# Native desktop command center (PyQt6 + WebEngine) + system-tray guardian
python3 -m netwide desktop

# Headless daemon & API  →  http://127.0.0.1:8765
python3 -m netwide serve --host 0.0.0.0 --port 8765

# Docker (host networking for raw-socket scans)
docker compose up -d
```

📱 **Android:** [Netwide-Mobile-v4.9.0.apk](https://github.com/kaleidoscope-conscious/netwide/releases/download/v4.9.0/Netwide-Mobile-v4.9.0.apk) ·
[Google Play .AAB](https://github.com/kaleidoscope-conscious/netwide/releases/download/v4.9.0/Netwide-Mobile-PlayStore-v4.9.0.aab)

---

## 📥 Get it everywhere

| Channel | Command / link |
| :--- | :--- |
| 🐍 **PyPI** | `pip install netwide` |
| 🐳 **Docker (GHCR)** | `docker pull ghcr.io/kaleidoscope-conscious/netwide:latest` |
| 🐳 **Docker Compose** | `docker compose up -d` |
| 🖥️ **Source** | `git clone https://github.com/kaleidoscope-conscious/netwide.git && cd netwide && ./install.sh` |
| 📦 **Release bundle** | [tar.gz · APK · AAB · wheel](https://github.com/kaleidoscope-conscious/netwide/releases/tag/v4.9.0) |
| 📱 **Android** | [signed APK](https://github.com/kaleidoscope-conscious/netwide/releases/download/v4.9.0/Netwide-Mobile-v4.9.0.apk) · [Play .AAB](https://github.com/kaleidoscope-conscious/netwide/releases/download/v4.9.0/Netwide-Mobile-PlayStore-v4.9.0.aab) |
| 🧾 **Verified checksums** | `SHA256SUMS.txt` on every release |

> Publishing to Docker Hub, PyPI and Flathub is one secret away — see
> `.github/workflows/publish-distribution.yml`.

---

## 💳 Pricing — pay with Stripe, activate in seconds

Licenses are **Ed25519-signed** (public key ships with the app, private key never leaves the operator's machine) and verify **offline on any machine**.

| Tier | Pricing | Buy now | Included |
| :--- | :--- | :--- | :--- |
| **7-Day Free Trial (`trial`)** | **$0 / 7 days** | — | Full access to Pro Guardian: 10-Stage Hidden De-Cloaker, RF Geiger finder, 24h heatmap, smart-home/TV controls |
| **Pro Guardian (`pro`)** | $9.99/mo · $99/yr · **$199 lifetime** | [Monthly](https://buy.stripe.com/00w3cveQU01SfVa11DcbC1h) · [Annual](https://buy.stripe.com/9B6cN55gkaGwdN2aCdcbC1g) · [Lifetime](https://buy.stripe.com/cNicN55gk15W24kbGhcbC1f) | 10-Stage Hidden De-Cloaker, RF Geiger walk-around finder, 24h presence heatmap, smart-home/TV/Sonos/console control, 4-ring area scan (3 nodes) |
| **Sovereign Enterprise (`enterprise`)** | $29.99/mo · $299/yr · **$449 lifetime** | [Monthly](https://buy.stripe.com/9B628reQU3e438o7q1cbC1k) · [Annual](https://buy.stripe.com/14A8wP4cg15WgZeaCdcbC1j) · [Lifetime](https://buy.stripe.com/00weVdgZ23e49wMcKlcbC1i) | Guardian Shield quarantine, SSH HASSH / SMB2 / DNSSEC / NTP auditors, wire DPI + JA3 + p0f, camera sweep, gateway control, Nmap `-sV`, MTR, forensic dossier export (25 nodes) |

**How activation works:** buy on the web (Stripe Payment Link) or inside the app → Stripe confirms payment → Netwide verifies the session against Stripe and mints + activates your signed key automatically. No email round-trip, no waiting.

📖 Full operations runbook: [`runbook/GOLIVE_PAYMENTS.md`](runbook/GOLIVE_PAYMENTS.md) · 🌐 Live storefront: **https://kaleidoscope-conscious.github.io/netwide/**

---

## 🧰 Key Capabilities

### Deep LAN Fingerprinting, Binary Protocol & Cryptographic Intelligence
- **47,035+ IEEE OUI Hardware Database + LAA Virtual BSSID & IPv6 EUI-64 De-Masking**: unmasks randomized LAA MACs via SLAAC EUI-64 `FF:FE` bit-inversion, unmasks virtual mesh BSSIDs (`first_octet & 0xFD`) to their parent IEEE OUI, and provides instant full-text vendor/HQ/MAC/EUI-64 search (`/api/oui/search`, `netwide oui <query>`).
- **Cryptographic & Transport Security Auditors**:
  - **SSHv2 Binary `KEXINIT` & HASSH Fingerprinting (`:22`)**: RFC 4253 binary parser extracting all 10 algorithm lists, computing the **Salesforce HASSH Server MD5 fingerprint**, detecting Post-Quantum Hybrid KEX (`sntrup761x25519-sha512`, `mlkem768x25519`), and grading cipher/KEX posture (`A+` to `C`).
  - **SMB2/SMB3 Binary `NEGOTIATE` Dialect & NTLM-Relay Auditor (`:445`)**: pure-binary NetBIOS + `\xfeSMB` handshake inspector extracting negotiated dialect (`SMB 2.0.2`–`3.1.1`), Server GUID, capabilities (`ENCRYPTION`, `MULTI_CHANNEL`), and SMB Packet Signing enforcement.
  - **RFC 4035 DNSSEC & DoT (`:853`) Resolver Security Auditor (`:53/:853`)**: audits recursive resolution (`RA`), DNSSEC `AD=1` verification, Chaos `TXT version.bind` leakage, and RFC 7858 DNS-over-TLS encryption.
  - **RFC 5905 NTPv4 Stratum, Reference Clock & Control-Message Auditor (`:123`)**: binary NTPv4 client, Mode-6 control responsiveness, and Mode-7 MONLIST probed separately with the amplification ratio **measured** on the wire (the CVE-2013-5211 pattern is Mode 7, not Mode 6).
  - **Domain, DNS, SPF/DMARC & Live TLS `:443` X.509 OSINT Engine**: `A`/`AAAA`/`MX`/`NS`/`TXT`/`SPF`/`_dmarc`, TLS certificate chain trust/expiry/identity verification, HTTP/3 (`Alt-Svc: h3`) posture (`/api/action/domain-intel`).
  - **Local Workstation Socket & Process Inspector (`ss -tulnp`)**: audits listening daemons, PIDs, LAN-exposed vs loopback bindings, and `/proc/net/dev` counters.
  - **UPnP IGD External NAT Port-Forwarding Auditor**: enumerates active WAN→LAN port forwards via `WANIPConnection:1`.
- **Multi-Protocol Active Probers & Controllers**:
  - **Smart TVs, Audio & Media**: Roku ECP (`:8060`), DIAL v2.1, Chromecast Eureka (`:8008`), Samsung Tizen (`:8001`), AirPlay (`:7000`), **Sonos ZonePlayer UPnP SOAP AVTransport (`:1400`)**, **Plex (`:32400`)**, Spotify Connect ZeroConf.
  - **Smart Home, AI & Enterprise Infra**: Apple HomeKit (`_hap._tcp`), CSA Matter/Thread, **Philips Hue Bridge (`:80/api/config`)**, TP-Link Kasa TCP `9999` XOR cipher, Shelly Gen1/2/3 relays, **MQTT v3.1.1 anonymous broker auditor (`:1883`)**, **Ollama LLM server (`:11434`)**, **unauthenticated Docker API detector (`:2375`)**, SNMPv2c (UDP 161).
  - **Game Consoles & Gateways**: PlayStation 4/5 DDP (UDP 987/9302), 5G NR gateway (TMO-G4AR) cellular telemetry.

### 10-Stage Universal Hidden Entity De-Cloaker, RF Optimizer & Dual-Node Geiger Finder
- **10-Stage De-Cloaker**: correlates hidden 802.11 BSSIDs against visible parents using **64-bit microsecond hardware TSF clocks** (`nl80211`), silicon MAC masks, QBSS load, 802.11k RNR/MLO, and **Stage 10 temporal multipath RSSI co-variance (`Pearson r ≥ 0.85`)**.
- **Spectral Overlap Channel Optimizer**: adjacent-channel interference scoring across 2.4 GHz (1–11) and 5 GHz (36–165) with optimal non-overlapping recommendations.
- **Mobile Walk-Around RF Geiger & Dual-Node Triangulation (`/api/mobile/telemetry`)**: fuses live handset RSSI (802.11ax/be width, Wi-Fi 7/6/5), 3-axis magnetometer (µT), compass azimuth (°) with the stationary node, plus on-phone 28-port TCP banner auditing and SSDP discovery.

### Why-this-verdict, Identity Graph & Threat Field
- **Provenance**: every identity + threat links to its packets/evidence (`/api/device/{key}/evidence`) — no black-box scores.
- **Identity Graph**: `graph_nodes / graph_edges` (`/api/graph`, `/api/graph/spore` — signed capsules only) — `same_radio / talks_to / controls / observed_by` with confidence.
- **Threat Field**: Boltzmann hypotheses continuously collapsed — `EV = probability × impact`, coherence metric per device.
- **BLE Continuity (Stage 11) + Hidden Tether (Stage 12) + Passive Census (Stage 13)**: Apple `0x004C` decode, hotspot rate-profile, dwell-cycle census (`/api/ble/scan`, `/api/passive/census`).
- **Firmware exposure**: consent-gated, RFC1918-only, SSRF-safe (`/api/action/firmware-audit`).
- **Adaptive scans**: UCB1 bandit learns which probers matter per network (`/api/scan-strategy`).
- **Copilot**: `POST /api/explain` — plain-English verdict + suggested fix (`confirm_required=True`).
- **Control plane + UNDO**: `POST /api/control/{key}` (`/api/control`) for `power/media/lighting/network`; every action journalized with its inverse (`/api/actions`, `POST /api/actions/{id}/undo`).
- **Enforcement**: Guardian Shield quarantine via `iptables/nft` L3 DROP (RST fallback), OpenWrt `ubus`, and DNS sinkhole (`/api/net/dns/sinkhole`).
- **Observability**: Prometheus (`/api/metrics`), posture diffs, daily digest, detection-rule compiler with SHA-256 manifest.
- **Simple / Expert UI**: a verdict bar answers "Am I safe?" with the single top fix; per-device `OK / Check / Fix now` badges; accordions instead of ten stacked panels.

### 🗼 Operator Console (v4.9.0)
Two **private** operator surfaces ship with the daemon — token-gated, loopback-only by default, never published:
- **Business Control Room** (`/admin`) — paying customers, active licenses, lifetime revenue vs. MRR/ARR, lead funnel, Stripe status, 30-day mint chart, per-customer table. Operator licenses are reported separately from real revenue.
- **Watchtower** (`/watchtower`) — live request feed (method/path/status/latency/client), who is using the node right now, WebSocket session count, top endpoints, active alerts, and the license ledger — all in-memory, nothing leaves the machine.

### 🔐 Cryptographic Licensing (v4.9.0)
- Keys: `NP1-<TIER>-<payload>-<signature>` — **Ed25519** operator-signed, verifiable offline on any install.
- Private key lives at `~/.config/netwide/authority_ed25519.key` (mode 600); the **public** key ships in the app and can only verify.
- Stripe Checkout + hosted Payment Links + signed webhooks (fail-closed, replay-protected, idempotent).
- Privileged actions (mint/revoke/configure) always require the Sovereign Admin token.

---

## 🖥️ CLI Reference (`python3 -m netwide`)

```bash
python3 -m netwide scan                  # Deep multi-vector subnet scan & Rich device matrix
python3 -m netwide watch                 # Live auto-refreshing Terminal TUI Network Guardian
python3 -m netwide wifi                  # 2.4/5 GHz RF Spectrum, 10-Stage De-Cloaker & Channel Optimizer
python3 -m netwide audit                 # 5-Pillar Subnet Security & Cryptographic Posture Audit
python3 -m netwide domain cloudflare.com # DNS (A/AAAA/MX/NS/SPF/DMARC), TLS :443 X.509 & HTTP/3 Recon
python3 -m netwide sockets               # Audit local workstation listening ports, PIDs & RX/TX counters
python3 -m netwide cidr 192.168.12.0/24  # IPv4 / IPv6 Subnet & CIDR Calculator
python3 -m netwide oui Sonos             # Search 47,035+ IEEE OUI prefixes or unmask IPv6 EUI-64
python3 -m netwide speedtest             # Multi-stream WAN download/upload & Bufferbloat benchmark
python3 -m netwide graph                 # Unified Device Identity Graph
python3 -m netwide ble                   # BLE Continuity census (Stage 11)
python3 -m netwide passive               # Passive census dwell schedule & frames
python3 -m netwide metrics               # Prometheus exposition
python3 -m netwide threat                # Threat Field (collapse)
python3 -m netwide digest                # Daily posture digest
python3 -m netwide explain <key>         # Copilot: why this verdict?
python3 -m netwide control <key> power status # Universal control
python3 -m netwide scan-strategy home    # Adaptive bandit state
python3 -m netwide sinkhole bad.example  # DNS sinkhole add
python3 -m netwide rules                 # Detection rules list/compile
python3 -m netwide ar <bssid>            # AR room estimate
python3 -m netwide license status        # Active tier, expiry & masked key
python3 -m netwide license checkout --tier pro --plan lifetime   # Create a Stripe Checkout session
python3 -m netwide license verify --session cs_live_...          # Verify payment → mint + activate
python3 -m netwide authority show        # Ed25519 license authority status
```

---

## 🦈 Wireshark integration

The **Wireshark** tab runs the Wireshark command-line tools that are already
installed on the machine (`tshark`, `dumpcap`, `capinfos`, `editcap`). You get
live capture and the analysis views those tools provide:

| View | tshark option |
|---|---|
| Protocol hierarchy | `-z io,phs` |
| TCP and UDP conversations | `-z conv,tcp`, `-z conv,udp` |
| IPv4 endpoints | `-z endpoints,ip` |
| Per-second traffic | `-z io,stat,1` |
| Expert info (warnings, errors) | `-Y _ws.expert.message` |
| Packet list (first 200 frames) | `-T fields` |
| BPF capture filter and display filter | `-f`, `-Y` |

The two filter fields are grouped drop-downs: **92 capture filters** in 9 groups
and **248 display filters** in 20 groups (hosts, networks, ports, TCP flags, DNS,
DHCP, HTTP, TLS, SMB, Wi-Fi, expert problems and more). Each list ends with
**Custom filter…** which opens a text box for any other field. Every shipped
filter was compiled once with `tcpdump -ddd` (capture side) and parsed with
`tshark -Y` (display side), so none of them is a guess.

### Open a saved capture, and export the one you just took

- **Open file** reads a `.pcapng`, `.pcap` or `.cap` file that is already saved
  and fills every view from it. It does **not** open a live device, so it needs
  no root and no `cap_net_raw`. It works on a locked-down laptop, in Docker, and
  when the badge shows `read-only`.
- **Export file** saves the capture behind the current view to
  `~/Downloads`. A live capture is saved as `.pcapng`; a file you opened is
  saved in its own format, so the name never lies about the bytes.
- **Click a row to filter.** Click a protocol in the hierarchy (`tls`), a
  conversation (`ip.addr == A && ip.addr == B && tcp.port == a && tcp.port == b`)
  or an endpoint (`ip.addr == A`) and the display filter is set for you. The
  saved capture is read again at once, so you do not need a new capture. The
  filter also shows in the display box, where you can edit or clear it.
- Saved captures stay on this machine in `~/.config/netwide/captures` (mode
  `0600`). Netwide keeps the newest 8 and deletes older ones.

API: `GET /api/pcap/status`, `GET /api/pcap/interfaces`,
`POST /api/pcap/capture` with `{iface, seconds, filter, display}`,
`POST /api/pcap/open?name=<file>` with the capture bytes as the body,
`POST /api/pcap/open-path` with `{path, display}` (desktop shell only),
`POST /api/pcap/refilter` with `{capture_id, display}`, and
`GET /api/pcap/export/<capture_id>`.

Capture needs the `cap_net_raw` capability that the `wireshark` package sets on
`/usr/bin/dumpcap`. Add your user to the `wireshark` group if capture fails.

**License boundary.** Wireshark is GPL-2.0. This project does not copy,
vendor, link or modify Wireshark source code. It calls the installed binaries
as separate processes over their public command line, which is what the
`tshark` man page documents. Capture files stay on this machine and never leave it.

## 🔐 Privacy & Architecture

- **100% on-device.** No account, no cloud, no telemetry. The daemon binds `127.0.0.1` by default.
- **Tamper-evident ledger** — every scan, control action, and licensing event is hash-chained (`/api/ledger/verify`).
- **SSRF-safe** by default: firmware/domain intel is RFC1918-only and consent-gated.
- **Raw sockets** where needed (nmap/mtr/ARP), with a graceful userspace fallback.

---

## 📸 Screenshots

| Workbench | De-Cloaker | RF Geiger | LAN Control | Topology |
| :---: | :---: | :---: | :---: | :---: |
| ![Workbench](play_store_assets/tablet_screenshot_1_workbench_1920x1080.png) | ![De-Cloaker](play_store_assets/phone_screenshot_1_decloaker_1080x1920.png) | ![RF](play_store_assets/phone_screenshot_2_geiger_1080x1920.png) | ![Control](play_store_assets/phone_screenshot_3_lan_control_1080x1920.png) | ![Topology](play_store_assets/phone_screenshot_4_topology_1080x1920.png) |

---

## 📣 Share Netwide

- 🌐 **Storefront & docs**: https://kaleidoscope-conscious.github.io/netwide/
- 💬 **Discussions**: https://github.com/kaleidoscope-conscious/netwide/discussions
- 🐛 **Issues & roadmap**: https://github.com/kaleidoscope-conscious/netwide/issues
- 📋 **Promo kit (copy-paste posts + share links)**: https://gist.github.com/kaleidoscope-conscious/8d5adee1d7fb31ef81522dca0f7506e9
- 🐦 **[Share on X](https://twitter.com/intent/tweet?text=Netwide%20-%20see%20every%20device%20on%20your%20Wi-Fi%2C%20unmask%20hidden%20gadgets%2C%20quarantine%20freeloaders.%20100%25%20on-device.&url=https%3A%2F%2Fkaleidoscope-conscious.github.io%2Fnetwide%2F)** · **[Reddit](https://www.reddit.com/submit?url=https%3A%2F%2Fkaleidoscope-conscious.github.io%2Fnetwide%2F&title=Netwide%3A%20see%20every%20device%20on%20your%20network)** · **[LinkedIn](https://www.linkedin.com/sharing/share-offsite/?url=https%3A%2F%2Fkaleidoscope-conscious.github.io%2Fnetwide%2F)** · **[HN](https://news.ycombinator.com/submitlink?u=https%3A%2F%2Fkaleidoscope-conscious.github.io%2Fnetwide%2F&t=Netwide%3A%20see%20every%20device%20on%20your%20network)** · **[Telegram](https://t.me/share/url?url=https%3A%2F%2Fkaleidoscope-conscious.github.io%2Fnetwide%2F&text=Netwide%3A%20see%20every%20device%20on%20your%20network)** · **[WhatsApp](https://wa.me/?text=Netwide%3A%20see%20every%20device%20on%20your%20network%20-%20https%3A%2F%2Fkaleidoscope-conscious.github.io%2Fnetwide%2F)**

---

## ❤️ Support Netwide

Development is sovereign-funded by the community:

- **[Become a GitHub Sponsor](https://github.com/sponsors/kaleidoscopeAI)** — monthly or one-time
- **[Donate via PayPal](https://paypal.me/jgraham1000)** — one-time tip, any amount
- **[Buy a Pro or Enterprise license](https://kaleidoscope-conscious.github.io/netwide/)** — the strongest support there is

---

## 📄 License

**7-Day Free Trial** is included out-of-the-box for evaluation with full Pro Guardian capabilities. **Pro Guardian and Sovereign Enterprise are paid
tiers** unlocked by a signed `NP1-*` key, and commercial/managed use of the
Software requires a written licence.

Full terms: [`LICENSE.md`](LICENSE.md) · privacy policy: `privacy.html`.

*Want Netwide packaged for F-Droid, Flathub, your distro, or an awesome-list
entry? Those platforms require an OSI-approved licence — say the word and the
Community Edition can be relicensed (e.g. AGPL-3.0) in a single commit.*

© Netwide — built for people who want their network back.
