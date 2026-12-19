English · [简体中文](README.zh-CN.md)

# Lynhold

[![Lynhold, a privacy router for the home: all traffic goes through encrypted tunnels only](docs/img/lynhold-banner.png)](https://lynhold.com)

Website: **[lynhold.com](https://lynhold.com)**. The picture is a concept render; the production hardware has not been chosen yet (see [Hardware](#hardware)).

**A privacy router for the home.** Lynhold connects behind your modem or existing router and broadcasts its own WiFi. Every phone, laptop and TV on that WiFi sends all of its traffic, including DNS, through encrypted tunnels to servers that you choose. There are no apps to install on your devices. When the tunnel is down, the network is off: the device never falls back to a direct connection.

> **Status: in development, not ready for use.** Version 0.1 has not been released. The software has been tested in a simulated network and on the real firmware in virtual machines, but not yet on production hardware, and no independent security audit has taken place. There are no firmware downloads yet.

Lynhold does not include servers. You import a subscription from a provider, or add your own servers.

## How it works

```
your devices ── WiFi ──> Lynhold ──> modem ──> ISP ──> entry server ──> exit server ──> website
                         encrypts everything           (hop 1)          (hop 2)
```

A line has 1 to 8 hops. The device wraps each hop in its own layer of encryption, so on a two-hop line:

| Party | Can see | Cannot see |
|---|---|---|
| Modem | One device | The devices behind it |
| ISP | An encrypted connection, its size and timing | The sites and content you access |
| Entry server | Your public IP | The sites you visit |
| Exit server | The sites you visit and any unencrypted content | Your public IP |
| Website | The exit IP | Your public IP |

The entry knows who you are; the exit knows where you go. For the best separation, use different providers for the entry and the exit.

### Fail-closed by design

The security boundary is the kernel firewall (nftables and policy routing), not the tunnel program:

- On the upstream port, only encrypted traffic to the entry servers of the lines in use may leave, plus DHCP with your modem. Everything else is dropped, including frames sent through raw sockets.
- If the tunnel program crashes, is updated, or a server stops answering, the device enters protective block: your devices lose internet access, and no traffic takes a direct path. When the line recovers, the device reconnects automatically.
- If the firewall cannot load completely at start-up, the network does not start.
- An audit loop checks the firewall continuously. If the firewall has been changed, the device blocks all outbound traffic.

Traffic leaves outside the tunnel only in these cases:

- **First setup**: one direct connection to fetch your first subscription, after you confirm it.
- **Networks with a web login** (hotels, airports): when the upstream has an address but no internet access, the device sends two connectivity checks, the same plain requests that a phone sends on any network. If a login is needed, you open a login window for one device, for at most 10 minutes. Every other device stays offline.

### What Lynhold does not protect

- Accounts, cookies, browser fingerprints, time zone and language settings.
- Devices that leave its WiFi, for example a phone that switches to mobile data.
- An adversary who can watch both the entry and the exit and correlate traffic timing.
- The identity used to pay for your servers.

See the user guide's [Privacy and scope of protection](docs/guide/en/privacy.md) for details.

## Features in v0.1

**Network**
- Lines of 1 to 8 hops; save several lines and switch at any time.
- Groups pick the node with the lowest latency automatically, or stay on a pinned node.
- Split routing (advanced): send chosen domains or IP ranges through another encrypted line. A direct route does not exist.
- Per-device lines: keep one device on its own line while the others follow the current line. When that line is down, only that device loses internet access; it never moves to another line.
- DNS follows the exit: names are resolved at the exit of the line. Devices that use hard-coded DNS servers, DNS over HTTPS or DNS over TLS stay inside the tunnel.
- Upstream: Ethernet (DHCP, manual address or PPPoE), a nearby WiFi network, networks that require a web login, and IPv6-only networks.
- Wired client ports. A port is isolated when another router or a modem is detected on it.
- The upstream port uses a random MAC address and sends no host name. The WiFi name gets the `_nomap` suffix by default.

**Import**
- Subscription links, share links and QR codes; Clash / mihomo YAML; sing-box JSON; WireGuard, AmneziaWG and OpenVPN configuration files.
- The device fetches subscriptions through the tunnel and shows a preview before applying. Subscriptions update automatically once a day; you can turn this off per subscription.
- A sandboxed, unprivileged process parses everything that comes from outside.

**Device security**
- The configuration is encrypted at rest. The key is sealed in TPM 2.0 (automatic unlock) or derived from a password (password unlock).
- Emergency wipe and an optional duress password: entering the duress password wipes the device, and the page shows the same message as for a wrong password.
- Logs stay in memory and contain no visited destinations, domain names or client device names.
- Encrypted configuration backup and restore.

**Updates**
- The device checks for updates daily. Updates are signed (Ed25519), downloaded through the tunnel and protected against downgrade.
- Firmware updates write to a second system partition. If the new system does not confirm a good start, the device returns to the previous one.

**Admin page**
- A mobile-first web page at `https://10.88.1.1/`, in English and Chinese.
- A 4-step setup wizard, an overview with per-hop latency and the exit IP with its country, a devices page, and a browser self-check for WebRTC, IPv6 and DNS.

## Supported protocols

VLESS (REALITY, TLS, VLESS encryption or no security layer), Trojan, VMess (AEAD), Hysteria2, Hysteria (version 1), TUIC (version 5), AnyTLS, Snell (versions 4, 5 and 6), Shadowsocks (2022 and AEAD, with simple-obfs, v2ray-plugin or ShadowTLS version 3), WireGuard, AmneziaWG, OpenVPN, OpenConnect and Tailscale. SOCKS5, HTTP proxies and SSH can be the second hop or later.

- Transports: TCP, WebSocket, gRPC, HTTPUpgrade, XHTTP and mKCP. TLS nodes of VLESS, Trojan, VMess and AnyTLS support ECH, for example nodes relayed through a CDN.
- XHTTP, mKCP and VLESS encryption run in Xray, a second tunnel program on the device.
- AmneziaWG (first hop only) and single-hop WireGuard lines run in the kernel.
- Not supported yet: Tor and Tor bridges, NaiveProxy, MASQUE and Cloudflare WARP.

The full list, including import details and the reason shown for each skipped entry, is in [Nodes, groups and subscriptions](docs/guide/en/nodes.md).

## Hardware

The planned main platform is an x86-64 mini PC with a WiFi 6 card (MediaTek MT7915 or MT7916) and TPM 2.0, running OpenWrt 25.12. The production unit has not been chosen yet. The firmware currently runs in QEMU, where WiFi uses the simulated `mac80211_hwsim` radio.

Experimental: an image for the GL.iNet Flint 2 (GL-MT6000, 64-bit ARM) can be built from source. It has not been tested on the device yet. The Flint 2 has no TPM, so the administrator password is needed after every power cut. Devices on its LAN ports cannot reach each other, and new firmware is announced on the admin page but has to be flashed manually on this model.

## Known limitations

- Client IPv6 and the throughput of two-hop lines have not been measured yet.
- WiFi has been tested only with simulated radios.
- The Flint 2 image is experimental and untested on the device.
- When Hysteria (version 1) is the first hop, a request sometimes gets no answer after switching lines. The cause is not known yet.
- A group either selects automatically or stays on one node. Failover by priority and rotation come later.
- Later versions: separate lines per WiFi network, several upstream connections with failover, Tor, more interface languages.

The release checklist, with every test run and open item, is in [docs/v0.1-release.md](docs/v0.1-release.md) (in Chinese).

## Repository layout

| Path | Contents |
|---|---|
| `privd/` | Rust: `privd` (control daemon: configuration transactions, firewall sets, audit, vault, updates), `privparse` (sandboxed fetcher and parser), `privd-gen` (configuration generator for tests), `privd-release` (creates and signs release manifests) |
| `privweb/` | Rust: HTTPS gateway for the admin page. It runs unprivileged and exposes a fixed set of views and changes |
| `web/` | Svelte 5 admin page |
| `guard/` | nftables firewall: layer 3, bridge and netdev tables |
| `firmware/` | OpenWrt image build, A/B partition layout, kernel modules, license notices, and the QEMU tests in `firmware/qemu/` |
| `sim/` | Simulated network (Linux network namespaces): client, router, ISP and servers, with packet capture on the upstream port in every test |
| `tools/upstream/` | Upstream tracking and vulnerability scan for the tunnel programs, Go, OpenWrt and packages |
| `site/` | Product website (static, generated by `site/build.py`) |
| `docs/` | Design document, user guide, test findings, release checklist, parts lists |
| `hardware/` | 3D-printable prototype case |

The code and file names inside the device keep the earlier code name mask, for example `mask-tunnel` and `/usr/share/mask`. The tunnel program `mask-tunnel` is a patched build of [sing-box](https://github.com/SagerNet/sing-box). The patches are the `*.patch` files in `sim/`.

## Building and testing

All commands run from the repository root. The simulated network and the virtual machine tests need root on Linux. Each directory's README lists the full requirements (in Chinese): [web/README.md](web/README.md), [sim/README.md](sim/README.md); the firmware build, its requirements and its options are in [BUILDING.md](BUILDING.md).

Admin page (Node.js 22). Build it first, so that `privweb` embeds it:

```bash
cd web && npm ci && npm run build && npm run check && npm test
```

Rust (the version in `rust-toolchain.toml`; rustup installs it on first use):

```bash
cargo build --workspace
```

```bash
cargo test --workspace
```

Simulated network: build the tunnel programs and test servers as described in [sim/README.md](sim/README.md) (Go, nftables, tcpdump, dnsmasq, OpenVPN, ocserv, and Python with pytest, scapy and cryptography), then:

```bash
sudo python3 -m pytest sim/tests -v
```

Firmware image (OpenWrt Image Builder, output in `firmware/out/`; the build is reproducible, see [BUILDING.md](BUILDING.md)) and the tests that run it in QEMU:

```bash
firmware/build.sh
```

```bash
sudo python3 -m pytest firmware/qemu/tests -v
```

## Documentation

- [User guide](docs/guide/README.md) (English and Chinese): setup, overview states, nodes, lines, system settings, troubleshooting.
- [DESIGN.md](docs/DESIGN.md) (Chinese): threat model, decision log, firewall, data plane, control plane, test plan and roadmap.
- [sim-findings.md](docs/sim-findings.md) (Chinese): every test run and every problem found, with the fix.
- [v0.1-release.md](docs/v0.1-release.md) (Chinese): release checklist and known limitations.
- [BUILDING.md](BUILDING.md): how to build the firmware and how to check that an official image was built from this source code.
- [CONTRIBUTING.md](CONTRIBUTING.md): how to report bugs and contribute changes.
- [SECURITY.md](SECURITY.md): how to report a vulnerability privately.

## License

Copyright (C) 2026 Lynhold contributors.

The code and documents in this repository are free software: you can redistribute them and modify them under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version (SPDX: `GPL-3.0-or-later`). They come with no warranty. The full text is in [LICENSE](LICENSE).

These files keep the license of the third-party work they contain or change:

- `sim/*.patch`: changes to sing-box, sing-tun and the Tailscale fork used by sing-box. Each patch has the license of the code it changes.
- `firmware/build.sh` changes some OpenWrt files while it builds the image. These changes have the license of the file they change. The firmware's license notices list the files and their licenses.
- `site/assets/fonts/` and the copies in `site/dist/`: the fonts are under the SIL Open Font License 1.1, with the license text next to each font.

A firmware image is a collection of many separate programs, each under its own license. Each firmware build generates the notices in `/usr/share/mask/licenses/THIRD_PARTY_NOTICES.txt` (see `firmware/licenses/`), and `firmware/source-bundle.sh` collects the source code of a build.

The license grants no rights to the name Lynhold (GPL-3.0 section 7(e)). Give a modified firmware that you distribute a different name. Only the official builds are signed with the official release keys.
