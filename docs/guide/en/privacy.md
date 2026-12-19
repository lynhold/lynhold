# Privacy and scope of protection

This page explains what this device protects, what each party can see, and which matters you need to handle yourself.

## What this device does

- All traffic of the phones and computers connected to this device, including domain name resolution, leaves only through the encrypted tunnel. Domain names are resolved on the exit side.
- When the tunnel is interrupted, the device enters protective block and blocks all outbound traffic until the line recovers. Apart from the two cases listed below, the device always connects to the internet only through the encrypted tunnel.
- The connections of the device itself, including subscription updates, time synchronization and tunnel program updates, also go through the encrypted tunnel (the system line). The device gets the exit IP shown on Overview from Cloudflare through the current line (from the echo address of your own server when one is set, which then also provides the time; see [Own server](system.md#own-server)), and looks up the exit location in an IP address database built into the device, without any query over the internet.
- **Check the current device** on the **Devices** page reaches the Cloudflare STUN server from the browser through the tunnel, and only when you click **Start check**. Cloudflare sees the exit IP. The browser compares the result itself and does not send it to this device. See [Check the current device](overview.md#check-the-current-device).
- The first exception is the first connection in the setup wizard. When the device has no working line yet, and with your consent for that occasion, it resolves domain names directly and retrieves a subscription once. See [step 3 of the setup wizard](setup.md#step-3-import-a-subscription-or-node).
- The second exception is public WiFi that requires a web login. During protective block, the device contacts `captive.apple.com` and `connectivitycheck.gstatic.com` directly through the upstream network to check whether a login is required. Phones run the same check themselves, and the requests contain no information about you. After you click **Sign in on this device**, the network connections and DNS lookups of every app on that one device go directly through the upstream network for at most 10 minutes. See [This network requires a web login](overview.md#this-network-requires-a-web-login).
- Nodes, credentials, subscriptions, groups and lines, and PPPoE accounts are stored encrypted on the device.
- The device keeps its logs in memory only. A restart clears them. The websites you visit, the domain names you look up, your subscription links and the names of the devices in your home are excluded from the logs.
- The admin page is accessible only from the WiFi and local network port side of this device.

## What each party can see

| Who | Can see | Cannot see |
|---|---|---|
| ISP | The connection between your home and the entry server, the traffic volume and timing; [connection latency](#connection-latency-can-show-that-you-use-a-proxy) can show that you use a proxy | The websites you visit and their content |
| The modem and its management app | One device (this device) | The phones and computers in your home that are connected to this device |
| Entry server | The public IP of your home; with a single hop, also the websites you visit | With multiple hops: the websites you visit and their content |
| Exit server | The websites you visit, and content that HTTPS does not encrypt | With multiple hops: the public IP of your home |
| Website | Exit IP; [connection latency](#connection-latency-can-show-that-you-use-a-proxy) can show that you use a proxy | The public IP of your home |
| Public WiFi operator (while the login window is open) | The sites and services that the signing-in device connects to; the device's login check | Traffic of other devices; traffic after the window closes |

Notes:

- Whether your ISP can recognize from protocol features that you use a proxy depends on the entry protocol (latency is another way; see [Connection latency](#connection-latency-can-show-that-you-use-a-proxy)). VLESS + REALITY and Hysteria2 with obfuscation enabled are harder to identify. Shadowsocks, WireGuard and VMess without TLS are easy to identify when they serve as the entry, and the line then shows **The entry protocol is easy for an ISP to identify.**
- The exit server can see unencrypted content. Use HTTPS when you visit websites.
- When you are the only user of the exit IP (for example, with your own server), websites can attribute all visits from this IP to the same person. An exit that many people share prevents this attribution; see [Add a shared exit](lines.md#add-a-shared-exit).
- When a node is relayed through a CDN, the CDN takes the role of the hop that it is part of. As the entry, it sees the public IP of your home. As the exit, it sees the websites you visit. The device treats nodes with ECH, and nodes with the WebSocket, gRPC or HTTPUpgrade transport whose address differs from their server name (SNI), as relayed through a CDN: when such a node is the single hop or the last hop, the line shows **Note · Relayed through a CDN: the CDN can see your destinations. To hide them from the CDN, add another hop after this node.** For other nodes, ask the provider whether a CDN is involved.

## Single hop and multi-hop

- Single hop: one server knows both who you are (the IP of your home) and what you visit.
- Multi-hop: the entry knows only who you are, and the exit knows only what you visit. The device encrypts the traffic in layers, starting on the device itself, so the entry server sees only the ciphertext sent to the next hop.

The effect of multi-hop depends on two independent providers operating the entry and the exit. When both belong to the same provider, or when the two providers exchange data, together they can still match you to the websites you visit. In the current version, you need to check the providers of the entry and the exit yourself.

For details, see [Lines](lines.md#single-hop-and-multi-hop).

## Traffic timing correlation

Someone who observes both the entry and the exit at the same time (for example, an agency that can monitor large parts of the network) can compare the timing and volume of the traffic at both ends and link you to the websites you visit. Encryption and multi-hop cannot eliminate this correlation.

## Connection latency can show that you use a proxy

Encryption hides content. It cannot hide timing. When a phone opens a website, it first sets up a TCP connection and then performs the TLS handshake. Each needs one round trip. With direct access, both take about the same time. Through a proxy, the exit server answers the first one in place of the phone, while the second one travels all the way to the phone and back, so it is noticeably slower.

Both websites and your ISP can measure this difference. It shows only that you use a proxy and roughly how far away you are. A website cannot derive the public IP of your home from it, and your ISP cannot derive the websites you visit.

**On the website side**, the difference is about the round-trip time from your home through every hop to the exit. The farther the servers and the more hops, the larger the difference. Changing the proxy protocol has no effect on it; what matters is the type of the last hop:

| Last hop | Difference between the two round trips |
|---|---|
| Proxy protocols such as Shadowsocks, VLESS and Hysteria2 | Yes |
| WireGuard, where a proxy program such as sing-box handles the connections on the server | Yes |
| WireGuard, where the server only forwards packets (usually the case when it is set up with `wg-quick`) | No |

Measured in a simulated environment, on a 2-hop line with a round trip of 180 milliseconds from the home to the exit, the difference was about 180 milliseconds with the first two types of last hop and about 0 with the third.

The third type still leaves another trace: a website can ping the exit IP, and the result is much shorter than the round trip of the connection. Turning off ping replies on the exit server makes the measurement harder, but other methods remain.

**On the ISP side**, the entry server confirms quickly that it received the data, while the reply from the website arrives much later. The difference is about one to three times the round-trip time from the entry server to the website: the farther the entry is from the servers behind it and from the website, the larger the difference. Hysteria2 with obfuscation shows it too. VLESS + REALITY has one more: the server first connects to the borrowed website and only then answers the handshake, so the farther apart the two are, the slower the answer.

Ways to reduce the difference:

- If you are concerned about websites: use WireGuard on a server that only forwards packets as the last hop, and keep VLESS + REALITY or Hysteria2 with obfuscation as hop 1.
- If you are concerned about your ISP: choose an entry server that is close to the servers behind it.
- When you set up VLESS + REALITY yourself, borrow a website that is close to the server.

These methods only reduce the difference. This device cannot remove it, because the server is the one that answers first. Websites also have other ways to tell, for example that the exit IP belongs to a data center.

## Matters you need to handle yourself

The following matters are outside the scope of protection of this device:

- **Accounts and browsers**: websites identify you through the accounts that you sign in to, cookies, the browser fingerprint, the time zone and the language. This is independent of the exit IP.
- **Automatic network switching on phones**: when the WiFi signal is weak, a phone may switch to mobile data automatically, and the traffic then leaves directly through the mobile carrier network. Turn off features such as "WLAN assistant" and "adaptive WLAN" on your phone, and delete other saved WiFi networks.
- **Location services**: the GPS and WiFi-scanning location of your phone are unrelated to this device. Turn them off on your phone as required.
- **WiFi name**: everyone nearby can see the WiFi name. Use a name that is unrelated to the purpose of this router. **Prevent collection by location services (adds _nomap to the name)** in the WiFi settings is on by default; some location services exclude WiFi networks whose names end in `_nomap` from their location databases.
- **Payment identity for servers**: server providers and VPN providers hold your payment information. If required, use an anonymous payment method, and consider the jurisdiction of the provider.
- **Local law**: in some regions, owning or using this kind of device is a legal risk in itself.
- **Physical security of the device**: the current version has no trusted boot yet. If the device leaves your control and you get it back later, its software may have been modified.

## Content stored on the device

| Content | How it is stored |
|---|---|
| Nodes, credentials, subscription links, groups and lines, PPPoE accounts | Encrypted. For the unlock methods, see [Unlock after power loss](system.md#unlock-after-power-loss). |
| WiFi name and password | Unencrypted. The device keeps broadcasting the WiFi while it is locked, so that you can connect and unlock it. Kept across firmware upgrades and deleted by an emergency wipe. |
| WiFi country or region, bands and channels | Unencrypted. Kept across firmware upgrades and emergency wipes. The WiFi signal broadcasts these settings at all times. |
| The admin page certificate and the verification value of the admin password | Unencrypted. The admin password itself cannot be recovered from the verification value. |
| Installed tunnel program updates | Stored on the device and kept after an emergency wipe. |
| Backup made during a firmware upgrade | During an upgrade, the data to retain is first backed up to the boot partition of the storage; the new firmware restores it at startup and deletes the backup. The deleted backup can remain in the free space of the storage: its encrypted configuration is like any other leftover copy (see [Emergency wipe](system.md#emergency-wipe)), and its WiFi name and password are unencrypted. |
| The system from before an upgrade | After an upgrade, the previous system partition (with the encrypted configuration from before the upgrade) is kept until the new firmware is usable: with automatic unlock it is zeroed as soon as the new firmware passes its check; with the password unlock method it is zeroed after the first unlock. If the new firmware does not start correctly and the device returns to the previous system, the partition of the new firmware is zeroed instead. An emergency wipe zeroes it too. |
| Downloaded configuration backups | Stored on your phone or computer, not on the device. Encrypted with the admin password at the time of the download, and only as strong as that password. An emergency wipe and a duress password do not delete them. See [Backup and restore](system.md#backup-and-restore). |

The protection of the two unlock methods:

- **Automatic unlock (default)**: if someone takes or copies only the storage, the configuration cannot be read. If someone takes the whole device, the configuration can be read.
- **Unlock with the password each time**: if someone takes the whole device, the configuration also cannot be read. The cost is that someone must enter the password after every power loss.

## Emergencies

- **Disconnect all devices immediately**: on **Overview**, click **Emergency cut-off**. Nodes and settings are kept, and you can restore access at any time.
- **Delete all configuration on the device**: on **System**, click **Emergency wipe** and hold for 3 seconds. A wipe cannot be undone. Delete downloaded configuration backups separately.
- **If someone forces you to give up the password**: set a [duress password](system.md#duress-password) in advance. If someone enters it on the login page or any other page that asks for the admin password, this device runs an emergency wipe at once, and the page shows the same message as for a wrong password.

What an emergency wipe can achieve:

- With automatic unlock, the device first deletes the device key from the TPM. Even if old encrypted files remain on the storage, they can no longer be decrypted.<!-- 待核实：依赖 TPM 删除 NV 索引后确实不再保留密钥（真机未核实，R5，DESIGN §11.7）；存储的 discard 效果同样未核实 -->
- With password unlock, the storage chip may keep old encrypted copies. Someone who knows the old admin password may be able to decrypt these copies.

For details, see [Differences between emergency cut-off, lock and emergency wipe](system.md#differences-between-emergency-cut-off-lock-and-emergency-wipe).
