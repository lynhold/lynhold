# Nodes, groups and subscriptions

The **Nodes** page lists all groups and the nodes in them. On this page you import new nodes, manage subscriptions, choose which node a group uses, and add Tailscale and OpenConnect nodes.

## Page contents

Each group appears as a card:

- The top row of the card: the group name. A group from a subscription is marked **Subscription**, and when subscription changes are waiting for confirmation, it is also marked **Update awaiting confirmation** (see [Automatic updates](#automatic-updates)). Below the name, the card shows how the group selects its node:
  - **Automatically selects the lowest-latency node · N nodes**;
  - **Pinned node "…" · N nodes**;
  - a group with only 1 node shows only **1 node**.
- Click the top row of the card to open the group page. See [Groups](#groups).
- One row per node: the name, protocol, server address and port, and the status:
  - In a group with more than 1 node, the node in use is marked **In use**.
  - In a group with automatic selection (more than 1 node): the latency (in milliseconds), **Connection failed** or **Not tested**. The device measures the latency of these nodes periodically. **Not tested** means that the node has not been measured yet.
  - In other groups: only the node that the current line is using shows a status, **Working** or **Connection failed**.

The upper-right corner of the page has the **Import** button and **More actions** (⋯), which contains **Tailscale** and **OpenConnect**.

## Import nodes

### What you can import

The import box detects the following content automatically:

| Type | Description |
|---|---|
| Subscription link | Starts with `https://`. A subscription can be a list of share links (including base64-encoded lists), Clash / mihomo YAML, sing-box JSON or the SIP008 format. |
| Share link | `vless://` (VLESS, including REALITY, TLS and VLESS encryption), `trojan://`, `vmess://` (v2rayN format), `hysteria2://` or `hy2://`, `hysteria://`, `tuic://`, `anytls://`, `snell://`, `ss://` (Shadowsocks, including plugins), `wireguard://`, `socks5://` (SOCKS5). You can paste several lines at once. |
| Configuration text | WireGuard and AmneziaWG `.conf` configurations, OpenVPN `.ovpn` configurations, and the content of the subscription formats above. You can paste the text, or click **Choose file** and select a text file (200 KB or smaller). |

Supported protocols: VLESS (REALITY, TLS, VLESS encryption or no security layer), Trojan, VMess, Hysteria2, Hysteria (version 1), TUIC (version 5), AnyTLS, Snell (versions 4, 5 and 6), Shadowsocks, WireGuard, AmneziaWG, OpenVPN, and SOCKS5, HTTP proxy and SSH, which can only be the second hop or later (see [Nodes for the second hop or later](#nodes-for-the-second-hop-or-later)). VLESS, Trojan and VMess support the TCP, WebSocket, gRPC, HTTPUpgrade and XHTTP transports and HTTP obfuscation over TCP; VLESS and VMess also support mKCP. VLESS + REALITY supports TCP, gRPC and XHTTP among them. Xray on the device carries XHTTP, mKCP, HTTP obfuscation over TCP, VLESS encryption, and nodes that verify the server certificate by a certificate hash or a certificate name; see [Nodes carried by Xray](#nodes-carried-by-xray). Shadowsocks supports simple-obfs (obfs-local), v2ray-plugin (WebSocket mode) and ShadowTLS (version 3). TLS nodes of VLESS, Trojan, VMess and AnyTLS support ECH; see [ECH](#ech). You add Tailscale and OpenConnect nodes through separate forms; see [Tailscale](#tailscale) and [OpenConnect](#openconnect). For OpenVPN, see [OpenVPN](#openvpn); for AmneziaWG, see [AmneziaWG](#amneziawg).

A Shadowsocks node with ShadowTLS carries TCP only, unless the node enables UDP over TCP (the server must support it). A line that uses such a node for any hop refuses UDP connections and shows **Note · This line carries TCP only and refuses UDP connections. Web pages and most apps work as usual; voice calls and some games may be affected.**

For a link in QR code form, click **Scan QR code** and take or choose a picture of the QR code. Your browser reads the QR code and places its content in the import box; only this text is sent to the device. The page shows **The QR code content is now in the field. Review it before you continue.** After you review it, click **Check**.

You can also import a subscription link that starts with `http://`. The page then shows the notice **Risk · The subscription link is unencrypted (http://); the content can be read and altered in transit.**

### Import steps

1. On the **Nodes** page, click **Import** to open **Import nodes**.
2. Paste the content, or click **Choose file**.
3. Click **Check**. The device parses the content and shows a preview. The device retrieves subscription links through the encrypted tunnel.

![Import preview](../img/en/nodes-import-preview.png)

The preview contains:

- **N nodes can be imported** and the number of nodes for each protocol;
- the skipped entries, for example **Skipped "…": Unsupported protocol.** When more than 3 entries are skipped, the page combines them into **N other entries were skipped (notes or unsupported protocols).** Click **Show details** to expand the list;
- **Note ·** and **Risk ·** notices, which name the nodes concerned. The notices are for your information only, and the import proceeds as usual;
- if the subscription provides usage information, **Subscription usage: … of …**.

4. If required, enter a name in **Group name (optional)**. If you leave it empty, the group is named after the server name of the subscription or the name of the first node.
5. Set **Use immediately after import**:
   - On: after the import, the device switches to the line of the new group. The previous line is kept, and you can switch back to it under **Lines** at any time. The device saves the imported nodes only after the new line connects. If the new line fails to connect, the page shows **The new line could not connect. Nothing was imported and the network is unchanged. Reason: …**
   - Off: after the import, you can switch under **Lines**. With this option off, the import needs the current line to be working.
   - If no working line exists (for example during a protective block), this option is on by default. Keep it on.
6. Click **Import**.

After the import, the device creates a new group and a single-hop line with the same name.

### Skipped entries

| Message on the page | Cause |
|---|---|
| **This entry is a note in the subscription (for example, remaining data).** | A placeholder entry that the subscription uses to show data usage or the expiry time. |
| **Unsupported protocol.** | The current version does not support this protocol yet, for example NaiveProxy. HTTP proxies and SSH have no common share-link format, so `http://` and `ssh://` links show this message too; import them with a Clash / mihomo or sing-box configuration instead. |
| **Only SOCKS5 is supported; SOCKS4 nodes are skipped.** | The node uses SOCKS4. |
| **The configuration refers to an external certificate or key file. Paste the file contents into the configuration and import again.** | The `.ovpn` file or the SSH node refers to a certificate or key by a file path. |
| **This OpenVPN configuration requires a username and password; enter them in the import box.** | See [OpenVPN](#openvpn). |
| **This server address names a host other than the first server in the file and was left out: …** | See [OpenVPN](#openvpn). |
| **The OpenVPN configuration enables compression. …** | The server enables compression. Ask your provider to turn it off (`compress` without an algorithm and `comp-lzo no` can be imported). |
| **SOCKS5, HTTP proxy and SSH nodes can only be the second hop or later and were skipped; import them separately.** | Such nodes were imported together with other nodes, or a subscription update found them while the group is a first hop. |
| **Only TUIC version 5 is supported.** | The TUIC node has a token and no UUID or password (version 4). |
| **Hysteria nodes are supported over UDP only.** | The Hysteria node uses the faketcp or wechat-video mode. |
| **Only Snell versions 4, 5 and 6 are supported.** | The Snell node is version 1, 2 or 3. Version 5 nodes connect as version 4. |
| **Only ShadowTLS version 3 is supported.** | The Shadowsocks node uses ShadowTLS version 1 or 2. |
| **Invalid Shadowsocks plugin options.** | The options of the Shadowsocks plugin are malformed. |
| **VLESS is supported with REALITY, TLS or no security layer.** | The VLESS node uses another security method. |
| **Invalid VLESS encryption setting.** | The encryption parameter of the VLESS node has a wrong format. |
| **This VLESS node uses neither TLS nor VLESS encryption. Xray refuses such connections.** | See [Nodes carried by Xray](#nodes-carried-by-xray). |
| **This node asks to skip certificate verification. Use a certificate hash (pinnedPeerCertSha256) to identify the server certificate instead.** | See [Nodes carried by Xray](#nodes-carried-by-xray). |
| **One import can add at most 1000 nodes carried by Xray. The rest were skipped.** | One import contains more than 1000 XHTTP, mKCP or similar nodes. |
| **Trojan is supported over TLS only.** | The Trojan node uses something other than TLS, for example REALITY. |
| **Unsupported VMess cipher.** | The cipher of the VMess node is outside auto, aes-128-gcm, chacha20-poly1305, none and zero. |
| **Unsupported security layer.** | The VMess node uses a security layer other than TLS, for example REALITY. |
| **Unsupported transport.** | The node uses a transport such as HTTP/2 or QUIC, a VLESS + REALITY node uses a transport other than TCP, gRPC and XHTTP, or an mKCP node enables TLS or REALITY. |
| **Unsupported TCP obfuscation type.** | The TCP transport of the node uses a header obfuscation other than HTTP. |
| **HTTP obfuscation over TCP supports only the GET method.** | The HTTP obfuscation of the node uses a request method other than GET. |
| **Separate XHTTP download settings (downloadSettings) are unsupported.** | The XHTTP node sends uploads and downloads through different servers. |
| **Unsupported XHTTP mode.** | The XHTTP mode is none of auto, packet-up, stream-up and stream-one. |
| **Unsupported XHTTP extra option.** or **Invalid XHTTP extra options.** | The XHTTP node has an extra option the device does not recognize, or an option has a wrong value. |
| **Unsupported mKCP obfuscation type.** | The mKCP node uses a DNS header, xdns, xicmp or a similar obfuscation. |
| **Invalid mKCP obfuscation settings.** | The parameters of the mKCP obfuscation have a wrong format. |
| **finalmask obfuscation is supported only with the mKCP transport.** | The finalmask of the node contains TCP obfuscation. |
| **The TLS server name, the ALPN or the ECH lookup domain is invalid.** | The server name, the ALPN or the certificate name of the node is invalid, for example `fromMitm`. |
| **ECH (Encrypted Client Hello) is unsupported for Hysteria2, Hysteria and TUIC nodes for now.** | The Hysteria2, Hysteria or TUIC node enables ECH. |
| **REALITY and ECH cannot be used together.** | The VLESS + REALITY node enables ECH. |
| **No usable ECH configuration was found (the HTTPS record of the domain).** | The node enables ECH without a configuration, and the device found none. See [ECH](#ech). |
| **The ECH configuration is malformed or contains no configuration the tunnel program can use.** | The ECH configuration that came with the node is unusable. |
| **Skipped because encrypted DNS was unreachable: the names of ECH nodes are looked up over encrypted DNS only.** | During first setup, encrypted DNS (DoH) was unreachable, and the node uses ECH with a domain as its address. See [ECH](#ech). |
| **Unsupported Shadowsocks plugin.** | The Shadowsocks node uses a plugin other than simple-obfs, v2ray-plugin (WebSocket mode) and ShadowTLS, for example kcptun or gost-plugin, or the QUIC mode of v2ray-plugin. |
| **Unsupported Hysteria2 obfuscation type.** | The Hysteria2 node uses another obfuscation type. |
| **Legacy VMess (alterId other than 0) is insecure and unsupported.** | A legacy VMess node. |
| **The node count exceeds the limit; the excess nodes were skipped.** | One import contains more nodes than the limit. |

### Notices during import

| Notice | Meaning |
|---|---|
| **Risk · The server certificate is unverified; an impostor server goes undetected.** | The node is set to skip certificate verification. Someone who impersonates the server can receive your connection. |
| **Risk · Obfuscation is disabled; the traffic is easy to identify.** | The Hysteria2 or Hysteria node has no obfuscation enabled. Your ISP can easily identify this kind of traffic. |
| **Risk · The address is local or private.** | The node address is in a local network. The traffic goes to the local network on the upstream port side. |
| **Risk · The entry protocol is easy for an ISP to identify.** | The new single-hop line uses a Shadowsocks node (except one with ShadowTLS), a WireGuard, OpenVPN, OpenConnect, TUIC or VMess-without-TLS node, or a Snell version 4 node without obfuscation as its entry. See [Line notices](lines.md#line-notices). |
| **Risk · Every hop on this line is plaintext: your ISP sees each domain you visit and the content of HTTP sites.** | The new single-hop line uses a plaintext node: VLESS without TLS, VMess without TLS whose cipher is none or zero, or Snell version 6 in the unsafe-raw mode. See [Line notices](lines.md#line-notices). |
| **Note · This line carries TCP only and refuses UDP connections. Web pages and most apps work as usual; voice calls and some games may be affected.** | The new single-hop line uses a ShadowTLS node without UDP over TCP. |
| **Risk · The SSH server's host key is not pinned; an impostor server goes undetected.** | The SSH node has no host key set (`host-key` in Clash, `host_key` in sing-box). |
| **Note · Single hop: this node knows both your identity and your destinations.** | The new line is single-hop. See [Single hop and multi-hop](lines.md#single-hop-and-multi-hop). |
| **Note · Relayed through a CDN: the CDN can see your destinations. To hide them from the CDN, add another hop after this node.** | The new single-hop line uses a node relayed through a CDN. See [Line notices](lines.md#line-notices). |

### ECH

ECH (Encrypted Client Hello) encrypts the server name in the TLS handshake. Nodes relayed through a CDN often enable ECH: your ISP sees only the public name of the CDN, and the real domain of the node stays encrypted. TLS nodes of VLESS, Trojan and VMess support ECH.

- Import: when a node comes with an ECH configuration, the device uses it. When a node only states that ECH is on, the device looks up the HTTPS record of the domain through the encrypted tunnel of the current line to get the configuration; the device ignores any DNS server in the `ech=` parameter of a share link. Nodes for which no configuration is found are skipped.
- First setup (the device has no line yet): the lookup goes out directly over encrypted DNS (DoH), and the explanation under **The node uses ECH; one direct connection is required** lists the domains to look up. When encrypted DNS is unreachable, these nodes are skipped; the domains of the nodes go out over encrypted DNS only.
- Display: the preview shows **N nodes connect with ECH: your ISP sees only the public name (…), and the domain of each node is encrypted.** In the node list, a node with ECH shows **ECH (public name …)**, or **Invalid ECH configuration** when the configuration is unusable.
- Fingerprints: with ECH, only Chrome-family and Firefox TLS fingerprints are supported. On import, nodes with any other fingerprint switch to the Chrome fingerprint.
- Updates: CDNs change ECH configurations from time to time. About once a day the device looks them up again through the current line and applies a changed configuration automatically; the network may pause for a few seconds. When the lookup finds nothing, the device keeps the existing configuration. Subscription updates look them up as well.
- Russia: ECH connections to Cloudflare are blocked outright. If this happens, use nodes that avoid Cloudflare.

When a self-hosted server changes its ECH keys, the configuration stored on the device stops working: lines that use the node go down, the device enters protective block, and the real domain of the node stays encrypted throughout. For nodes relayed through Cloudflare, Cloudflare hands over the new configuration during the handshake, so connections still succeed with one extra handshake each until the device next looks the configuration up. For a self-hosted server:

- With other lines available: switch to another line. The device picks up the new configuration at its next lookup; after that you can switch back.
- With only this line: import the node with the new ECH configuration written in (for example, the new configuration in `tls.ech.config` of the sing-box format) and keep **Use immediately after import** on. This works during a protective block as well: the device switches to the new line once it connects.

### Nodes carried by Xray

Xray on the device carries XHTTP, mKCP, HTTP obfuscation over TCP, VLESS encryption, and VLESS, Trojan and VMess nodes that verify the server certificate by a certificate hash (the `pcs` parameter of a share link) or a certificate name (the `vcn` parameter). You import them and use them in groups and lines in the same way as other nodes. No extra setting is needed.

- Certificate verification: Xray requires verification of the server certificate. A node set to skip certificate verification (`allowInsecure=1` in a share link) without a certificate hash is skipped, and the page shows **This node asks to skip certificate verification. Use a certificate hash (pinnedPeerCertSha256) to identify the server certificate instead.** Ask your provider for the SHA-256 hash of the server certificate (the `pcs` parameter of a share link) and import the node again.
- VLESS: a VLESS node carried by Xray must use TLS, REALITY or VLESS encryption. XHTTP and mKCP nodes with none of the three are skipped, and the page shows **This VLESS node uses neither TLS nor VLESS encryption. Xray refuses such connections.**
- mKCP: the device converts the older obfuscation settings (`headerType`, `seed`) on import, and the nodes work with servers that use the older settings.
- XHTTP: nodes that send uploads and downloads through different servers (`downloadSettings`) are skipped.
- Limits: one import can add at most 1000 nodes carried by Xray. Nodes carried by Xray can have at most 3000 addresses on the device in total. Above that limit the settings cannot be saved, and the page shows **Nodes carried by Xray have more addresses than the limit (3000). Remove some nodes or subscriptions.**

## Groups

Click the top row of a group card to open the group page. The group page shows, in order, **Node selection** (for a group with more than 1 node), **Choose nodes by exit country** (for a group with automatic selection), **Subscription** (for a group from a subscription), **Nodes (N)** and **Manage**.

![Group page](../img/en/nodes-group-subscription.png)

### Node selection

When a group has more than 1 node, **Node selection** offers two modes:

- **Automatic selection (lowest latency)**: the device automatically uses the node with the lowest latency and switches to another node automatically when a node fails. Imported groups use this mode by default.
- **Pin "…"**: the group always uses the node that you selected. When the pinned node fails, the device enters protective block and shows a notice. The node stays the one that you selected.

The node in use is marked **In use**. After a change, the page shows **This node is now pinned.** or **Switched to automatic selection.** The connection may drop for a few seconds during the switch.

### Exit country of a node

The exit that websites see is not always in the country that the node name says: a "Japan" node from a provider may exit in another country. The device measures the exit of each node:

- Which nodes: all nodes on the line in use (and on the lines that split routing rules use). Nodes on other lines are not measured.
- When: while devices are online, the router measures one node every 15 seconds; each node about once a day, and a node that failed is measured again after 1 hour. Nothing is measured while no device is online. Measurements connect only to the entry servers of the groups on these lines, and to no other servers.
- After a measurement: the node shows **exit:** and the country (flag and name). The built-in IP address library looks up the country without any network request. When the node name names a country (a flag or a country name) and the measurement differs, the node shows **The name says X; the measured exit is in Y**.
- Measurements are stored encrypted like the configuration. They are kept across lock, restart and firmware upgrade, and erased by emergency wipe. The log records only how many nodes were measured: no exit address, country or node name.

Above the node list, **Filter by exit country** (shown when two or more countries are measured) shows only the nodes that exit in the chosen country.

### Choose nodes by exit country

A group with automatic selection can use only nodes that exit in some countries: on the group page, under **Choose nodes by exit country**, check the countries and click **Save**. The list contains only the countries already measured in this group.

- After saving, the group picks the node with the lowest latency among the nodes whose measured exit is in the chosen countries. Nodes that exit elsewhere are marked **Exit outside the chosen countries**; nodes without a measurement are marked **Exit not measured yet; paused**.
- The country of a node is the one of its exit at the last successful measurement. A temporary connection failure does not change it.
- When a new matching node is measured, the device picks again after nobody has been online for 2 minutes (at most once every 30 minutes); the connection drops for a few seconds. When the node in use turns out to exit outside the chosen countries, the device picks again at once.
- When no node in the group matches, the device does not fall back to nodes in other countries: on saving, the page shows **In this group, every measured exit is outside the chosen countries, or no exit is measured yet.** and the setting stays as it was. When a subscription update would leave no matching node (for example, every node is new and not measured yet), the update does not take effect, the old nodes stay, and the update result states the reason; to use the new nodes, clear every country, update the subscription, and choose the countries again after the new nodes are measured. When this happens later (for example, every node in use turns out to exit elsewhere), the device enters protective block, and the next steps on the overview include **Change the exit countries of …**. Then clear every country or use other nodes.
- Clear every country to use all nodes of the group again. While a node is pinned, the country setting is kept but has no effect; it applies again after switching back to automatic selection.

### Rename and delete

- **Rename** in the **More actions** menu of a node, and **Rename group** under **Manage** on the group page: the new name takes effect immediately, and the network stays connected.
- **Delete** in the **More actions** menu of a node: the page first asks **Delete the node "…"? The node and its entry in the group "…" are deleted. This action cannot be undone.**
- **Delete group** under **Manage** on the group page: the page asks for confirmation first. If the group comes from a subscription, the subscription is deleted as well.

In the following cases, the device refuses the deletion and states the reason and what uses the item:

| Message on the page | What to do |
|---|---|
| **This node is the pinned node. Switch the group to automatic selection before deleting it.** | First select **Automatic selection (lowest latency)**, or pin another node. |
| **This is the last node in its group and cannot be deleted on its own. Delete the whole group instead, after deleting the lines that use it.** | Delete the whole group. |
| **Lines use this group, so it cannot be deleted. Delete or edit those lines under Lines first.** | First delete or edit the lines that use the group under **Lines**. |

## Subscriptions

For a group that comes from a subscription, the group page has a **Subscription** card. The card shows the subscription server name and the time of the last update. If the subscription provides usage information, the card shows **Subscription usage: … of …** (when the subscription provides only one of the two values, the card shows **Subscription usage: … used** or **Subscription data allowance: …**). If the subscription provides expiry information, the card shows **Expiry date: …**. The card also has the **Automatic updates** switch, the result of the **Last automatic check** and the **Update subscription** button. When the subscription data is used up or the subscription has expired, the subscription provider usually stops the service, and the line drops as a result.

### Manual update

1. On the group page, click **Update subscription**. The page shows **Retrieving the subscription through the encrypted tunnel…**
2. The device shows the **Subscription update** preview:

![Subscription update preview](../img/zh/nodes-subscription-update.png)

_This screenshot shows the Chinese interface. An English screenshot of this preview is not available yet._

   - **N changes**: the nodes marked **Added**, **Removed** or **New address**;
   - **N other nodes are unchanged.**;
   - **N deleted nodes stay deleted.**: subscription nodes that you deleted; see [Your changes to subscription nodes](#your-changes-to-subscription-nodes);
   - new **Note ·** or **Risk ·** notices;
   - **The pinned node was removed from the new subscription. After applying, this group uses automatic selection.**: the pinned node has disappeared from the subscription.
3. Review the changes, then click **Apply changes**. The page shows **Subscription updated.** If the connection fails after the changes are applied, the device restores the previous settings automatically.

If the subscription is unchanged, the page shows **The subscription is unchanged**. Click **OK** to return.

When you click **Apply changes**, the device applies exactly the preview that you saw, without fetching the subscription again. A preview is valid for 10 minutes and can be applied only once. Locking or unlocking the device invalidates the preview. If you click **Apply changes** after the preview has become invalid, the device fetches the subscription again and shows **The subscription was fetched again and may have changed. Review the changes below before applying them.** with a new preview. Review it, then click **Apply changes** once more.

### Automatic updates

**Automatic updates** is on by default for each subscription. The device checks the subscription through the encrypted tunnel and applies changes automatically:

- The first check takes place about 2 to 3 hours after the device enters the **Protected** state. After that, the device checks about every 24 hours. After a restart, a lock or an unlock of the device, the timing starts again from the beginning.
- If the subscription is unchanged, the device updates only the usage information, and the network stays connected.
- If the subscription has changed, the device applies the changes automatically, and the connection may drop for a few seconds. If the line check fails after the changes are applied, the device reverts the changes automatically and keeps the previous nodes.
- If the retrieval fails or the subscription contains no usable nodes, the device keeps the previous nodes and retries automatically later.
- During an emergency cut-off, or while the line is outside the **Protected** state, the check is postponed.

In the following two cases, the device keeps the previous nodes and waits for your confirmation:

- the changes bring a **Note ·** or **Risk ·** notice that this subscription has never shown before;
- the subscription link starts with `http://` (unencrypted).

In these cases, the group card is marked **Update awaiting confirmation**, and **Subscription** on the group page shows **Subscription changes are waiting for your confirmation. The current nodes stay in use until you confirm.** Click **Review changes**, then review and apply the changes as described in [Manual update](#manual-update).

**Last automatic check: …** shows the time and the result of the most recent check:

| Result | Meaning |
|---|---|
| **The subscription has no changes.** | No action required. |
| **Changes were applied automatically.** | The new nodes are in effect. |
| **Changes were applied automatically. The pinned node was removed from the subscription, so the group now selects automatically.** | The pinned node has disappeared from the subscription. |
| **Changes are waiting for confirmation: …** | Click **Review changes** to review them. |
| **The check did not complete. The previous nodes are kept. …** | The retrieval or the verification failed. The device retries automatically later. You can click **Update subscription** to retry manually. |
| **After the changes were applied, the line check failed. The changes were reverted and the previous nodes are kept.** | The device tries once more later. |
| **The settings changed during the check. It will be retried automatically.**, **The check was stopped and will be retried automatically.** | The device retries automatically later. |

The device keeps the check result in memory only. After a restart, a lock or an unlock of the device, this line disappears temporarily and appears again after the next check.

After you turn off **Automatic updates**, the page shows **Automatic updates are off. The subscription changes only when you update it manually.**

### Your changes to subscription nodes

- Subscription nodes that you renamed keep the names that you gave them after an update.
- Subscription nodes that you deleted stay deleted after an update. The preview shows them as **N deleted nodes stay deleted.** If the subscription provider changes the parameters of such a node (for example, a new password), the node appears as a new node.

To restore deleted subscription nodes, import the same subscription link again. The new group contains all nodes of the subscription and comes with a single-hop line of the same name. After you switch to this line, first delete the lines that use the original group under **Lines**, then delete the original group.

## AmneziaWG

AmneziaWG is WireGuard with obfuscation added: before the handshake it sends a few packets of random content, it pads the handshake packets to random lengths, and it replaces the fixed WireGuard packet headers. It is hard for an ISP to identify, so a line with an AmneziaWG entry has no **Risk · The entry protocol is easy for an ISP to identify.** notice.

- Import: paste an AmneziaWG `.conf` configuration, or click **Choose file** and select it. WireGuard nodes with `amnezia-wg-option` in Clash / mihomo YAML are imported as AmneziaWG nodes too. The node list shows the protocol as **AmneziaWG**.
- Supported settings: `Jc`, `Jmin`, `Jmax`, `S1`–`S4`, `H1`–`H4` (ranges are allowed) and `I1`–`I5`. When a configuration has any other setting (for example `J1`–`J3` or `Itime` from version 1.5), the node is skipped and the page shows **The AmneziaWG setting … is unsupported.** with the name of the setting: without it, the node would differ from the server and fail to connect.
- AmneziaVPN `vpn://` share links cannot be imported, and the page shows **AmneziaVPN vpn:// links are unsupported. …** In AmneziaVPN, export the AmneziaWG configuration file (`.conf`) and import that file.
- AmneziaWG nodes can only be the first hop. The second hop can be any node other than AmneziaWG, for example the exit of a commercial VPN.
- The tunnel carries IPv4 only: the configuration needs an IPv4 tunnel address, and the line reaches websites over IPv4 only. IPv6 addresses are unreachable over it.
- The lines can use at most 8 AmneziaWG nodes in total.

## Fast path

When a line has one hop, the group of that hop has a single WireGuard or AmneziaWG node, and there are no split routing rules, the router encrypts and forwards the traffic of this line directly, which is faster. The overview shows **Fast path** next to **Current line**. The device decides this by itself, with nothing to set.

- The tunnel carries IPv4 only: when a WireGuard configuration has an IPv6 tunnel address, the tunnel program carries that node as before, with IPv6.
- When the same WireGuard node is also the second hop or later of another line (for example in [Add a shared exit](lines.md#add-a-shared-exit)), the tunnel program carries that node, and all lines work as before.
- After you add a split routing rule, add another node to the group or add a hop to the line, the tunnel program carries the line, and **Fast path** disappears from the overview. When switching lines changes the fast path, the device applies the settings again and the network pauses for a few seconds.

## OpenVPN

In **Import nodes**, paste the content of the `.ovpn` file from your provider, or click **Choose file** and select it. One file becomes one node and a line with it as the first hop. Certificates and keys must be inside the file (`<ca>`, `<cert>`, `<key>`, `<tls-crypt>` and so on).

- A configuration that requires a user name and password (with `auth-user-pass`): **OpenVPN account** appears below the import box. Enter the **User name** and **Password**, then click **Check**. The account is stored encrypted with the settings, and the interface shows only the node name.
- A file with several `remote` lines: the other addresses on the same host as the first line (other ports, or UDP and TCP) are kept in the same node and tried in turn when a connection fails; an address that does not answer within 15 seconds is skipped. Addresses on other hosts are left out and listed in the preview. To use another server, import a separate configuration for it.
- Supported: TUN mode, UDP and TCP, certificate or user-name-and-password sign-in, tls-auth, tls-crypt and tls-crypt-v2. Data encryption supports AES-GCM, CHACHA20-POLY1305 and AES-CBC. Compression, static-key mode, TAP mode and configurations that require one-time codes are unsupported; the preview gives the reason.

When you switch to a line that uses an OpenVPN or OpenConnect node, the device restarts the encrypted tunnel and waits for it to reach the server, so the interruption is a little longer than for other lines. When the same VPN node is used on several lines, each line keeps its own connection, and the line shows **Risk · This VPN node is used in several places (lines or hops), and each place keeps its own connection. A server that limits connections per account refuses the extra ones or drops the others.** See [Line notices](lines.md#line-notices).

## Tailscale

On the **Nodes** page, click **Tailscale** in the **More actions** menu in the upper-right corner to open the **Add a Tailscale node** form. After you add a node, this device joins your tailnet, and the traffic of the line leaves through an exit node in the tailnet. A self-hosted Headscale is recommended as the coordination server.

The usual setup places the Tailscale node after another first hop. Its connections to the coordination server and to DERP then go through the encrypted tunnel of the previous hop, and your ISP sees only the connection of the first hop.

1. **Coordination server address**: starts with `https://`. If you enter the official Tailscale address, the page states what the official service can learn.
2. **Pre-auth key**: create the key on the coordination server. A reusable key for ephemeral nodes is recommended. The key is stored encrypted with the settings. After you save it, the page shows only the node name.
3. **Exit node**: the device name or IP address of the exit node in the tailnet. The traffic of the line leaves the tailnet through this node. This field is required.
4. **Name of this device in the tailnet (optional)** and **Group name (optional)**.
5. Click **Check**. The page shows **Check passed** and the content that will be added.
6. Click **Add**.

After you add the node:

- The page shows **The Tailscale node was added. Under Lines, place it after a first hop to use it.** Create a new line under **Lines**: for hop 1, select another group; for hop 2, select the group that contains the Tailscale node. See [Create and edit lines](lines.md#create-and-edit-lines).
- Across all lines, only one hop can use a Tailscale node.
- When you switch to a line that uses a Tailscale node, and every time the device starts, the node must register again. The network interruption lasts longer than with other lines.

**Use as first hop (advanced)**: makes the Tailscale node the first hop directly. When you turn it on, you must declare the **Host name**, **IPv4 address**, **TCP port** and the optional **STUN port (UDP, optional)** of the coordination server and of DERP, up to 8 entries. The device connects only to these addresses. After you add the node, the device also creates a line that uses it as the first hop. The recommended setup is a self-hosted Headscale with its built-in DERP enabled, on servers with fixed IPv4 addresses.

The text below the form describes what the operators of the coordination server and of DERP can see. The coordination server can learn the name and public key of this device in the tailnet, the source address of its connections and the other devices in the tailnet. The DERP operator can see the source and the peer of each connection; the content is encrypted.

## OpenConnect

On the **Nodes** page, click **OpenConnect** in the **More actions** menu in the upper-right corner to open the **Add an OpenConnect node** form. It is for AnyConnect servers (ocserv, Cisco ASA) that sign in with a user name and password. During the first setup, you can click **Use an OpenConnect (AnyConnect) server** in the setup wizard.

1. **Server address**: for example `vpn.example.com` or `vpn.example.com:8443`.
2. **User name** and **Password**: the account is stored encrypted with the settings, and the interface shows only the node name.
3. **Sign-in group (optional)**: fill it in when the server offers several sign-in groups.
4. **Certificate fingerprint (optional)**: For a server with a self-signed certificate, in the form pin-sha256:… or sha256:…. The openconnect command shows the pin-sha256 string the first time it connects to the server.
5. Click **Check**. The page shows **Check passed**. Click **Add**.

After you add it, the device creates a line with it as the first hop; switch to it under **Lines**. Servers that require one-time codes, web sign-in or client certificates cannot connect; switching to such a line fails and the device returns to the previous line. With some servers (for example ocserv with its default settings), data travels over TCP only; the line is a little slower and still works.

## Nodes for the second hop or later

SOCKS5, HTTP proxy and SSH nodes can only be the second hop or later. SOCKS5 and HTTP proxies do not encrypt, and SSH connections are easy to recognize; after an encrypted first hop, your ISP sees only the connection of the first hop.

- Import: SOCKS5 can use a `socks5://` share link; all three can be imported with a Clash / mihomo or sing-box configuration. When an import contains only such nodes, it becomes a group without a line, and the page shows **Imported as a group. SOCKS5, HTTP proxy and SSH nodes can only be the second hop or later: in Lines, add this group after another hop.**
- Use: under **Lines**, create a line with another group as hop 1 and this group as hop 2. See [Create and edit lines](lines.md#create-and-edit-lines).
- HTTP proxies and SSH carry TCP only, and lines that use them show **This line carries TCP only…**. SOCKS5 carries both TCP and UDP.
- For SSH nodes, pin the server's host key (in the form `ssh-ed25519 AAAA…`): the connection fails when the host key differs.
