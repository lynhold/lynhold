# Lines

A line is the encrypted path that traffic follows after it leaves this device: this device → entry → intermediate hops → exit. Each hop of a line selects a group, and the group decides which node to use.

The current version uses the global mode. Below the page title, the page shows **Global mode: all devices use the same line**.

## Line list

![Line list](../img/en/lines-list.png)

The line in use is at the top of the page and is marked **In use**:

- the name;
- the group of each hop, and the node in use in that group;
- a description of single hop or multi-hop; see [Single hop and multi-hop](#single-hop-and-multi-hop);
- **Exit IP (visible to websites)**;
- **Note ·** or **Risk ·** notices; see [Line notices](#line-notices);
- **More actions** (⋯), which contains **Edit**.

**Other lines** below lists the remaining lines, one per row:

- the name; when the line has risk notices, **Risks: N**, where N is the number of notices;
- the path, for example "Entry → Exit", which lists the group of each hop;
- the **Switch** button on the right; see [Switch lines](#switch-lines);
- **More actions** (⋯), which contains **Edit** and **Delete**.

The **+** button in the upper-right corner of the page creates a new line.

**Split routing** in the **Advanced** section at the bottom of the page sends selected sites through another line. On the right it shows the number of rules or **Not set**. See [Split routing](#split-routing).

## Single hop and multi-hop

The device encrypts the traffic in layers, starting on the device itself. Each hop can remove only its own layer.

| Who | Single hop (the entry is also the exit) | 2 hops (entry → exit) |
|---|---|---|
| ISP | The connection between your home and the entry server, the traffic volume and timing | Same as on the left |
| Entry server | The public IP of your home, and the websites you visit | The public IP of your home, and the address of the exit server |
| Exit server | (Same as the entry) | The websites you visit; the source appears as the address of the entry server |
| Website | Exit IP | Exit IP |

- Single hop: **Single hop: this node knows both your identity and your destinations.**
- Multi-hop: **The entry knows only your identity; the exit knows only your destinations.**

The protection of a multi-hop line depends on two independent providers operating the entry and the exit. When the entry and the exit belong to the same provider, that provider knows both your identity and your destinations, and the effect is close to a single hop.

For more information, see [Privacy and scope of protection](privacy.md).

## Switch lines

1. In **Other lines**, click **Switch** to the right of the line that you want to use.
2. The page shows **Switching to "…": the connection drops for a few seconds. If the new line fails, the previous line is restored automatically.**
3. When the switch succeeds, the page shows **Switched to "…".**

If the new line fails to connect, the device restores the previous line, and the page shows **The new line failed to connect. The previous line was restored and the network is unchanged. Reason: …**

## Create and edit lines

![Edit line](../img/en/lines-edit.png)

1. Click **+** in the upper-right corner of the page to create a line, or click **Edit** in the **More actions** menu of a line.
2. Enter a **Name**.
3. Under **Path**, select a group for each hop. **Hop 1 · group** is the entry, and the last hop is the exit.
   - **Add hop**: adds a hop at the end, up to 8 hops.
   - ↑, ↓: move this hop up or down.
   - ✕: remove this hop.
4. Click **Save**. The page shows **Saved and applied.**

When you edit the line in use, the new settings take effect immediately after you save them, and the connection may drop for a few seconds. If the new settings fail to connect, the device restores the previous settings.

If saving shows **The settings are invalid and were not saved. See the notes above.**, make the changes that the notes at the top of the page describe. For example, **The entry node requires an IPv4 address.** means that a node in the group of hop 1 has no IPv4 address; **SOCKS5, HTTP proxy and SSH nodes can only be the second hop or later. …** means that hop 1 uses such a node; **Every node in this hop reaches its server over UDP, and every node in the hop before carries TCP only, …** means that the two hops cannot connect in this order.

### Build a 2-hop line

1. On the **Nodes** page, import the node of the entry server with **Use immediately after import** turned off.
2. Import the node of the exit server, also with **Use immediately after import** turned off.
3. On the **Lines** page, click **+** in the upper-right corner. For hop 1, select the group of the entry. Click **Add hop**, and for hop 2, select the group of the exit.
4. Click **Save**, then in **Other lines**, click **Switch** to the right of the new line.

Each import creates a single-hop line with the same name. You can keep these lines as backups or delete them.

## Delete a line

1. In **Other lines**, open the **More actions** menu of the line and click **Delete**.
2. The page asks **Delete the line "…"? Only the line is deleted; its groups and nodes are kept.** Click **Delete**.

The line in use does not offer **Delete**. Switch to another line first. If the line is still in use when you delete it, the page shows **This line is in use and cannot be deleted. Switch to another line first.** and lists what uses the line.

If split routing rules use the line, the page shows **This line is used by split routing rules and cannot be deleted. Change or delete those rules first.** and lists the rules that use it.

If the line is assigned to devices, the page shows **This line is assigned to devices and cannot be deleted. Choose another line for them on the Devices page first.** and lists the devices. See [Assign a line to a device](overview.md#assign-a-line-to-a-device).


## Line notices

Notices are reminders only. You can still save and use the line as usual. The line in use lists each notice below it; **Other lines** shows only the number of risk notices (**Risks: N**), and you can view each notice after you switch to the line.

| Notice | Meaning | Recommendation |
|---|---|---|
| **Risk · The entry protocol is easy for an ISP to identify.** | Hop 1 uses a Shadowsocks node (except one with ShadowTLS), a WireGuard, Tailscale, OpenVPN, OpenConnect, TUIC or VMess-without-TLS node, or a Snell version 4 node without obfuscation. ISPs can easily identify this kind of connection. | For hop 1, use a VLESS + REALITY node or a Hysteria2 node with obfuscation enabled. |
| **Risk · Every hop on this line is plaintext: your ISP sees each domain you visit and the content of HTTP sites.** | Every hop uses a plaintext node: VLESS without TLS, VMess without TLS whose cipher is none or zero, or Snell version 6 in the unsafe-raw mode. | Use an encrypted node for at least one hop, preferably hop 1. |
| **Note · The first hop is plaintext: your ISP sees the next server's address and can easily identify the proxy protocol.** | Hop 1 is a plaintext node, and a later hop is encrypted. | Use an encrypted node for hop 1. |
| **Note · A plaintext hop follows the last encrypted hop: the server before it sees the sites you visit.** | A plaintext node follows the encrypted hops. | Use an encrypted node for the last hop. |
| **Note · Relayed through a CDN: the CDN can see your destinations. To hide them from the CDN, add another hop after this node.** | The single hop or the last hop uses a node relayed through a CDN: one with ECH, or one with the WebSocket, gRPC or HTTPUpgrade transport whose address differs from its server name (SNI). The CDN decrypts TLS for that hop. | Add another hop after this node. |
| **Note · This line carries TCP only and refuses UDP connections. Web pages and most apps work as usual; voice calls and some games may be affected.** | A hop uses an HTTP proxy, SSH, or a ShadowTLS node without UDP over TCP. Apps that use UDP switch to TCP or fail to connect. | When you need UDP, use another node, or ask the server provider to enable UDP over TCP. |
| **Risk · This node reaches its server over UDP, and the hop before has nodes that carry TCP only. …** | The nodes of this hop (Hysteria2, Hysteria, TUIC, WireGuard, or OpenVPN over UDP only) reach their servers over UDP, and the group of the hop before has nodes that carry TCP only. While the hop before uses one of those, this hop cannot connect. | Use nodes that carry UDP in the hop before, or reorder the hops. |
| **Risk · This VPN node is used in several places …** | The same OpenVPN or OpenConnect node is used on several lines or hops, and each place keeps its own connection. | When the server limits connections per account, use the node on one line only. |
| Single-hop description | The line has only one hop. | To keep your identity and your destinations apart, use a 2-hop line. |


## Split routing

Split routing sends selected sites through another encrypted line, while all other traffic continues to use the current line. For example, everyday traffic uses a multi-hop line and one video site uses a single-hop line with lower latency. All traffic still leaves this device only through encrypted lines.

At the bottom of the **Lines** page, click **Split routing** to open the rules page. The page shows, from top to bottom:

- An explanation: **Sites that match a rule use the selected line; all other traffic uses the current line. Rules are checked in order, and the first match applies.**
- **Rules (in matching order)**: each row shows the rule name, the number of entries and the line, for example **3 entries · via "Single hop"**. When the line of a rule cannot connect, **Line unreachable** appears next to the name. **More actions** (⋯) contains **Edit**, **Move up**, **Move down** and **Delete**.
- Below the list, the line that carries all other traffic.
- A note at the bottom of the page: if the selected line cannot connect, sites that match the rule are unreachable.

### Create a rule

1. Click **+** in the upper-right corner (when there are no rules yet, click **New rule**).
2. Enter a **Name**.
3. Select a **Line**. The first line other than the current line is selected by default.
4. In **Domains**, enter one item per line:
   - `example.com` matches the domain and its subdomains, such as `www.example.com`. `*.example.com` and `.example.com` have the same effect.
   - `full:example.com` matches only that domain.
   - `keyword:video` matches domains that contain the text.
   - Internationalized domain names can be entered as they are.
5. If needed, enter one item per line in **IP ranges (optional)**, such as `203.0.113.0/24` or a single address.
6. Click **Save**. The page shows **Rule saved and applied.**

If a line has an invalid format, the page names the line, for example **Domains: line 2 has an invalid format.**, and the rule is not saved. Correct it and click **Save** again.

Saving, reordering and deleting apply the settings again. During this time the page shows **Applying…**, which usually takes a few seconds.

### How rules match

- Rules are checked in the order of the list, and the first matching rule applies. Put narrower rules first: for example, when a subdomain of a site needs a different line, move that rule up.
- A rule matches when any one of its domains, keywords or IP ranges matches.
- Sites that clients reach after resolving the domain name through this device match by domain.
- IP ranges apply only to connections that clients open directly by IP address. When a site may be reached both by name and directly by address, enter both the domain and the IP range.
- When a browser uses its own encrypted DNS (for example, with **Secure DNS** turned on), the device recognizes the site's domain from the connection, and domain rules usually still apply. For sites that use Encrypted Client Hello (ECH), the device sees only a shared outer name and domain rules cannot match. In that case, turn off **Secure DNS** in the browser, or add IP ranges for the site.
- Rules apply only to the phones and computers connected to this device. The device's own connections (subscription updates, time synchronization, update checks) are not affected.
- Rules stay the same when you switch the current line. When you switch to the line that a rule uses, matching and other traffic both use that line.

### When the line of a rule cannot connect

- Sites that match the rule are temporarily unreachable. The device keeps this traffic on the line you chose and never moves it to another line.
- All other traffic continues through the current line, and the state remains **Protected**.
- **Overview** shows **Split routing line "…" cannot connect** and **Sites that match split routing rules are temporarily unreachable; other traffic continues as usual. Access resumes automatically when the line recovers.** Click **View split routing** to open the rules page, where the affected rule shows **Line unreachable**.
- When the line recovers, the notice disappears and the matching sites are reachable again.

To reach these sites right away, edit the rule on the rules page and select another line, or delete the rule.

### Limits

Up to 64 rules; up to 1000 domains, keywords and IP ranges in total across all rules. Beyond these limits the page shows **There are more split routing rules than the limit of 64.** or **Split routing rules exceed the total limit of 1000 entries (64 KB).**

## Only one server of your own

If you have only one server of your own (a VPS), use a single-hop line: this server is both the entry and the exit.

A separate deployment script deploys the server itself; this is outside the functions of this device. The deployment script provides a share link or a subscription link, and this device learns about the server when you import that link.

During the first-time setup, paste the link of the server in step 3 of the setup wizard. The wizard creates this single-hop line and starts using it automatically. If the setup is already complete, import the server with the following steps:

1. On the **Nodes** page, click **Import**, paste the share link or subscription link of the server, and click **Check**.
2. Turn on **Use immediately after import** and click **Import**. The device creates a group and a single-hop line with the same name, and switches to this line.

For the entry protocol, VLESS + REALITY or Hysteria2 with obfuscation enabled is recommended. With Shadowsocks, WireGuard or VMess without TLS, the line shows **Risk · The entry protocol is easy for an ISP to identify.**

### Information that remains visible

- You are the only user of the exit IP. Websites can attribute all visits from this IP to the same person and link them to the accounts that you have signed in to.
- The server provider holds your payment and billing records and can see the outgoing connections of the server, that is, the addresses of the websites you visit.
- This server knows both the public IP of your home and the websites you visit.
- Your ISP sees the connection between your home and this server, the traffic volume and timing.

### Add a shared exit

Add an exit that many people share as hop 2, and websites see the shared exit IP. One example is a WireGuard configuration file from a commercial VPN:

1. On the **Nodes** page, click **Import**, then paste the WireGuard configuration text, or click **Choose file** and select the `.conf` file. Turn off **Use immediately after import** and click **Import**.
2. On the **Lines** page, click **+** in the upper-right corner. For hop 1, select the group of your own server. Click **Add hop**, and for hop 2, select the group that contains the WireGuard configuration. Click **Save**.
3. In **Other lines**, click **Switch** to the right of the new line.


The import in step 1 above creates a single-hop line that uses WireGuard as its entry and carries the notice **The entry protocol is easy for an ISP to identify.** You can delete this line.

With a shared exit:

- websites see the exit IP of the VPN, which many people share;
- the VPN provider sees the websites you visit, and the source appears as the address of your own server;
- your own server sees the public IP of your home and the address of the VPN server;
- the VPN provider holds your account and payment information. If you pay with your real identity, the provider can link these visits to you.
