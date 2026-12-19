# Overview

**Overview** answers three questions: whether you are protected now, whether you have internet access, and where the traffic leaves. The status card at the top of the page shows the current state. The actions that you can take are listed below it.

## Protected

![Overview: Protected](../img/en/overview-protected.png)

**Protected** means that all traffic leaves through the encrypted tunnel.

- The status card: **Exit IP (visible to websites)** is the IP address that websites see; **Exit location** is the country or region of that address, looked up in an IP address database built into this device, without any query over the internet; **Current line** is the name of the line in use. When **Fast path** appears next to it, the router encrypts and forwards the traffic of this line directly; see [Fast path](nodes.md#fast-path).
  - This device gets the exit IP from Cloudflare (`www.cloudflare.com/cdn-cgi/trace`) through the tunnel: once after the line connects; and while devices use the internet, again after a lowest-latency group changes its node, and otherwise at most every 30 minutes. While the exit IP is unavailable, the page shows **Unknown address**, and the protection state stays the same.
  - **Current throughput**: the rate at which this device sends and receives through the tunnel (↓ download, ↑ upload), for all devices together, updated every 4 seconds. It appears at the second update after the page opens.
- **Route**: lists each hop that the traffic passes through, in order:
  - **This device**: **Upstream · connected** means that this device is connected to the modem or upstream router.
  - Each hop shows the node in use, **Hop N · group "…"**, the protocol and the latency. The latency is the time from this device through hop 1 up to that hop to the check address, so later hops usually show larger values. It is measured once after the line connects or changes, and about every 3 minutes while devices use the internet.
  - **Websites see**: the last row, followed by the IP address that websites see, with its country or region below it.
- **Security status**: lists each item:
  - **Firewall protection**: **Loaded**;
  - **DNS follows the exit**: **Resolved at the exit**. Domain names are resolved on the exit side;
  - **Upstream**: **Connected**.
- When the line used by split routing rules cannot connect, the state remains **Protected** and an extra notice **Split routing line "…" cannot connect** appears below. See [When the line of a rule cannot connect](lines.md#when-the-line-of-a-rule-cannot-connect).
- When a security update is not installed yet, an extra notice **Security update available** appears below. Click **View** to open the corresponding update page. See [Automatic security updates](system.md#automatic-security-updates).
- **Switch line**: opens the **Lines** page.
- **Change exit IP**: shown when the exit group (the group of the last hop of the current line) has two or more nodes. Click it to use the next node in the group. The device skips nodes known to have failed, nodes whose measured exit IP equals the current one and nodes outside the countries set for the group, and tries at most 3: when a new node fails to connect or leaves from the same exit IP, it tries the next one; when all fail, the exit stays as it was and the page gives the reason.
  - Afterwards the group stays pinned to the new node and the page shows **The exit now uses "…"**. Other lines and split routing rules that use this group change with it. Open connections are interrupted; web pages and apps usually reconnect on their own.
  - To go back, switch the group to automatic selection on the **Nodes** page.
- **Online devices**: the number of devices online. Click it to open the **Devices** page. See [Online devices](#online-devices).
- **Emergency cut-off**: immediately blocks internet access for all devices. See [Emergency cut-off](#emergency-cut-off-active).

## Online devices

The **Online devices** row on Overview shows how many devices are online. Click it to open the **Devices** page. After you sign in, the row is there in every state.

- **Online**: devices that sent or received data through this device in the last 5 minutes (WiFi and cable). Each one shows its name (the MAC address when it has no name), its connection (**WiFi** or **Cable**), its IPv4 address and its current rate (↓ download, ↑ upload). The device that has the admin page open is marked **Current device**. The page updates every 4 seconds.
  - A device with no data for 5 minutes leaves the list. It appears again when it next uses the network, and its data count starts from 0.
  - This device keeps only the MAC address and the number of bytes that passed through it, in memory. It does not record the websites visited and keeps no history. You set the names; this device identifies devices only by MAC address and ignores host names.
- Click a device to see the details: connection, IPv4 address, MAC address, **Data since it came online** and **Current rate**.
  - **Name**: type a name and click **Save**. The name is stored encrypted on this device. Save an empty name to clear it.
  - **Block**: after you confirm, the device can no longer use the internet through this device, get an address, or open the admin page. This stays after restarts. The device that has the admin page open cannot be blocked.
  - **Line**: keeps the device on one line. See [Assign a line to a device](#assign-a-line-to-a-device).
- **Line assigned, offline**: devices that have a line and are offline now. Click **Follow current line** to remove the assignment.
- **Blocked**: blocked devices are listed separately, also when they are offline. Click **Unblock** to restore access.
- Limits of blocking:
  - Blocking works by MAC address. Phones and computers may use a random MAC address for each WiFi network; a device that changes its MAC address appears as a new device.
  - Direct traffic between devices on the same WiFi (for example, screen casting or file sharing) continues.
  - When someone knows the WiFi password, blocking stops only the device you blocked. Change the WiFi password as well; see [WiFi](system.md#wifi).
- Emergency wipe deletes the device names, the assigned lines and the block list.

### Assign a line to a device

By default, all devices follow the current line. You can keep one device on another line, for example a TV on a single-hop line with lower latency, while all other devices continue to use the current line.

1. On the **Devices** page, click the device. It appears in the list after it has connected to this device and used the network.
2. Choose a line in **Line** and click **Save**. The page shows **Applying…**, usually for a few seconds; during this time the connections of all devices are briefly interrupted.
3. In the list, the row of the device shows **via "…"**. To remove the assignment, choose **Follow the current line** and save.

Notes:

- When you switch the current line later, the device stays on its assigned line.
- When the assigned line cannot connect, the device has no internet access, which keeps its traffic off other lines; other devices continue as usual. Overview shows **Line "…", assigned to devices, cannot connect**. Access resumes automatically when the line recovers.
- For sites that match [split routing](lines.md#split-routing) rules, the line of the rule applies.
- This device identifies devices by MAC address, so the assignment stays when the IP address of the device changes. A phone that changes its random MAC address appears as a new device and uses the current line. For a permanent assignment, turn off random MAC addresses for this WiFi network on the phone (on iPhone the setting is **Private Wi-Fi Address**; choose **Fixed** or **Off**).
- A line that is assigned to devices cannot be deleted. Choose another line for them first.

### Check the current device

**Check the current device** at the bottom of the **Devices** page shows which addresses websites can see, through WebRTC, for the current device (the one that has the admin page open). Click **Start check**: the browser reaches the Cloudflare STUN server through the tunnel (up to 8 seconds), then the page shows three results:

- **WebRTC**:
  - **Passed**: websites see only the exit address. The page shows this address. A browser without WebRTC also shows **Passed**, and the page states that websites cannot see any address through WebRTC.
  - **Different address**: websites see an address that differs from the exit this device measured. This happens when the exit address was measured a while ago, automatic selection moved to another node, or the exit has several addresses. Check again. If the address belongs to the current device on another network (such as mobile data), some traffic bypasses this device; turn that network off.
  - **Failed**: the browser gave websites the current device's own public address. Check the browser's WebRTC settings and extensions.
  - **Unconfirmed**: the STUN server did not reply. This happens when the line is down, emergency cut-off is on, or the line does not carry UDP. It does not count as passed. When this device has no exit address yet, the result is also **Unconfirmed**, and the page shows the address that websites see.
- **IPv6**: when websites see an IPv6 address through WebRTC, the page compares it with the exit. **None found** means WebRTC found no address over IPv6. When the line has IPv4 only, this device rejects IPv6 connections from the current device.
- **DNS**: this cannot be checked in the browser; the page gives the reason. This device takes over plain DNS queries from the current device, and the names are resolved at the exit through the tunnel.

Requests go out only when you click **Start check**. The comparison runs in this browser page; the result is not sent to this device or stored, and it is cleared when you leave the page.

## States at a glance

Overview shows only one state at a time. When several conditions apply at the same time, Overview shows the first one in the order of the table below, from top to bottom.

| State | Meaning | Internet access | What you can do |
|---|---|---|---|
| **Protection rules modified, traffic blocked** | The device detected that its protection rules were modified and blocked all outbound traffic. | Blocked for all devices | Click **Check and restore**. |
| **Emergency cut-off active** | You turned on the emergency cut-off. | Blocked for all devices | Click **Restore internet access**. |
| **Upstream not connected** | This device received no address from the modem or upstream router. | Blocked for all devices | Check the cable and the modem. If required, set a manual address or PPPoE. |
| **Protective block** | The current line or the tunnel program has a problem, and the device blocked all outbound traffic. | Blocked for all devices | Use **Available actions**, or wait for the line to recover. |
| **Applying new settings** | The device is switching lines or applying new settings. | May drop for a few seconds | Wait for the operation to complete. |
| **Protected** | All traffic leaves through the encrypted tunnel. | Normal | No action required. |

In every blocked state, all outbound traffic is blocked. The device connects to the internet only through the encrypted tunnel. For the exception when public WiFi requires a web login, see [This network requires a web login](#this-network-requires-a-web-login).

## Protective block

![Overview: The current line failed to connect](../img/en/overview-pinned-node-down.png)

The sentence after **Reason:** in the status card states the cause. Read this sentence first:

| Cause | Meaning | What to do |
|---|---|---|
| **The current line failed to connect. Protective block is active.** | The server of the current line failed two checks in a row. | Use **Available actions** below, or wait for the server to recover. |
| **The pinned node failed to connect. Protective block is active.** | The node that the group is pinned to failed to connect. The device keeps using that node, as you chose. | **Change node** or **Switch to automatic selection**. |
| **The tunnel program exited unexpectedly. Protective block is active; the device restarts the program automatically.** | The tunnel program exited abnormally. | Wait for the device to recover automatically. |
| **The tunnel program failed to start. Protective block is active; the device retries shortly.** | Same as above. | Wait for the device to recover automatically. |
| **The tunnel program is unresponsive. Protective block is active; the device retries automatically.** | Same as above. | Wait for the device to recover automatically. |
| **The tunnel program is stopped. Protective block is active; restart the device to recover.** | The tunnel program has stopped running. | Restart the device. |

When the cause is on the line side, **Current line · …** below shows the line in order: the hop that failed is marked **Connection failed**, and the hops after it and the last row, **Websites** (**Not connected**), are shown in gray. When the device cannot tell which hop failed, all hops are shown in gray.

**Available actions** lists only the actions that you can complete at this moment:

- **Switch line**: shown when other lines exist. Opens the **Lines** page, where you switch to another line.
- **Change node**: shown when the pinned node has failed and the group has other nodes. Opens the group, where you pin another node.
- **Switch to automatic selection**: shown under the same conditions. The group switches to automatically using the node with the lowest latency. You complete this directly on Overview.
- **Import other nodes**: shown when no other line and no other node are available. In this case the device has no working line, so it cannot retrieve subscription links or resolve nodes that use domain names. Import a share link or configuration text that uses IP addresses.

The bottom of the page states **The connection resumes automatically when the line recovers.** When the server recovers, the device returns to **Protected** automatically.

Subscription updates also go through the current line. If the subscription provider replaced all of its servers and the current line dropped as a result, first switch to another working line, then update the subscription on the **Nodes** page. See [Manual update](nodes.md#manual-update).

When the cause is on this device (a tunnel program problem), the status card shows **All outbound traffic is blocked. The cause is on this device.** The text after **Reason:** states what the device is doing, and the line is not shown. **Available actions** contains only **If this state persists, restart the device.** The device retries automatically in this case. If the state persists, restart the device.

When your [own server](system.md#own-server) is set, line checks use only its echo address, so every line counts as down while the echo service is stopped. Below the status card, the page then explains this and shows the **Open Own server** button. If the echo service cannot recover right away, clear the echo address there to use the public check address again.

### The device clock may be wrong

When the line is down and the device clock differs from the browser by more than 2 minutes, the page shows **The device clock may be wrong**. Some protocols require an accurate time. With a wrong time, the tunnel cannot be established. Click **Set from this browser**. The device sets its clock from this phone or computer, and the line then reconnects automatically. First make sure that the time on this phone or computer is correct.

### This network requires a web login

Public WiFi at airports and hotels often requires signing in on a web page, and the encrypted line cannot connect until you sign in. While the device is in protective block, it checks automatically whether the upstream network requires a web login. When it does, **Overview** shows **This network requires a web login**.

1. Click **Sign in on this device**. The device opens a login window for this phone or computer. The card shows **Login window open (… min left)** and the address of the signing-in device.
2. Click **Open login page** and complete the login on the new page as the public WiFi requires, for example by accepting the terms or entering a room number.
3. Within a few seconds after you sign in, the device detects the login, closes the login window and restores the encrypted line. **Overview** returns to **Protected**.

While the login window is open, the network connections and DNS lookups of every app on this device go directly through the upstream network, and the network operator can see which sites and services it connects to. Use the window only to sign in. Other devices stay offline. The window stays open for at most 10 minutes and then closes automatically; click **Done** to close it right away. When the window closes, the connections that this device opened through the window end immediately.

Login pages on public WiFi usually support only HTTP. The browser tries HTTPS first and, when that fails, may ask before it continues: Chrome shows a dialog saying that the site does not support a secure connection (or a full page titled Site is not secure). Choose Continue to site to open the login page; Go back, which is selected by default, does not open it. Chrome remembers this choice for 15 days.

If the login page is slow to open, the browser usually tried HTTPS first and switches to HTTP after a few seconds. If it still does not open, enter `http://captive.apple.com/` in the address bar.

## Upstream not connected

The page lists a **Checklist**:

- one end of the network cable is in the upstream port of this device, and the other end is in the modem or upstream router;
- the modem is powered on and its indicators are normal;
- other devices connected directly to the modem have internet access.

When the upstream connects, the device restores internet access automatically. If your broadband connection requires a manual address or PPPoE, click **Manual address or PPPoE**. See [Upstream connection](system.md#upstream-connection). If the device has two radios and only WiFi is available where you are, click **Connect upstream over WiFi** to open the **WiFi** tab of **Upstream connection**. See [Upstream over WiFi](system.md#upstream-over-wifi).

With an upstream over WiFi, the page lists WiFi checks instead: a remembered WiFi network is nearby with a good signal, and the password of that network is unchanged. When a remembered network is in range again, the device reconnects automatically. To use a different network, click **Choose a WiFi network**.

## Emergency cut-off active

![Overview: Emergency cut-off active](../img/en/overview-lockdown.png)

You turn on the emergency cut-off manually:

1. In the **Protected** state, click **Emergency cut-off**.
2. The page shows **Activate emergency cut-off now?** After you confirm, all connected devices lose internet access immediately, and domain name resolution stops as well.

During the emergency cut-off:

- **Nodes and settings**: **Kept**;
- **WiFi**: **Available for accessing this page**;
- the device stays in the emergency cut-off after a restart.

Click **Restore internet access** to recover. To delete the nodes and settings as well, use [Emergency wipe](system.md#emergency-wipe) on the **System** page.

## Protection rules modified, traffic blocked

The device checks its own protection rules continuously. If the rules are modified, the device immediately blocks all outbound traffic and requires you to sign in again: the page shows a sign-in box, and the overview behind it continues to show the state.

1. Enter the admin password to sign in.
2. Click **Check and restore**. When the rules are restored, the device restores internet access.
3. If the page shows **The protection rules are still modified, so all traffic remains blocked. Restart the device to reload the rules.**, restart the device.

## Applying new settings

While an operation such as switching lines, using nodes immediately after an import or saving a line is in progress, the page shows **Applying new settings** and **The connection may drop for a few seconds.**

If the new settings fail to connect, the device restores the previous settings automatically, and Overview shows **New settings failed, previous settings restored**:

- **The new settings failed to connect, and the device restored the previous settings automatically. The network is unchanged and all configuration is kept.**
- The text after **Reason:** states the cause of the failure.

Click **OK** to close this notice.

## Other notices

<!-- R5：按定型硬件的网口名称更新这里的示例 -->
- **Local network port eth0 is isolated** (the actual port name appears in place of eth0): another router or a modem is connected to this local network port, for example the modem cable is in a local network port, or the switch is still connected to the router you used before. The notice names what was detected, for example **DHCP address service** or **IPv6 router advertisements**. To keep devices on the port from reaching the internet directly, bypassing this device, the device disconnected the port. Move the modem cable to the upstream port. Unplug other routers from the switch, or set them to switch-only mode. The port resumes automatically within about a minute. For port states, see [Ports](system.md#ports).
- **Reconnecting…** at the top of the page: the page lost its connection temporarily, for example while the device restarts or the WiFi switches. The notice disappears automatically when the connection recovers.
- **No device reconnected through the new WiFi, so the previous WiFi was restored automatically.**: after a WiFi change, no device reconnected through the new WiFi within 5 minutes, and the device restored the previous WiFi. See [WiFi](system.md#wifi).

## Other pages you may see when you open the admin page

| Page | Meaning | Action |
|---|---|---|
| **Sign in** | Shown every time you open the admin page. | Enter the **Admin password** and click **Sign in**. |
| **Device locked** | The device restarted after a power loss with password unlock, or you locked the device manually. All devices are offline until the device is unlocked. | Enter the admin password and click **Unlock**. |
| **Automatic unlock failed** | With automatic unlock, the device failed to read the device key from the TPM. | See [Troubleshooting](troubleshooting.md#sign-in-and-unlock). |
