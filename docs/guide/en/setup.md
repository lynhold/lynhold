# Installation and first-time setup

This page covers cabling, opening the admin page and the 4 steps of the setup wizard. When you finish, all traffic from the phones and computers connected to the WiFi of this device leaves through the encrypted tunnel.

## Preparation

You need:

- this device and its power supply;
- a network cable;
- a phone or a computer to open the admin page;
- a subscription link, or a share link for a node (for example, the share link of your own server; see [Only one server of your own](lines.md#only-one-server-of-your-own)).

<!-- R5：按定型的硬件补充包装内容、接口位置、指示灯、电源 -->

## Cabling

This device has three kinds of connection:

| Connection | Purpose |
|---|---|
| Upstream port | Connects to the modem or to the existing router in your home. |
| Local network ports (the ports other than the upstream port) | Connect your own computers. |
| WiFi | Phones and computers use it to access the internet and to open the admin page. |

<!-- R5：按定型的硬件补充上联口和局域网口的位置、标识，以及网口数量 -->

1. Use a network cable to connect the upstream port of this device to a local network port of the modem (or of the existing router).
2. Connect the power supply.<!-- R5：补充开机所需时间和指示灯状态 -->
3. Connect your phone to the setup network of this device. Its name and password are printed on the label on the bottom of the device and differ for every device; you can also scan the QR code on the label with your phone to join.<!-- R5：按定型的铭牌核对位置和内容 -->
   If this device has no WiFi card, use a network cable to connect a computer to a local network port of this device.

## Open the admin page

1. Open `https://10.88.1.1/` in a browser. If you enter `http://10.88.1.1/`, the device redirects you to the HTTPS address automatically.
2. The browser shows a certificate warning. The device generated this certificate itself. On the first visit, confirm that you want to continue. The browser remembers the certificate. If the certificate changes, the browser warns you again.
3. To verify the certificate, open the **System** page after the setup is complete and view **HTTPS certificate fingerprint (SHA-256)**. Compare it with the certificate fingerprint that the browser shows. If the two match, you are connected to this device.

Recommended: open the admin page in a private (incognito) window of the browser. When you close the window, the browser clears the records of this visit.

## Setup wizard

The wizard has 4 steps. The top of the page shows the progress, for example **Step 1 of 4**.

### Step 1: Language and admin password

![Step 1: Set the admin password](../img/en/wizard-1-password.png)

1. Under **Language**, select **简体中文** or **English**.
2. Enter the same password in **Admin password** and **Confirm password**. The password must have at least 8 characters.
3. Click **Next**.

You need this password every time you open the admin page. Keep it safe. If you forget the password, the only option is a factory reset, which deletes all nodes and settings (if you downloaded a backup and remember the password from the time of the backup, you can restore from it).<!-- 待核实：v0.1 恢复出厂设置的具体操作（重刷固件或复位按钮），R5 定型时确定；页面中无此入口 -->

The wizard selects **Automatic unlock (default)**: after a power loss and restart, the device restores internet access automatically. To change this, see [Unlock after power loss](system.md#unlock-after-power-loss).

If this device has no usable TPM security chip, the page shows **No usable TPM: password unlock is used**. The device then uses password unlock: after every power loss and restart, you must enter the admin password to restore internet access.

### Step 2: Set up WiFi

![Step 2: Set up WiFi](../img/en/wizard-2-wifi.png)

1. In **WiFi name**, enter a new name. Everyone nearby can see this name. Use a name that is unrelated to the purpose of this router.
2. **Prevent collection by location services (adds _nomap to the name)** is on by default: `_nomap` is added to the end of the name, and some location services exclude such networks from their location databases. **Name shown in WiFi lists: …** below the field is the full name your phone shows; look for this name when you connect to the new WiFi. With this option on, the name you enter can have at most 26 bytes, about 8 Chinese characters.
3. In **WiFi password**, enter a password of 8 to 63 characters. The encryption is WPA3.
4. If your home has older devices that support only WPA2, turn on **WPA2 compatibility**. This option is slightly less secure. Turn it on only when an older device fails to connect.
5. Check **Country or region of the device**. It determines the permitted channels and transmit power; choose where the device is actually located. The browser suggests a default from the time zone of your phone; the time zone is used only inside the browser.
6. Click **Save**. The page shows **Switching to the new WiFi** with the full name of the new WiFi.
7. After about two seconds, the device switches to the new WiFi, and the page connection drops briefly. Connect your phone to the new WiFi. The page continues automatically.
8. Click **Next**.

If no device reconnects through the new WiFi within 5 minutes, the device restores the previous WiFi automatically.

To keep the setup network for now, click **Keep current settings**. If the selected country or region differs from the current setting of the device, the device changes only the country or region and keeps the WiFi name and password: the WiFi restarts for about two seconds, your phone reconnects automatically, and the page shows **Switching to the new WiFi**. Click **Next** to continue. You can change the WiFi later under **WiFi** on the **System** page.

### When you flash the official image yourself

In the officially released image, the setup network uses a fixed name and password, listed in the release notes. This password is public: until the setup wizard is complete, anyone nearby who knows it can join the setup network. Therefore:

- Complete the setup wizard soon after flashing, or complete the setup with a computer connected by cable.
- Step 2 of the wizard shows **The setup network password of this firmware is public. Set a new WiFi name and password.** A new WiFi name and password are required, and **Keep current settings** does not appear. If no device reconnects through the new WiFi within 5 minutes and the device restores the previous WiFi, the wizard returns to this step.
- When you build an image yourself, you can set your own setup network name and password at build time.

If this device has no WiFi card, the page shows **This device has no WiFi card, so this step is skipped. Connect phones and computers by cable to a port of this device other than the upstream port.** Click **Next**.

If the device clock differs from the browser by more than 2 minutes, the top of the page shows **The device clock differed from this browser by more than 2 minutes and is now set from this browser.** The device completes this calibration automatically at this point.

### When the upstream receives no address automatically

Before step 3, the device waits for the modem or upstream router to assign an address, and the page shows **Connecting upstream** and **Waiting for the modem or upstream router to assign an address…** Most home networks complete this step automatically. If the device still has no address after 20 seconds, the page shows **No address from upstream**.

![No address from upstream](../img/en/wizard-uplink-fallback.png)

1. Check the cable and the modem as the page instructs, then click **Checked, retry automatic**.
2. If the cable is connected correctly and your broadband connection requires manual settings, choose one method below:
   - **Manual address**: enter **IP address**, **Subnet mask** and **Gateway**. Obtain these three values from your ISP or network administrator. This device uses its own DNS, so no DNS entry is required. Before saving, the device checks whether another device already uses this address.
   - **PPPoE**: enter **Account name** and **Password**. The device stores the account name and the password encrypted.
3. Click **Save**. When the upstream connects, the wizard continues to the next step automatically.

Where only WiFi is available (hotel, airport, café), choose **WiFi** at the top of the page, click a network under **Nearby networks**, enter the password and click **Connect**. When the connection succeeds, the wizard continues to the next step automatically. For details, see [Upstream over WiFi](system.md#upstream-over-wifi).

### Step 3: Import a subscription or node

The device requires a working line to go online. Until then, all outbound traffic is blocked.

1. Paste a subscription link or a share link into **Subscription link, share link or configuration text · detected automatically**. You can also click **Choose file** and select a configuration file, or click **Scan QR code** and take or choose a picture of a QR code. The content of the QR code is placed in the field; review it before you continue.
2. Click **Connect and run checks**.

For the supported content, see [Import nodes](nodes.md#what-you-can-import).

If you have a backup (for example after an emergency wipe, or on a replacement device), click **Restore from a backup**, choose the backup file, enter the admin password from the time of the backup in **Administrator password at the time of the backup**, click **Read the backup**, check the summary and click **Restore**. The wizard continues with step 4. The upstream connection, the WiFi and the admin password stay as you set them in the previous steps. Click **Import a node instead** to return to the import. For details, see [Backup and restore](system.md#backup-and-restore).

Share links that use IP addresses are imported directly. Subscription links and nodes that use domain names require the device to connect to the internet once directly, outside the encrypted tunnel. The device asks for your authorization before the import:

![The subscription link requires one direct connection](../img/en/wizard-3-consent.png)

The page lists the operations that the device will perform:

- Resolve the listed domain names. The device uses encrypted resolution first. If encrypted resolution fails, the device uses plain resolution, and your ISP can then see the queried domain names.
- For a subscription link: retrieve the node list once from the subscription server. The content is encrypted. Your ISP sees only the connection to that server.

This direct connection applies to this import only. Later subscription updates and all traffic use the encrypted tunnel.

- If you agree, click **Allow this connection**.
- If you click **Decline**, the device cancels this connection, and nothing is sent on the upstream port. You can complete the first-time setup with a share link that uses an IP address, and import the subscription later.

The first connection supports only subscription links that start with `https://`.

On an [IPv6-only network](system.md#ipv6-only-networks), the device reaches encrypted resolution through the network's NAT64. Without NAT64 on the network, the page states that encrypted resolution is unavailable and plain resolution is used, so your ISP can see the queried domain names.

When encrypted resolution fails, the device first checks whether the upstream network requires a web login (for example hotel or airport WiFi). If it does, the page shows **This network requires a web login**, and the import pauses until you sign in. Sign in as described in [This network requires a web login](overview.md#this-network-requires-a-web-login). When the page shows **Web login complete**, click **Continue import**.

### Step 4: Self-check

The device establishes the tunnel and checks the exit. The page shows **Establishing the tunnel and checking the exit…**

![Step 4: All checks passed](../img/en/wizard-4-check.png)

When the checks pass, the page shows **All checks passed** and lists:

- **Firewall protection**: **Loaded**;
- **Tunnel established**: the name of the current line;
- **Exit IP (visible to websites)**: the IP address that websites see;
- **DNS follows the exit**: **Resolved at the exit**.

Click **Done** to open **Overview**.

If the checks fail, the page shows **The tunnel is not established yet. All outbound traffic is blocked.** and the reason. Click **Use another node or subscription** to return to step 3, and retry with a different link. For common causes, see [Troubleshooting](troubleshooting.md#importing-nodes-and-subscriptions).

After a restore from a backup, the configuration is saved even if the checks fail, for example when the lines in the backup cannot connect at the moment. The page also shows **The configuration is saved. The device keeps retrying and restores internet access when a line connects. The overview shows the cause and the available actions.** Click **Go to the overview** to see the cause.

## After setup

- Connect the other phones and computers in your home to the new WiFi.
- Every time you open the admin page, sign in with the admin password.
- Reading [Privacy and scope of protection](privacy.md) once more is recommended. It lists the settings that you need to make on your phone yourself.
