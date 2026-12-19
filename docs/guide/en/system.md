# System settings

The **System** page has these sections: **Security** (admin password, unlock after power loss, backup and restore, duress password, lock this device), **Network** (upstream connection, WiFi, regenerate uplink MAC address, ports), **Device** (tunnel program, firmware, time, own server), **Language**, **About** (HTTPS certificate fingerprint, open-source licenses) and **Emergency** (emergency wipe). Each row shows its current value on the right. Click a row with › to open its settings.

## Admin password

1. Under **Security**, click **Admin password**.
2. Enter the **Current admin password**.
3. In **New password**, enter a new password of at least 8 characters. If you change only the unlock method, leave **New password** empty to keep the current password.
4. Click **Save**. The page shows **Saved. The configuration was re-encrypted with a new key.**

## Unlock after power loss

Nodes, passwords and subscriptions are all stored encrypted on the device. **Unlock after power loss** determines how the device unlocks this configuration after a power loss and restart.

![Unlock after power loss](../img/en/system-unlock-method.png)

| | **Automatic unlock (default)** | **Unlock with the password each time** |
|---|---|---|
| Key location | The TPM security chip of this device | Derived from the admin password |
| After a power loss and restart | Internet access resumes automatically, with no manual step | Someone must enter the admin password. Until then, all devices are offline |
| If someone takes only the storage (disk) | The configuration cannot be read | The configuration cannot be read |
| If someone takes the whole device | The configuration can be read | The configuration cannot be read |
| On the modem side | This device always appears as the same device | This device appears as a new device at every start |

How to choose:

- If your concern is that someone takes the whole device away, for example through seizure or theft, choose **Unlock with the password each time**. The cost: after every power loss, someone must open the admin page and enter the password before your home has internet access again. A UPS (backup power supply) for the device is recommended.
- If you want internet access to resume automatically after a power outage, choose **Automatic unlock (default)**. It protects against the removal or copying of the storage on its own.

To change the method:

1. Under **Security**, click **Unlock after power loss** (the current method, **Automatic** or **Password**, appears on the right).
2. Enter the **Current admin password** and select the unlock method.
3. Click **Save**. The device generates a new key and re-encrypts the configuration with it.

If this device has no usable TPM, **Automatic unlock (default)** is greyed out and states the reason, for example **Unavailable: No TPM 2.0 security chip detected.** In this case, only password unlock is available.

## Backup and restore

A backup holds the configuration of this device. After an emergency wipe, or when you replace or lose the device, you can restore it from the backup without importing the nodes again.

A backup contains:

- nodes and credentials, subscriptions, groups and lines (including the line in use), split rules;
- device names, the lines assigned to devices and the block list;
- the **Automatic security updates** setting.

A backup does not contain the following. Each device keeps its own:

- the admin password, the duress password and the unlock method after power loss;
- the upstream connection (including the dial-up account), remembered upstream WiFi networks and the uplink MAC address;
- the WiFi that this device broadcasts (name, password, country or region, bands and channels);
- the language and the admin page certificate.

### Download a backup

1. In **Security**, click **Backup and restore**.
2. Under **Download a backup**, enter the **Administrator password** and click **Download backup**.
3. The browser downloads the file `lynhold-backup-YYYY-MM-DD.bin`, and the page shows **The backup is downloaded. Anyone who knows the administrator password can read all nodes and credentials from it. Keep it in a safe place.**

The backup file is encrypted with the admin password at the time of the download. Changing the admin password later does not change backups you already downloaded: to restore one, enter the password from the time of the download.

A backup is as strong as the admin password: anyone with the file can try passwords on their own computer for as long as they like. Use a long admin password and keep backups in a safe place.

### Restore from a backup

1. In **Security**, click **Backup and restore**.
2. Under **Restore from a backup**, click **Choose file** and select a backup file you downloaded earlier.
3. In **Administrator password at the time of the backup**, enter the admin password from the time of the download and click **Read the backup**.
4. The page lists what the backup holds, for example **This backup holds: nodes 4, lines 2, subscriptions 1, split rules 3, devices with a name or block setting 2.**, and warns **Restoring replaces the current nodes, subscriptions, lines, split rules, device names and block list on this device.**
5. Check the summary and click **Restore**. The page shows **Restored from the backup.**

After a restore:

- The upstream connection, the WiFi, the admin password and whether **Emergency cut-off** is on stay as they are on this device.
- If the phone or computer you are using is on the block list in the backup, the device does not block it, and its name is kept.
- If the lines in the backup cannot connect at the moment, the configuration is restored all the same. The device stays in protective block and keeps retrying, and internet access returns by itself when a line connects.
- If the backup holds Tailscale nodes, the device joins the tailnet with the pre-auth key from the backup, as after every restart. If the key has expired or was revoked since the backup, create a new pre-auth key on the coordination server and add the node again.

If reading the backup fails, the configuration stays unchanged:

- **The password is wrong, or the backup file is damaged.**: check that you entered the admin password from the time of the download. If the file is damaged, use another backup.
- **This file is not a backup file.**: the selected file is not a backup downloaded from the device.
- **The format of this backup is unknown. If the backup comes from newer firmware, upgrade the firmware of this device first.**: [upgrade the firmware](#firmware) first, then restore.

Step 3 of the [setup wizard](setup.md#step-3-import-a-subscription-or-node) can also restore from a backup.

## Duress password

A duress password is for a situation where someone forces you to give up the password. If someone enters the duress password on the login page, the unlock page or any other page that asks for the admin password, this device runs an [emergency wipe](#emergency-wipe) at once. The page shows **Incorrect password. Enter it again.**, exactly as for a wrong password.

The wipe erases the same items as an emergency wipe: nodes and credentials, subscription links, groups and lines, the admin password and the admin page certificate. After the wipe, the device returns to first-time setup, and nodes and settings can come back only from a [backup](#backup-and-restore).

### Set or change the duress password

1. Under **Security**, click **Duress password**.
2. Under **Set or change the duress password**, enter the **Admin password**, the **Duress password** and **Duress password again**.
3. Click **Save the duress password**. The page shows **The duress password is saved.**

The duress password needs at least 8 characters and must be clearly different from the admin password. If the two differ only in letter case or in one or two characters, or one contains the other, the page shows **The duress password is too similar to the admin password. Use a clearly different password.** This way a small typo in the admin password cannot start a wipe by mistake.

When you change the admin password, the new admin password cannot be the same as the duress password.

### Remove the duress password

Under **Remove the duress password**, enter the **Admin password** and click **Remove the duress password**. The page shows **The duress password is removed.** After removal, the old duress password shows a wrong-password message, and the device keeps running.

### Things to know

- Before you set a duress password, [download a backup](#download-a-backup) and keep it in another safe place. After a duress wipe, you can restore from this backup in the setup wizard.
- Neither the pages, the status nor the storage of this device show whether a duress password is set. Setting, changing and removing the duress password writes nothing to the log.
- Downloaded backups are not on the device. A duress wipe does not delete them, and they still open with the admin password from the time of the download.
- When you restore from a backup, the password you enter belongs to the backup file. The duress password there only shows **The password is wrong, or the backup file is damaged.** and wipes nothing.
- After the wipe, the admin page shows the first-start setup wizard. A duress password lets you destroy the data in time. It cannot hide for long that the device was wiped.

## Lock this device

With **Unlock with the password each time**, **Security** shows **Lock this device**.

1. Click **Lock this device**.
2. The page asks **Lock now? Unlocking requires the admin password. Until then, all connected devices have no internet access.** Click **Lock now**.
3. The page changes to **Device locked**. To recover, enter the admin password and click **Unlock**.

After a power loss and restart, the device is also in the **Device locked** state.

## HTTPS certificate fingerprint

**HTTPS certificate fingerprint (SHA-256)** under **About** is the fingerprint of the admin page certificate. If the fingerprint that the browser shows matches the one on this page, you are connected to this device. The fingerprint appears only here. Sign-in and the setup wizard require no check.

After an emergency wipe, the device generates a new certificate. The fingerprint changes as a result, and the browser shows the certificate warning again.

## Ports

The top of **Network** lists the ports of this device. Each port shows its name, role and state. Port roles are fixed by device model, and the page only displays them.

- **Upstream port**: connects to the modem or upstream router. The state is **Connected** or **Not connected**.
- **Local network port**: connects to computers or switches. The states are:
  - **No cable**: no cable is connected to the port.
  - **Checking**: a cable was just connected, and the device is checking whether another router or a modem is connected to the port. This takes about 10 seconds. During the check, devices on the port cannot communicate.
  - **Connected**: the check passed, and devices on the port access the internet through this device.
  - **Isolated**: another router or a modem was detected on the port, and devices on it are disconnected. For what to do, see [Other notices](overview.md#other-notices) on the overview.

The device checks a port again each time a cable is connected to it.

## Upstream connection

**Upstream connection** under **Network** shows the current method. Click it to open the settings. The upstream connection uses either a cable or WiFi, one at a time. When the device has two radios, the top of the page offers **Cable** and **WiFi**.

### Cable

- **Automatic (DHCP)**: the modem or upstream router assigns the address automatically. This method suits most home networks.
- **Manual address**: enter **IP address**, **Subnet mask** and **Gateway**. Obtain these three values from your ISP or network administrator. This device uses its own DNS, so no DNS entry is required. Before saving, the device checks whether another device already uses this address.
- **PPPoE**: enter **Account name** and **Password**. The device stores the account name and the password encrypted.

Click **Save**. The page shows **Upstream connection saved and being applied.** If the device currently connects upstream over WiFi, saving here switches it to the cable. Remembered WiFi networks are kept.

### Upstream over WiFi

Where only WiFi is available (hotel, airport, café), the device can connect to the local WiFi as its upstream connection and keeps broadcasting its own WiFi as usual.

1. Choose **WiFi**. The page lists **Nearby networks** from the strongest signal to the weakest, with the band and the signal strength. Click **Scan again** to refresh the list.
2. Click a network. For a network with a password, enter the password and click **Connect**. An open network or a remembered network connects as soon as you click it.
3. The page shows **Connecting to "…"…** This takes up to about one minute. Meanwhile the device's own WiFi on the same band may pause for a few seconds; the page then reconnects automatically.
4. When the connection succeeds, the page shows **Connected** and the network name, and the **Upstream connection** row shows **WiFi:** and the network name.

If the connection fails, the page shows the reason and the device keeps its previous upstream connection. For common reasons, see [Troubleshooting](troubleshooting.md#wifi-and-upstream). Networks with 802.1X Enterprise, WEP or WPA1 security are marked **This network's security type is not supported** in the list.

Scanning is passive: the device listens to nearby networks and sends no probes, so remembered network names stay on the device. Hidden networks do not appear in the list. Click **Connect to a hidden network** and enter **Network name** and the password (leave it empty for an open network). A hidden network can only be found by name, so the device sends this name over the air while connecting to it. A remembered hidden network reconnects automatically: when a hidden network is nearby and no other remembered network is, the device tries it and sends its name over the air in the same way. Forget it under **Remembered networks** when you no longer need it.

**Remembered networks** lists the networks the device has connected to:

- After start-up or a dropped connection, the device connects to the remembered network with the best signal nearby. If a connection stays down for more than 30 seconds, the device scans and switches. While no remembered network is in range, the device scans once a minute, and all outbound traffic stays blocked.
- Click **Connect** to switch to another remembered network without entering the password again.
- Click **Forget** to delete a network. If you forget the network in use, the device switches to another remembered network. If you forget the last one, the device switches to the cable.

The device stores network names and passwords encrypted. It uses a random MAC address on the upstream WiFi: with passphrase unlock, a new one each start; with device unlock, one per network. With passphrase unlock, the device disconnects from the upstream WiFi while it is locked and reconnects after unlocking.

When a hotel or airport network requires a login on a web page first, follow the steps in [This network requires a web login](overview.md#this-network-requires-a-web-login).

### IPv6-only networks

Some campus, office and public WiFi networks provide only IPv6 and assign no IPv4 address. With the cable upstream set to **Automatic** or with the WiFi upstream, the device switches to IPv6 by itself when it has no IPv4 address about 20 seconds after connecting. No setting is needed. The upstream line on the overview shows **connected (IPv6)** or **connected (IPv6 via NAT64)**.

- When a node has an IPv6 address, the device connects to that address directly.
- When a node has only an IPv4 address, the device connects through the network's NAT64. Without NAT64 on the network, such nodes cannot be reached and the overview shows **This network provides only IPv6. The entry node has only an IPv4 address and the network offers no NAT64. Protective block is active.** Use a node with an IPv6 address, or another network.
- A node with only an IPv6 address works only on IPv6-only networks. When the network also provides IPv4, the device uses IPv4 only.
- As soon as an IPv4 address arrives, the device switches back to IPv4.
- **Manual address** and **Dial-up** use IPv4 only. While the device is locked it uses IPv4 only, and switches to IPv6 after it is unlocked.
- Web login on such networks is not supported yet.

### Regenerate uplink MAC address

The upstream network (modem, hotel WiFi, office network) identifies devices by MAC address. **Regenerate uplink MAC address** in the **Network** section switches the upstream connection in use to a new random MAC address, so the upstream network sees a new device: the previous MAC address no longer appears, the device identifier sent when obtaining an address automatically changes with the new MAC address, and the device still sends no host name.

1. Click **Regenerate uplink MAC address**, then confirm with **Regenerate**.
2. The upstream connection drops for about half a minute and open connections are interrupted. The device obtains an address with the new MAC address, connects the line again, and the page shows **Now using a new MAC address**.
3. When the line does not connect with the new MAC address, the device switches back to the previous one and the page gives the reason.

- With an Ethernet upstream, the MAC address of the cable port changes; with WiFi upstream, the MAC address used for the current network changes.
- With device unlock, the new MAC address is stored encrypted and stays after restarts. With passphrase unlock it is not stored, because the device picks a new one at every start anyway; with WiFi upstream, the MAC addresses of all remembered networks change for the current start.
- It is unavailable on networks that require a web login, because a new MAC address would need a new login. It is also unavailable while a firmware or tunnel program upgrade is in progress.
- It is available while emergency cut-off is on. Client devices stay cut off during and after the change.
- The page never shows the MAC address itself, and the device log does not record it.

## WiFi

**WiFi** under **Network** shows the current WiFi name. Click it to open the settings. The settings are the same as in [step 2 of the setup wizard](setup.md#step-2-set-up-wifi): **WiFi name**, **Prevent collection by location services (adds _nomap to the name)**, **WiFi password**, **WPA2 compatibility** and **Country or region of the device**. When the settings open, the switch follows the current name; a change of the password alone keeps the name unchanged. With **WiFi password** left empty, the current password stays in use, so you can change only the name, the country or region, or the bands and channels.

### Bands and channels

**Bands and channels** lists each radio of the device (2.4 GHz, 5 GHz, and 6 GHz where the hardware supports it):

- Each band can be turned off on its own. Keep at least one band on: the admin page is reached over WiFi.
- **Channel** is **Automatic** by default, and the device chooses the channel. You can also choose a channel from the list, which follows the current country or region and the hardware. On channels marked **radar check first**, the device listens for radar for about 1 minute before it transmits.
- **Channel width** lists the widths that the radio supports. A wider channel is faster and more exposed to interference from nearby WiFi networks.

After a change of country or region, the channel of each band is set to **Automatic**: the channels of the new country or region are listed once the change takes effect, and you can then choose a channel again.

The country or region, bands and channels take effect together with the WiFi name and password and need the same confirmation through the WiFi (see below): if no device reconnects within 5 minutes, these settings are restored as well.

### Join by QR code

Click **Join by QR code**. The page shows a QR code, the name and the password of the current WiFi (the password is hidden until you click **Show password**). Scan the code with the camera of another phone to join. The browser generates the QR code itself, with no external service. After you click **Close**, the page discards the name and password.

### Taking effect and confirmation

You also access the admin page itself through this WiFi, so the device applies a WiFi change in the following order:

1. After you click **Save**, the page shows **Switching to the new WiFi**.
2. After about two seconds, the WiFi switches to the new name, and the page connection drops briefly.
3. Connect your phone to the new WiFi. The page continues automatically, and the device records the change as confirmed.
4. If no device reconnects through the new WiFi within 5 minutes, the device restores the previous WiFi automatically, and Overview shows **No device reconnected through the new WiFi, so the previous WiFi was restored automatically.**

Until the confirmation is complete, the WiFi settings page shows **The new WiFi awaits confirmation. Reconnecting through it confirms the change.**

## Tunnel program

The tunnel program is the program that establishes the encrypted tunnel. The **Tunnel program** row under **Device** shows the current version. Click it to open the update page.

- **Current version**, with **Version included with the firmware.** or **Updated version (the version included with the firmware remains on the device).**
- The device checks for updates through the tunnel once a day, and you can click **Check for updates** at any time. Downloads also go through the tunnel. When a new version is available, the **Tunnel program** row under **Device** is marked **Update available** (or **Security update** for a version that contains security fixes), and the update page shows **Available version** directly.
- The update page shows **Last checked: ….**; when a check did not complete, it shows **Last check: …, did not complete. Reason: …**, and the device retries later automatically.
- New versions install after you click **Install …**. With **Install security updates automatically** on, security updates install automatically; see [Automatic security updates](#automatic-security-updates).

To update:

1. Skip this step when the page already shows **Available version**. Otherwise click **Check for updates**. The page shows **Checking for updates through the tunnel**, then **The current version is the latest.**, or **Available version** and **Download size**. A version that contains security fixes is marked **Security update**, with **This version contains security fixes. Install it soon.**
2. Read the notes: the network is interrupted for a few seconds during the installation. If the new version fails its checks, the device restores the current version automatically.
3. Click **Install …**. The page shows the progress in order: **Downloading and verifying the signature**, **Verifying the file hash**, **Writing to storage and checking the new version**, **Switching to the new version; internet access is interrupted for a few seconds**.

Results:

| Page shows | Meaning |
|---|---|
| **Updated to ….** | The new version is in effect. |
| **The new version failed its checks. … has been restored.** | After the switch, the line check of the new version failed, and the device restored the previous version automatically. The text after **Reason:** states the cause. |
| **The update did not complete. … remains in use.** | A download, verification or installation step failed, and the current version keeps running. The text after **Reason:** states the cause. |

Security measures:

- The device accepts only versions signed with the release key built into the firmware. Files that fail signature verification are discarded.
- The device refuses to install a release that is older than the installed one, to prevent downgrades.
- The new version first completes its checks without privileges. The device switches to it only after the checks pass. If any step fails, the device continues to use the previous version. If the power fails during the installation, the device uses either the previous version or the completely installed new version after the restart.

## Automatic security updates

The **Install security updates automatically** switch under **Device** is off by default. When it is on:

- When the daily check finds a security update for the tunnel program, the device installs it automatically, with the same steps and checks as a manual installation. The network pauses for a few seconds during the installation; if the new version fails its checks, the device restores the previous version automatically.
- The update page of the tunnel program shows the result, with **This update ran automatically under the automatic security updates setting.**
- If a new version fails its checks and the previous version is restored, the device does not install that version automatically again; it waits for the next version or for you to install it manually. If an installation does not complete for another reason, such as an interrupted download, the device retries later automatically, up to 3 times.
- Ordinary new versions do not install automatically; they are only marked on the **System** page.
- Firmware updates always install after you confirm.

The publisher marks a release as a security update in the signed release information, and the device accepts the mark only when the signature verifies.

When a security update is not installed yet (automatic installation is off, the automatic installation did not succeed, or it is a firmware security update), **Overview** shows **Security update available**. Click **View** to open the corresponding update page.

## Firmware

The firmware is the complete system of the device. The **Firmware** row under **Device** shows the current firmware version. Click it to open the upgrade page.

- The device checks for updates through the tunnel (system line) once a day, and you can click **Check for updates** at any time. Downloads also go through the tunnel. When a new version is available, the **Firmware** row under **Device** is marked **Update available** or **Security update**, and the upgrade page shows **Available version** and **Last checked: ….** directly.
- Firmware updates always install after you confirm. **Install security updates automatically** applies only to the tunnel program.
- Versions that contain security fixes are marked **Security update**, with **This version contains security fixes. Install it soon.**

To upgrade:

1. Click **Check for updates**. The page shows **Checking for updates through the tunnel**, then **The current version is the latest.**, or **Available version** and **Download size**.
2. Click **Install …** and read the notes in the confirmation box: the device writes the new firmware and restarts; all devices are offline for about 3 minutes during the restart; keep the device powered during the upgrade; what is retained and what returns to the defaults (see the table below). With the password unlock method, the box also shows **After the restart, enter the administrator password to unlock the device.**
3. Click **Install and restart**. The page shows the progress in order: **Downloading and verifying the signature**, **Verifying the file hash**, **Running pre-installation checks**, **Writing the new firmware and restarting**.
4. Once writing starts, the page shows **The device is writing the new firmware and restarting. All devices are offline for about 3 minutes. Keep the device powered.** and waits for the device to come back online.
5. After the restart, the new firmware first checks itself and takes effect once the check passes. No action is required. With automatic unlock the device restores internet access by itself; with the password unlock method, open the admin page and enter the admin password to unlock. **Overview** shows **Upgraded to ….** Click **OK** to close the message.

Data before and after the upgrade:

| Retained | Returns to the defaults of the new firmware |
|---|---|
| The encrypted configuration (nodes, credentials, subscriptions, groups and lines, upstream connection), the admin password, the admin page certificate, the language, installed tunnel program updates, the WiFi name, password and **WPA2 compatibility** setting, and the WiFi country or region, bands and channels | All other settings |

The retained WiFi settings are the confirmed ones (see [WiFi](#wifi)), so phones can reconnect to the same WiFi after the upgrade. If the device still used the setup network before the upgrade, it uses the setup network of the new firmware afterwards.

Results:

| Page shows | Meaning |
|---|---|
| **Upgraded to ….** | The new firmware is in effect. |
| **The firmware upgrade did not complete. … remains in use.** | A download, verification, pre-installation check or write step failed, and the device continues to use the current firmware. The text after **Reason:** states the cause. |
| **The firmware upgrade did not complete. This device returned to the previous version.** (on **Overview** and on the upgrade page) | After the restart, the new firmware did not start correctly or did not pass its check. The device restarted by itself and returned to the version from before the upgrade. Your nodes and settings are kept. You can install the update again later. |

If you click **Lock now** or run an emergency wipe during the installation, or the device enters the **Protection rules modified, traffic blocked** state before it starts to restart, the device cancels the upgrade, deletes the downloaded firmware and continues to use the current firmware.

Security measures:

- The device accepts only firmware signed with the firmware release key. The firmware release key is separate from the tunnel program release key. Files that fail signature verification are discarded.
- The device refuses to install firmware that is older than the installed version, to prevent downgrades. The highest version installed so far is recorded on the device and kept after an emergency wipe.
- Before writing, the device completes every check: the signature, the file hash, the hardware platform, the format of the kernel and system files, the free memory and storage space, and that the current configuration is completely written to storage. If any check fails, the device deletes the downloaded files and continues to use the current firmware.
- This device has two sets of system partitions. The new firmware is written to the set that is not in use, and the running system stays as it is. The new firmware takes effect only after it starts and passes its check. If the power fails while writing or restarting, or the new firmware does not start correctly, the device returns to the previous system with your nodes and settings.
- Only severe damage to the boot partition itself (for example, a disk fault) leaves the device unable to start; recovery then requires reflashing the firmware from a USB drive. Keep the device powered during the upgrade.

## Time

Some protocols require an accurate device time. The **Time** row under **Device** shows the state of the device clock:

| State | Meaning |
|---|---|
| **Synchronized through the tunnel** | The device asks for the time through the encrypted tunnel: your [own server](#own-server) when one is set, using the time in its answers; without one, or when its answers contain no time, several large websites, using the time on which most results agree. Below the state, the page shows **Last synchronized through the tunnel: …** and the time source (**Time source: your own server** or **Time source: public time servers**). |
| **Set from the browser clock** | The device set its clock from the browser of the administrator. When the line connects, the device synchronizes through the tunnel once more. |
| **Not synchronized since startup** | The device has not set its clock since it started. |

When the results of the time sources differ widely, the page shows **During the last synchronization the time sources returned conflicting results. The device clock is unchanged.** Later synchronizations proceed as usual.

The device synchronizes its time only through the encrypted tunnel. Before the tunnel is established, the device can set its clock from the browser:

- in the setup wizard, automatically when the device clock differs from the browser by more than 2 minutes;
- when the line is down and the device clock is wrong, Overview shows the **Set from this browser** button; see [The device clock may be wrong](overview.md#the-device-clock-may-be-wrong).

Once the device has synchronized through the tunnel after it started, it uses only the time from the tunnel. The page then states **The device clock is already synchronized through the tunnel. Manual setting is unnecessary.**

When the line is down after startup and the device has not yet synchronized through the tunnel, the device still tries to synchronize through the tunnel: some lines connect even with a wrong clock (for example REALITY), and the line recovers on its own after the synchronization.

## Own server

If you have your own server (VPS), you can run an echo service on it and enter its address under **Own server** in **Device**. After that, line checks, the exit IP and time synchronization use only this address, and the Cloudflare check address and the time checks with several large websites stay unused. Only when its answer contains no time does the device ask several large websites for the time.

Requirements for the echo service:

- It answers GET requests over HTTP with status 200 and the source IP of the request as plain text. For example, with nginx: `location = /ip { default_type text/plain; return 200 "$remote_addr\n"; }`.
- The server clock is synchronized with NTP. The device sets its clock from the time in the answer of the echo service (the Date header, which nginx and other common servers send by default). When the answer contains no time, the device asks several large websites instead.
- It runs on the exit server. The echo address uses plain HTTP; when the echo service runs on the exit server itself, these requests pass only through the encrypted tunnel and that server.

Steps:

1. Click **Own server** and enter the address under **Echo address**, for example `http://203.0.113.10/ip`.
2. Click **Save**. The device first reaches the address through every active line and saves it only if the exit IP comes back. It then synchronizes its clock through it at once, and the **Time** row shows **Time source: your own server**.

When the address is unreachable, the page shows **The echo address is unreachable through the current lines, or its answer is not an IP address.** and the setting stays unchanged.

When an address is set, the page shows **An echo address is set. The address itself stays hidden because it may contain a token.** Click **Clear the echo address** to return to the Cloudflare check address and the time checks with several large websites.

Notes:

- With an echo address set, every line counts as down while the echo service is stopped, and the device enters the protective block. Overview explains this and shows the **Open Own server** button, where you can clear the echo address.
- The device sets its clock only from this one server. When the server clock is wrong, the device clock follows it, and some protocols then fail to connect. After you correct the server clock, the device recovers at the next synchronization.

## Language

Under **Language**, select **简体中文** or **English**. The device stores the language setting, and every browser that opens the admin page uses this language.

A language that you select on the sign-in page is saved to the device after you sign in.

## Open-source licenses

The **Open-source licenses** row under **About** reads **Names, versions and licenses of the third-party software in this firmware, and how to obtain the source code**. Click **View** to open the full license notices in a new browser tab.

Lynhold itself is free software under the GNU General Public License, version 3 or any later version (GPL-3.0-or-later). Part 1 of the license notices says how to obtain the source code.

## Emergency wipe

An emergency wipe deletes all configuration on the device and returns the device to the first-start state. This action cannot be undone.

![Emergency wipe](../img/en/system-wipe.png)

1. Under **Emergency**, click **Emergency wipe**.
2. Read the items listed under **This action cannot be undone**:
   - **Nodes and credentials**
   - **Subscription links**
   - **Groups and lines**
   - **The admin password and the admin page certificate (WiFi returns to the setup network)**
3. Press and hold **Hold for 3 seconds to wipe** until the wipe is complete. Releasing the button earlier cancels the wipe. When you are signed in, no password is required.
4. The page shows **Wiped. The device is back at first start and ready to be set up.**

After the wipe:

- The device broadcasts the setup network. Reconnect your phone to the setup network, then open the admin page.
- The admin page uses a new certificate, and the browser shows the certificate warning again.
- The language and the admin password are reset. Complete the [setup wizard](setup.md#setup-wizard) again.
- Installed tunnel program updates remain on the device.
- The WiFi country or region, bands and channels keep their current settings: the WiFi signal broadcasts them at all times, so a wipe would hide nothing.
- [Backups](#backup-and-restore) you downloaded are not on the device, and a wipe does not delete them. When you complete the setup wizard again, you can restore from a backup in step 3. To destroy the configuration completely, delete the downloaded backup files as well.

During the wipe, the device first destroys the encryption keys and then deletes the encrypted files:

- With automatic unlock, the device first deletes the device key from the TPM. Even if old encrypted files remain on the storage, they can no longer be decrypted.<!-- 待核实：依赖 TPM 删除 NV 索引后确实不再保留密钥（真机未核实，R5，DESIGN §11.7）；存储的 discard 效果同样未核实 -->
- With password unlock, old encrypted copies may remain on the storage. Someone who knows the old admin password may be able to decrypt these copies.
- If the device fails to delete the device key from the TPM, the wipe still completes, and step 1 of the setup wizard shows **The last emergency wipe could not delete the device key from the TPM. Residual old data on the storage could be recovered.**

## Differences between emergency cut-off, lock and emergency wipe

| | **Emergency cut-off** | **Lock now** | **Emergency wipe** |
|---|---|---|---|
| Location | **Overview** | **System** → **Lock this device** (password unlock only) | **System** → **Emergency** |
| Internet access | All devices offline | All devices offline | All devices offline |
| Nodes and settings | Kept | Kept, encrypted, unreadable until unlocked | Deleted |
| After a restart | Stays in emergency cut-off | Stays locked | First-start state |
| How to recover | Click **Restore internet access** | Enter the admin password and click **Unlock** | Complete the setup wizard again and import the nodes again, or restore from a backup |
