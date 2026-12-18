# Troubleshooting

Look up the symptom. In the tables, text in bold is the exact wording shown on the page.

## No internet access

If your phone is connected to the WiFi of this device and still has no internet access, first open **Overview** and check the state. For a description of each state, see [Overview](overview.md#states-at-a-glance).

| Symptom | Cause | What to do |
|---|---|---|
| **Protective block**, with the cause **The current line failed to connect. Protective block is active.** | The device cannot reach the server of the current line, for example because the server is down or blocked. | Click **Switch line** and switch to a working line. If you need to update a subscription, switch to a working line first, then update. If no other line exists, click **Import other nodes**, import a share link that uses an IP address, and keep **Use immediately after import** on. When the server recovers, the device reconnects automatically. |
| **Protective block**, with the cause **The pinned node failed to connect. Protective block is active.** | The node that the group is pinned to has failed. | Click **Change node** or **Switch to automatic selection**. |
| **Protective block**, with a cause related to the tunnel program, for example **The tunnel program exited unexpectedly. Protective block is active; the device restarts the program automatically.** | The tunnel program has a problem. | Wait for the device to recover automatically. If it has not recovered after several minutes, restart the device. |
| **The tunnel program is stopped. Protective block is active; restart the device to recover.** | The tunnel program has stopped. | Restart the device. |
| **The device clock may be wrong** | The device clock is far off, so some protocols cannot establish the tunnel. | Make sure that the time on your phone is correct, then click **Set from this browser**. |
| **Protective block** with the note **Your own server is set. …** | Your own server is set, so every line counts as down while its echo service is stopped or unreachable. | Check the echo service on the server. If you cannot fix it right away, click **Open Own server** and clear the echo address. |
| **Upstream not connected** | This device received no upstream address. | Check the cable and the modem. If your broadband connection requires manual settings, click **Manual address or PPPoE**. For an upstream over WiFi, see [Upstream not connected](overview.md#upstream-not-connected). |
| **Emergency cut-off active** | The emergency cut-off is on and stays on after a restart. | Click **Restore internet access**. |
| **Protection rules modified, traffic blocked** | The device detected that its protection rules were modified. | Sign in and click **Check and restore**. If the problem remains, restart the device. |
| The admin page shows **Device locked** | The device restarted after a power loss with password unlock, or someone locked the device manually. | Enter the admin password and click **Unlock**. |
| **Protected**, and one phone still has no internet access | The phone is connected to another WiFi, or it has switched to mobile data. | Make sure that the phone is connected to the WiFi of this device, and reconnect it once. |

## Opening the admin page

| Symptom | Cause | What to do |
|---|---|---|
| The browser cannot open `https://10.88.1.1/` | The phone is connected to another network. The admin page is accessible only from the WiFi and local network port side of this device. | Connect to the WiFi of this device (or connect a cable to a local network port), turn off mobile data and retry. |
| The browser shows a certificate warning | The device generated the certificate itself. After an emergency wipe, the certificate changes and the warning appears again. | Confirm that you want to continue. To verify the certificate, compare it with **HTTPS certificate fingerprint (SHA-256)** on the **System** page. |
| **Reconnecting…** at the top of the page | The device is restarting, the WiFi is switching, or the page lost its connection temporarily. | Wait for the page to recover automatically. If you switched the WiFi, connect your phone to the new WiFi. |
| **The session has expired or the device has restarted. Enter the admin password again. Entered content is preserved.** | 30 minutes without activity, a sign-in older than 12 hours, a device restart, or the device detected modified protection rules. | Enter the admin password. The content that you entered stays on the page. |
| **Incorrect password. Enter it again.** | The password is wrong. | Enter it again. After repeated wrong entries, the device responds more slowly, and the page shows **Please wait…** |
| **The request origin is invalid and the request was refused. Reload the page and retry.**, **Invalid request. Reload the page and retry.** | The page state is out of date. | Reload the page. |

## Sign-in and unlock

| Symptom | Cause | What to do |
|---|---|---|
| **Automatic unlock failed**, with the cause **The TPM holds no device key for this configuration. Automatic unlock failed.** or **The device key in the TPM does not match this configuration. Automatic unlock failed.** | Only the device key in the TPM of this device can decrypt the configuration. The TPM was cleared, or the storage was moved to another device. | The admin password cannot decrypt the configuration. Sign in with the admin password, click **Emergency wipe and set up again**, confirm, and complete the setup wizard again. |
| **TPM access failed.** | A temporary TPM error. | Enter the admin password and retry. If the error persists, restart the device. |
| Forgotten admin password | | The only option is a factory reset, which deletes all nodes and settings. If you downloaded a backup and remember the admin password from the time of the backup, you can [restore from the backup](system.md#backup-and-restore) after the new setup.<!-- 待核实：恢复出厂设置的具体操作，R5 定型时确定 --> |

## Importing nodes and subscriptions

| Symptom | Cause | What to do |
|---|---|---|
| **No content. Paste a subscription link, a share link or configuration text.** | The input box is empty. | Paste the content. |
| **Unrecognized format. Paste a subscription link, a share link or the contents of a configuration file.**, **Unrecognized link type.** | The content format is outside the supported range. | Check the content against [What you can import](nodes.md#what-you-can-import). |
| **Invalid share link.**, **Invalid link.**, **Parsing the content failed. Check that the pasted content is complete.** | The link or the configuration text is incomplete. | Copy the complete content again and paste it. |
| **The content exceeds the size limit.** | The pasted content is too long, or the file is larger than 200 KB. | Import the content in several batches. |
| The preview shows **0 nodes can be imported** | All entries were skipped. | Check the reasons for skipping; see [Skipped entries](nodes.md#skipped-entries). |
| **The subscription server returned an error. Retry later or contact the subscription provider.** and other messages about the subscription server | The subscription server had an error or closed the connection. | Retry later. If the message persists, contact the subscription provider. |
| **Establishing the encrypted connection to the server failed.** | The encrypted connection to the subscription server failed. | Check the link. Check **Time** on the **System** page. |
| **Unsupported link type. Subscription links must start with https:// or http://; https:// is recommended.** | The device does not recognize the link scheme. | Use a subscription link that starts with `https://`. |
| **The subscription address points to a local or private network and was refused.** | The subscription address is a local network address. | Use a public subscription address. |
| **The subscription exceeds the size limit.** | The subscription content is too large. | Contact the subscription provider. |
| **The server address could not be resolved. Check the address.** | The domain name of the node cannot be resolved. | Check the link, or use a share link with an IP address instead. |
| A subscription update or an import fails during **Protective block** | The device also retrieves subscriptions through the current line, and the current line is down. | First switch to a working line, then retry. |

Messages that appear only in step 3 of the setup wizard:

| Symptom | Cause | What to do |
|---|---|---|
| **The first connection supports https:// subscription links only.** | During the first-time setup, the subscription link must start with `https://`. | Use an `https://` subscription link, or a share link with an IP address. |
| **The subscription server returned a redirect, which was refused. The first connection uses the original address only.** | The subscription server redirected to another address. | Obtain the final address from the subscription provider, or complete the setup first with a share link that uses an IP address. |
| **The first connection timed out. Retry.** | The first connection did not complete within its time limit. | Retry. |
| **This network provides only IPv6. The subscription server has only IPv4 addresses and the network offers no NAT64.** | During first-time setup, the subscription server cannot be reached on this network. | Complete the setup on a network with IPv4 or NAT64, or use a share link with an IP address. |
| **Connection to all name servers failed.** | Connections to all encrypted resolution servers failed. With a manual address or PPPoE, the device uses only encrypted resolution. | Complete the setup with a share link that uses an IP address, then import the subscription. |
| **Too many domain names to resolve.** | The subscription contains too many nodes with domain names. | Complete the setup first with a share link that uses an IP address, then import the subscription. |
| The wizard returns to **No address from upstream** | The upstream disconnected during the import. | See [When the upstream receives no address automatically](setup.md#when-the-upstream-receives-no-address-automatically). |
| **No QR code was found in the image. Use an image in which the whole QR code is sharp, or paste the link.** | The QR code in the image is incomplete or blurred, or the image contains no QR code. | Take the picture again so that the whole QR code fills the frame sharply, or paste the link. |
| **The image cannot be read. Use an image in a common format such as JPEG or PNG.** | The browser cannot decode the image format. | Take a screenshot and choose the screenshot, or use a JPEG or PNG image. |
| **The image exceeds 15 MB and cannot be read. Use a screenshot or a smaller image.** | The image file is too large. | Use a screenshot, or a lower camera resolution. |

## Line, node and group operations

| Symptom | Cause | What to do |
|---|---|---|
| **The new line failed to connect. The previous line was restored and the network is unchanged. Reason: …** | The new line failed to connect. | Act on the reason, or use another line. |
| **New settings failed, previous settings restored** | The new settings failed to connect, and the device restored the previous settings. | Read the text after **Reason:**. |
| **This line is in use and cannot be deleted. Switch to another line first.** | The line is in use. The page lists what uses it. | Switch to another line first, then delete the line. |
| **Lines use this group, so it cannot be deleted. Delete or edit those lines under Lines first.** | A line uses this group. | First delete or edit the lines concerned. |
| **This is the last node in its group and cannot be deleted on its own. …** | A group keeps at least one node. | Delete the whole group. |
| **This node is the pinned node. Switch the group to automatic selection before deleting it.** | The group is pinned to this node. | First switch to automatic selection. |
| **This group has only one node. Import more nodes to select a different one.** | A group with only one node cannot switch to automatic selection. | Import other nodes. |
| **The settings are invalid and were not saved. See the notes above.** | The new settings failed validation, for example **The entry node requires an IPv4 address.** | Make the changes that the notes describe. |
| **The device is processing the previous operation. Retry when it completes.** | The previous operation is still in progress. | Retry later. |
| **The settings changed in the meantime, so this change was not applied. The page has been updated; try again.** | Another browser or an automatic update changed the settings at the same time. | Review the page and retry. |
| **The tunnel program rejected these settings. The previous settings were restored.** | The tunnel program cannot load the new settings. | Use another node or line. |

## Subscription updates

| Symptom | Cause | What to do |
|---|---|---|
| **Subscription changes are waiting for your confirmation. The current nodes stay in use until you confirm.** | The changes bring new notices, or the subscription link is unencrypted. | Click **Review changes**, review them, then click **Apply changes**. |
| **The check did not complete. The previous nodes are kept. …** | The retrieval or the verification failed. | The device retries automatically later. You can also click **Update subscription**. |
| **After the changes were applied, the line check failed. The changes were reverted and the previous nodes are kept.** | The new nodes failed to connect. | The device tries once more later. You can also update manually and review the changes. |
| **The subscription was fetched again and may have changed. Review the changes below before applying them.** | The preview is older than 10 minutes, or the device was locked or unlocked in the meantime. | Review the new preview, then click **Apply changes**. |
| **Emergency cut-off is on. The subscription check is postponed.**, **The line is not in the protected state. The subscription check is postponed.** | The device postpones the check in these states. | After internet access is restored, the check runs automatically. |

## WiFi and upstream

| Symptom | Cause | What to do |
|---|---|---|
| **No device reconnected through the new WiFi, so the previous WiFi was restored automatically.** | After the WiFi change, no device reconnected through the new WiFi within 5 minutes. | Change the WiFi again. After saving, connect your phone to the new WiFi and keep the admin page open. |
| **The WiFi password must be 8 to 63 characters.**, **The WiFi name must be 1 to 32 bytes.** | The input is out of range. Each Chinese character takes 3 bytes. | Adjust the input and save. |
| **WiFi settings are temporarily unavailable. Retry later.** | The previous change is still being applied. | Retry later. |
| **The WiFi settings failed to apply. The previous settings were restored.** | The new settings failed to take effect. | Retry, or use a different name and password. |
| **Another device already uses this address. Choose a different address.** | Another device on the network already uses the manual address. | Confirm the address with your ISP or network administrator. |
| **Invalid subnet mask. Example: 255.255.255.0.** | The subnet mask format is wrong. | Enter the subnet mask as in the example. |
| **Local network port eth0 is isolated** | Another router or a modem is connected to the port, for example the modem cable is in a local network port, or the switch is still connected to your previous router. | Move the modem cable to the upstream port. Unplug other routers from the switch, or set them to switch-only mode. Access resumes automatically within about a minute. |
| **PPPoE is unsupported on this device.** | The system of this device has no PPPoE function. | Use **Automatic (DHCP)** or **Manual address**. |
| **Could not connect to "…": Authentication failed. Check the password.** | The password of the upstream WiFi is wrong. | Check the password and connect again. The device keeps its previous upstream connection. |
| **Could not connect to "…": Connected to the network, but no IP address was assigned.** | The upstream network assigned no address, or it is full. | Try again later, or use another network. |
| **Could not connect to "…": Could not connect to the network. The signal may be too weak.**, **This network was not found nearby.** | The network is too far away or switched off. | Move the device closer to the upstream router, click **Scan again** and retry. |
| **This network's security type is not supported** | The network uses 802.1X Enterprise, WEP or WPA1. | Use another network, or switch to the cable. |
| **No radio on this device works in this network's band.** | The network's band (for example 6 GHz) is outside the range of this device's radios. | Use that router's network on another band. |
| The WiFi upstream shows **No remembered network in range** | None of the remembered networks is in range. The device scans once a minute. | Connect to another network nearby, or switch to the cable. |
| The overview shows **This network requires a web login** | Hotel and airport networks require a login on a web page first. | Sign in as described in [This network requires a web login](overview.md#this-network-requires-a-web-login). |
| The overview shows **This network provides only IPv6. The entry node has only an IPv4 address and the network offers no NAT64. Protective block is active.** | The network provides only IPv6 and has no NAT64, so nodes with only an IPv4 address cannot be reached. | Use a node with an IPv6 address, or another network. See [IPv6-only networks](system.md#ipv6-only-networks). |
| **With "Prevent collection by location services" on, _nomap (6 bytes) is added to the end, so the name entered can have at most 26 bytes, about 8 Chinese characters. Shorten the name or turn off this option.** | The name with `_nomap` exceeds 32 bytes. | Shorten the name, or turn off **Prevent collection by location services**. |

## Tunnel program updates

| Symptom | Cause | What to do |
|---|---|---|
| **The current version is the latest.** | No update is available. | No action required. |
| **The system line is unavailable. Checking for and downloading updates require the tunnel.** | Checking and downloading go through the tunnel, and the current line is down. | Retry after internet access is restored. |
| **Download from the release server failed.**, **The download timed out.**, **The download was too slow and has been stopped.** | The download failed. | Retry later. |
| **Signature verification failed. Refused.**, **The downloaded file does not match the signed manifest and was discarded.** | The signature or the content of the file is wrong, and the device refuses to install it. | The device continues to use the current version. Retry later. |
| **The free storage space is smaller than the new version requires.** | The free storage space is smaller than the new version requires. | The device continues to use the current version. |
| **This version requires newer firmware. Update the firmware first.** | The new version requires newer firmware. | Update the firmware first. See [Firmware](system.md#firmware). |
| **The version on the release server has changed. Check for updates again.** | A newer version appeared on the release server after the check. | Click **Check for updates** again. |
| **The new version failed its checks. … has been restored.** | After the switch, the line check of the new version failed. | The device continues to use the previous version. No action required. |

## Firmware upgrades

| Symptom | Cause | What to do |
|---|---|---|
| **The current version is the latest.** | No update is available. | No action required. |
| **The system line is unavailable. Checking for and downloading updates require the tunnel.** | Checking and downloading go through the tunnel, and the current line is down. | Retry after internet access is restored. |
| **Download from the release server failed.**, **The download timed out.**, **The download was too slow and has been stopped.** | The download failed. | Retry later. |
| **Signature verification failed. Refused.**, **The downloaded file does not match the signed manifest and was discarded.** | The signature or the content of the file is wrong, and the device refuses to install it. | The device continues to use the current firmware. Retry later. |
| **The offered version is older than a version already installed on this device. Refused to prevent a downgrade.** | The offered firmware is older than a version installed on this device. | The device continues to use the current firmware. |
| **The firmware is for a different hardware platform. It was rejected.** | The firmware is intended for other hardware. | The device continues to use the current firmware. |
| **The version on the release server has changed. Check for updates again.** | A newer version appeared on the release server after the check. | Click **Check for updates** again. |
| **The device is processing the previous operation. Retry when it completes.** | Another operation is in progress. | Retry when it completes. |
| **The current configuration is not yet fully written to storage. The firmware was not installed. Retry later.** | Settings were just changed and are still being written to storage. | Retry later. |
| **The free memory is smaller than the new firmware requires. The firmware was not installed.** | The memory is insufficient to hold the new firmware. | Restart the device and retry. |
| **The retained data exceeds the free space on the boot partition or on the new system's writable partition. The firmware was not installed.** | The data to retain is too large. | The device continues to use the current firmware. |
| **The firmware files failed the checks (invalid kernel or root file system, or the new system would have too little writable space). They were rejected.**, **Writing the new firmware failed. The current firmware remains in use.** | A pre-write check or the write failed. | The device continues to use the current firmware. Retry later. |
| **The new firmware was written, but this device failed to restart. The installation was cancelled and the current firmware remains in use.** | The device did not restart after the write. | The device continues to use the current firmware. Retry later. |
| **This device started a system other than its default one, so firmware cannot be installed now. Restart this device and retry.** | The other system was selected by hand in the boot menu. | Restart the device and retry. |
| **The firmware upgrade did not complete. This device returned to the previous version.** | After the restart, the new firmware did not start correctly or did not pass its check, and the device returned to the version from before the upgrade. | Your nodes and settings are kept. Install the update again later. |
| **The device is locked. Unlock it first.** | **Lock now** was used during the installation, and the upgrade was cancelled. | Unlock the device and install again. |
| **The protection rules were modified and all outbound traffic is blocked. Check and restore them on Overview.** | The device refuses upgrades while the protection rules are faulty, and cancels an upgrade in progress before the device starts to restart. | Restore on **Overview**, then install again. |
| **An emergency wipe cancelled the firmware upgrade in progress.** | An emergency wipe ran during the installation. | Complete the setup wizard again, then upgrade. |
| The previous WiFi is missing after the upgrade | The device still used the setup network before the upgrade, and uses the setup network of the new firmware afterwards. | Connect to the setup network of the new firmware. |

## Time

| Symptom | Cause | What to do |
|---|---|---|
| **The device clock is already synchronized through the tunnel. Manual setting is unnecessary.** | The device has synchronized through the tunnel since it started, and it uses only the time from the tunnel. | No action required. |
| **The browser time is outside the allowed range. Check the clock of this computer or phone.** | The clock of the device that runs the browser is wrong. | Correct the time on the phone or computer, then retry. |
| **During the last synchronization the time sources returned conflicting results. The device clock is unchanged.** | The results of several time sources differ widely. | Later synchronizations proceed as usual. No action required. |
| **The echo address is invalid. Enter an http:// address without spaces.** | The address has an invalid format. | Enter an address that starts with http:// and remove any spaces. |
| **The echo address is unreachable through the current lines, or its answer is not an IP address.** | The echo service is not running, the port or path is wrong, or the answer is something other than the source IP. | Check the echo service on the server; see [Own server](system.md#own-server). |
| Your own server is set, but the **Time** row shows **Time source: public time servers** | The answer of the echo service contains no time (Date header). | Make the echo service send a Date header (nginx and other common servers send one by default). |

## Other

| Symptom | What to do |
|---|---|
| **The operation failed (…). Protection remains in effect. Retry the operation.** | Retry the operation. Protection remains in effect in the meantime. |
| **Storage access failed on the device. Retry; if the error persists, restart the device.** | Retry. If the error persists, restart the device. |
| **Internal device error. Retry.** | Retry. If the error persists, restart the device. |
