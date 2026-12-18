# Glossary

This guide and the admin page use the same set of terms. Each concept has only one term.

## Basic terms

| Term | Meaning |
|---|---|
| Line | An encrypted path that traffic follows after it leaves this device: this device → entry → intermediate hops → exit. A line consists of one or more groups; each hop selects one group. |
| Node | A proxy server. It corresponds to one share link or one entry in a subscription. |
| Group | A set of nodes. Each hop of a line selects one group. |
| Subscription | A subscription link and the node list retrieved from it. |
| Upstream | The connection from this device to the internet: the upstream port with a cable to the modem or upstream router (**Automatic (DHCP)**, **Manual address**, **PPPoE**), or a WiFi network nearby. |
| Protective block | The state in which the device blocks all outbound traffic automatically, for example when the current line fails or the tunnel program has a problem. |
| Emergency cut-off | A state that you turn on manually and that blocks all outbound traffic. |
| Emergency wipe | Destroys the encryption keys and deletes the configuration. The device returns to the first-start state. |
| Duress password | A second password. If someone enters it where the admin password is asked for, the device runs an emergency wipe at once, and the page shows the same message as for a wrong password. |
| Pinned node | The group always uses one particular node of the group. |
| Automatic selection | The group automatically uses the node with the lowest latency. |
| Rollback | When new settings fail their checks, the device restores the previous settings. |

## Other terms in this guide

| Term | Meaning |
|---|---|
| Entry | The first hop of a line. The entry server sees the public IP of your home. |
| Exit | The last hop of a line. Websites see the IP of the exit, which Overview shows as **Exit IP (visible to websites)**. |
| Single hop, multi-hop | A line with only one hop is single-hop; its entry is also its exit. A line with two or more hops is multi-hop. |
| System line | The line that the device uses for its own connections: subscription updates, time synchronization and tunnel program updates. In the current version, this is the line in use. The page calls it **the line used by the device itself (subscription updates and similar)**. |
| Tunnel program | The program that establishes the encrypted tunnel. |
| Xray | A second tunnel program on the device. It carries XHTTP, mKCP, VLESS encryption and similar nodes. When the settings contain such nodes, Xray starts and stops together with the tunnel program. See [Nodes carried by Xray](nodes.md#nodes-carried-by-xray). |
| Setup network | The WiFi that the device broadcasts at its first start, used to complete the setup wizard. After an emergency wipe, the device broadcasts the setup network again. |
| Upstream port, local network port | The upstream port connects to the modem or upstream router. A local network port is any port other than the upstream port; it connects your own computers or switches. When another router or a modem is detected on a local network port, the device isolates the port; see [Ports](system.md#ports). |
| First connection | When you import a subscription link or a node with a domain name in the setup wizard, the device connects to the internet once directly, outside the encrypted tunnel, with your consent. The page calls it "one direct connection". |
| Automatic unlock, password unlock | The two unlock methods after a power loss and restart. See [System settings](system.md#unlock-after-power-loss). |
