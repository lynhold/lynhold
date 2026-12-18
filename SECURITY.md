# Security policy

Lynhold is a privacy router. A flaw that lets traffic leave outside the tunnel or exposes what the device stores is the most serious kind of bug in this project. Please report it privately.

## How to report a vulnerability

Use GitHub's private vulnerability reporting: open the **Security** tab of this repository and click **Report a vulnerability**. Only the maintainers can read the report.

Do not open a public issue, pull request or discussion for a vulnerability. If private reporting is unavailable, open an issue that asks for a private channel and contains no details.

Please include:

- the component (privd, privparse, privweb, the web UI, the firewall rules, the firmware image or its build, the update process);
- the commit or firmware version;
- the steps to reproduce it, and what you expected instead;
- what an attacker gains, and from which position (a device on the WiFi, the upstream network, the tunnel server, physical access).

Test only against devices and networks that you own or have permission to test.

## What counts

In scope, for example:

- traffic, DNS queries, IPv6 or WebRTC traffic from clients that reach the upstream network outside the tunnel, also during start-up, line changes, updates or after a crash;
- ways around the admin page sign-in, the session handling or the request checks;
- escapes from the sandbox of the parser that reads subscriptions and share links (privparse);
- weaknesses in the encrypted configuration store, the device-bound key, the duress password or the emergency wipe;
- firmware or tunnel program updates that install without a valid signature, or an older version;
- data in the device logs that the design says the device never logs (destinations, names, subscription addresses, client addresses, keys);
- ways for the tunnel servers or the upstream network to identify the device as a Lynhold router beyond what [DESIGN.md](docs/DESIGN.md) states.

Out of scope:

- the servers and subscriptions that you use with Lynhold;
- bugs in sing-box, Xray, OpenWrt or other upstream projects that Lynhold does not cause. Please report those upstream. If Lynhold's use of them makes a bug worse, tell us as well;
- the limits listed in the README section [What Lynhold does not protect](README.md#what-lynhold-does-not-protect).

## What happens next

This is a small project. We aim to confirm a report within 7 days and to agree with you on a disclosure date. The default is 90 days after the report, or earlier when a fix is released. When the fix is out, we publish a GitHub security advisory and credit you if you want to be credited.

There is no bug bounty.

## Supported versions

Version 0.1 has not been released yet. Until then, fixes go to the `main` branch. After the first release, the latest release receives security fixes.

---

简体中文：请经 GitHub 的私密漏洞报告（本仓库的 **Security** 标签页 → **Report a vulnerability**）报告安全问题，可以用中文写。请勿在公开的 issue 里写漏洞细节。
