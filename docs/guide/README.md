[中文](#用户指南) · [English](#user-guide)

# 用户指南

本设备是一台隐私路由器。它用网线接在光猫或家里原有的路由器后面，发出自己的 WiFi。连接到它的手机和电脑，全部流量（包括域名解析）只经加密隧道发出，经你选择的服务器到达网站。隧道中断时，设备进入断网保护，阻断全部出站流量，线路恢复后自动重新连接；设备联网只经加密隧道，例外只有首次设置时经你同意的一次直连和公共 WiFi 的网页登录，见[隐私与保护范围](zh/privacy.md)。

本指南对应 v0.1。

## 快速上手

1. 用网线连接本设备的上联口和光猫（或原有路由器），接通电源。
2. 用手机连接本设备的设置用 WiFi。名称和密码印在设备底部的铭牌上，也可以扫描铭牌上的二维码加入。<!-- R5：按定型的铭牌核对位置和内容 -->
3. 在浏览器中打开 `https://10.88.1.1/`，确认证书警告。
4. 选择界面语言，设置管理员密码（至少 8 个字符）。
5. 设置新的 WiFi 名称和密码，手机改连新 WiFi。
6. 粘贴订阅链接或分享链接，点击「连接并自检」。页面请求授权时，点击「允许本次直连」。
7. 自检显示「全部通过」后，点击「完成」。
8. 将家中其他手机和电脑连接到新 WiFi。「总览」显示「已保护」即表示正常工作。

每一步的详细说明见[安装与首次设置](zh/setup.md)。

## 目录

| 页面 | 内容 |
|---|---|
| [安装与首次设置](zh/setup.md) | 接线、打开管理页面、设置向导 4 步、上联需要手动设置时 |
| [总览](zh/overview.md) | 每种状态的含义和处理：已保护、断网保护中、已紧急断网等 |
| [节点、群组和订阅](zh/nodes.md) | 导入节点、自动选择和固定节点、订阅的手动和自动更新、Tailscale |
| [线路](zh/lines.md) | 单跳和多跳、切换和编辑线路、分流规则、只有一台自己的服务器时 |
| [系统设置](zh/system.md) | 管理员密码、解锁方式、锁定、上联、WiFi、隧道程序和固件的更新、安全更新自动安装、时间、语言、紧急清除 |
| [故障排查](zh/troubleshooting.md) | 按现象查找原因和处理方法 |
| [隐私与保护范围](zh/privacy.md) | 各方能看到什么、需要你自行处理的事项 |
| [术语表](zh/glossary.md) | 页面和本指南使用的术语 |

# User guide

This device is a privacy router. It connects with a network cable behind the modem or the existing router in your home and broadcasts its own WiFi. For the phones and computers connected to it, all traffic (including domain name resolution) leaves only through an encrypted tunnel and reaches websites through the servers that you choose. When the tunnel is interrupted, the device enters protective block and blocks all outbound traffic. When the line recovers, the device reconnects automatically. The device connects to the internet only through the encrypted tunnel. The only exceptions are a one-time direct connection during first-time setup with your consent, and the web login of public WiFi; see [Privacy and scope of protection](en/privacy.md).

This guide covers v0.1.

## Quick start

1. Use a network cable to connect the upstream port of this device to the modem (or the existing router), and connect the power supply.
2. Connect your phone to the setup network of this device. Its name and password are printed on the label on the bottom of the device; you can also scan the QR code on the label to join.<!-- R5：按定型的铭牌核对位置和内容 -->
3. Open `https://10.88.1.1/` in a browser and accept the certificate warning.
4. Select the language and set the admin password (at least 8 characters).
5. Set a new WiFi name and password, and reconnect your phone to the new WiFi.
6. Paste a subscription link or a share link and click **Connect and run checks**. When the page asks for authorization, click **Allow this connection**.
7. When the self-check shows **All checks passed**, click **Done**.
8. Connect the other phones and computers in your home to the new WiFi. When **Overview** shows **Protected**, the device works correctly.

For details on each step, see [Installation and first-time setup](en/setup.md).

## Contents

| Page | Content |
|---|---|
| [Installation and first-time setup](en/setup.md) | Cabling, opening the admin page, the 4 steps of the setup wizard, when the upstream requires manual settings |
| [Overview](en/overview.md) | The meaning of each state and what to do: protected, protective block, emergency cut-off active and others |
| [Nodes, groups and subscriptions](en/nodes.md) | Importing nodes, automatic selection and pinned nodes, manual and automatic subscription updates, Tailscale |
| [Lines](en/lines.md) | Single hop and multi-hop, switching and editing lines, split routing, when you have only one server of your own |
| [System settings](en/system.md) | Admin password, unlock method, locking, upstream, WiFi, tunnel program and firmware updates, automatic security updates, time, language, emergency wipe |
| [Troubleshooting](en/troubleshooting.md) | Causes and solutions, by symptom |
| [Privacy and scope of protection](en/privacy.md) | What each party can see, and the matters that you need to handle yourself |
| [Glossary](en/glossary.md) | The terms used on the admin page and in this guide |
