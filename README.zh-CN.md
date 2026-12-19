[English](README.md) · 简体中文

# Lynhold

[![Lynhold：家用隐私路由器，全部流量只经加密隧道发出](docs/img/lynhold-banner.png)](https://lynhold.com)

官网：**[lynhold.com](https://lynhold.com)**（英文）。图是概念渲染图，量产硬件尚未选定（见[硬件](#硬件)）。

**家用隐私路由器。** Lynhold 用网线接在光猫或家里原有的路由器后面，发出自己的 WiFi。连接这个 WiFi 的手机、电脑和电视，全部流量（包括域名解析）只经加密隧道发出，经你选择的服务器到达网站，设备上无需安装任何应用。隧道中断时设备断网，绝不回落到直连。

> **状态：开发中，尚不能使用。** v0.1 尚未发布。软件已在模拟网络和虚拟机里的真固件上测试，尚未在量产硬件上验证，也尚未经过独立安全审计。目前无固件下载。

Lynhold 不提供服务器。你需要导入服务商的订阅，或者添加自己的服务器。

## 工作方式

```
你的设备 ── WiFi ──> Lynhold ──> 光猫 ──> 运营商 ──> 入口服务器 ──> 出口服务器 ──> 网站
                     全部加密                        （第 1 跳）    （第 2 跳）
```

一条线路有 1 到 8 跳。设备为每一跳各加一层加密，以两跳线路为例：

| 谁 | 能看到 | 看不到 |
|---|---|---|
| 光猫 | 一台设备 | 它后面的各台设备 |
| 运营商 | 一条加密连接，以及它的流量大小和时间 | 你访问的网站和内容 |
| 入口服务器 | 你家的公网 IP | 你访问的网站 |
| 出口服务器 | 你访问的网站和未加密的内容 | 你家的公网 IP |
| 网站 | 出口的 IP | 你家的公网 IP |

入口知道你是谁，出口知道你去了哪里。入口和出口最好选用不同的服务商。

### 隧道不通就断网

安全边界在内核的防火墙（nftables 和策略路由），不在隧道程序里：

- 上联口只放行发往当前线路入口服务器的加密流量，以及和光猫之间的 DHCP；其余一律丢弃，包括经原始套接字直接发出的帧。
- 隧道程序崩溃、更新，或者服务器停止响应时，设备进入断网保护，各设备断网，流量不会改走直连。线路恢复后自动重新连接。
- 开机时防火墙未能完整加载，网络就不启动。
- 设备持续核对防火墙；防火墙被改动时，设备阻断全部出站流量。

只有以下情况会有流量在隧道之外发出：

- **首次设置**：经你确认，直连一次，取回第一份订阅。
- **需要网页登录的网络**（酒店、机场）：上联有地址而无法访问互联网时，设备发出两个联网检测请求，内容和手机连上任何网络时自己发的检测请求相同。需要登录时，由你为一台设备打开登录窗口，最长 10 分钟；其余设备保持断网。

### Lynhold 管不到的

- 账号登录、Cookie、浏览器指纹、时区和语言设置。
- 离开这个 WiFi 的设备，例如自动切换到蜂窝数据的手机。
- 能同时观察入口和出口、按时间关联流量的对手。
- 购买服务器时使用的付款身份。

详见用户指南的[隐私与保护范围](docs/guide/zh/privacy.md)。

## v0.1 的功能

**网络**
- 线路 1 到 8 跳；可以保存多条线路，随时切换。
- 群组自动选择延迟最低的节点，或者固定使用一个节点。
- 分流（高级）：指定的域名或 IP 段改走另一条加密线路。不存在直连的选项。
- 给设备指定线路：让一台设备固定使用某条线路，其他设备照常跟随当前线路。这条线路断开时，只有这台设备断网，不会改走其他线路。
- 域名在线路的出口解析。设备里写死的 DNS 服务器、DoH 和 DoT 都留在隧道里。
- 上联：网线（自动获取、手动地址、拨号上网）、附近的 WiFi 网络、需要网页登录的网络、只提供 IPv6 的网络。
- 有线局域网口。口上检测到其他路由器或光猫时，设备隔离这个口。
- 上联口使用随机 MAC 地址，不发送设备名称。WiFi 名称默认带 `_nomap` 后缀。

**导入**
- 订阅链接、分享链接、二维码；Clash / mihomo 的 YAML；sing-box 的 JSON；WireGuard、AmneziaWG、OpenVPN 的配置文件。
- 设备经隧道获取订阅，应用前先显示预览。订阅每天自动更新一次，可按订阅关闭。
- 一切外来内容都由一个独立的、无特权的沙箱进程解析。

**设备安全**
- 配置加密保存。密钥封存在 TPM 2.0 里（自动解锁），或者由密码派生（密码解锁）。
- 紧急清除，以及可选的胁迫密码：输入胁迫密码时设备执行紧急清除，页面显示的提示与密码错误时相同。
- 日志只在内存里，不记录访问的目的地、域名和家里设备的名称。
- 配置的加密备份和恢复。

**更新**
- 设备每天检查更新。更新经过签名（Ed25519），只经隧道下载，并且防止降级。
- 固件更新写入另一个系统分区。新系统未能确认正常启动时，设备回到原来的系统。

**管理页面**
- 手机优先的网页，地址 `https://10.88.1.1/`，提供中文和英文。
- 4 步设置向导；总览显示每一跳的延迟、出口 IP 及其所属国家；设备页；浏览器自检（WebRTC、IPv6、DNS）。

## 支持的协议

VLESS（REALITY、TLS、VLESS 加密或无安全层）、Trojan、VMess（AEAD）、Hysteria2、Hysteria（第 1 版）、TUIC（第 5 版）、AnyTLS、Snell（第 4、5、6 版）、Shadowsocks（2022 和 AEAD，可配 simple-obfs、v2ray-plugin 或 ShadowTLS 第 3 版）、WireGuard、AmneziaWG、OpenVPN、OpenConnect 和 Tailscale。SOCKS5、HTTP 代理和 SSH 只能放在第 2 跳及以后。

- 传输方式：TCP、WebSocket、gRPC、HTTPUpgrade、XHTTP 和 mKCP。VLESS、Trojan、VMess、AnyTLS 的 TLS 节点支持 ECH，例如经 CDN 中转的节点。
- XHTTP、mKCP 和 VLESS 加密由设备上的第二个隧道程序 Xray 承载。
- AmneziaWG（只做第一跳）和单跳的 WireGuard 线路在内核里运行。
- 暂不支持：Tor 和 Tor 网桥、NaiveProxy、MASQUE、Cloudflare WARP。

完整的列表，包括导入细节和每种跳过原因，见[节点、群组和订阅](docs/guide/zh/nodes.md)。

## 硬件

计划中的主平台是 x86-64 小主机，配 WiFi 6 网卡（联发科 MT7915 或 MT7916）和 TPM 2.0，运行 OpenWrt 25.12。量产型号尚未选定。固件目前在 QEMU 里运行，WiFi 使用模拟射频 `mac80211_hwsim`。

实验：可以从源代码构建 GL.iNet Flint 2（GL-MT6000，64 位 ARM）的镜像，还没有在真机上测试过。Flint 2 没有 TPM，每次断电后需要输入管理员密码；接在各个 LAN 口上的设备之间不能互访；这个型号有新固件时，管理界面会提示，需要手动刷写。

## 已知限制

- 客户端 IPv6 和两跳线路的吞吐尚未实测。
- WiFi 只用模拟射频测试过。
- Flint 2 的镜像属于实验性质，尚未在真机上测试。
- Hysteria（第 1 版）做第一跳时，切换线路以后偶尔出现请求无响应，原因尚未查明。
- 群组只有自动选择和固定节点两种用法。按优先级的故障切换和轮换放在之后的版本。
- 之后的版本：每个 WiFi 网络各用一条线路、多个上联主备切换、Tor、更多界面语言。

发布清单（每一轮测试的结果和未完成的事项）见 [docs/v0.1-release.md](docs/v0.1-release.md)。

## 仓库结构

| 路径 | 内容 |
|---|---|
| `privd/` | Rust：`privd`（控制进程：配置事务、防火墙集合、审计、加密存储、更新）、`privparse`（在沙箱里拉取和解析外来内容）、`privd-gen`（测试用的配置生成器）、`privd-release`（生成发布清单并签名） |
| `privweb/` | Rust：管理页面的 HTTPS 网关。以无特权用户运行，只提供固定的视图和修改接口 |
| `web/` | 管理页面（Svelte 5） |
| `guard/` | nftables 防火墙：三层表、网桥表和网卡层表 |
| `firmware/` | OpenWrt 镜像的构建、A/B 分区布局、内核模块、许可声明，以及 `firmware/qemu/` 里的虚拟机测试 |
| `sim/` | 模拟网络（Linux 网络命名空间）：客户端、路由器、运营商和服务器，每项测试都在上联口抓包 |
| `tools/upstream/` | 隧道程序、Go、OpenWrt 和软件包的上游跟踪和漏洞扫描 |
| `site/` | 产品官网（静态网站，由 `site/build.py` 生成） |
| `docs/` | 设计文档、用户指南、测试记录、发布清单、物料清单 |
| `hardware/` | 可 3D 打印的原型外壳 |

设备里的代码和文件名沿用原来的代号 mask，例如 `mask-tunnel`、`/usr/share/mask`。隧道程序 `mask-tunnel` 是 [sing-box](https://github.com/SagerNet/sing-box) 打上补丁后编译的版本，补丁是 `sim/` 里的 `*.patch` 文件。

## 构建和测试

以下命令都在仓库根目录运行。模拟网络和虚拟机测试需要 Linux 和 root 权限。完整的依赖见各目录的说明：[web/README.md](web/README.md)、[sim/README.md](sim/README.md)；固件的构建、依赖和选项见 [BUILDING.md](BUILDING.md)（英文；`firmware/build.sh` 的开头有中文说明）。

管理页面（Node.js 22）。先构建它，`privweb` 编译时会把它打包进去：

```bash
cd web && npm ci && npm run build && npm run check && npm test
```

Rust（版本见 `rust-toolchain.toml`，rustup 第一次用到时自己安装）：

```bash
cargo build --workspace
```

```bash
cargo test --workspace
```

模拟网络：按 [sim/README.md](sim/README.md) 编译隧道程序和测试用的服务端（需要 Go、nftables、tcpdump、dnsmasq、OpenVPN、ocserv，以及装有 pytest、scapy 和 cryptography 的 Python），然后运行：

```bash
sudo python3 -m pytest sim/tests -v
```

固件镜像（OpenWrt Image Builder，输出到 `firmware/out/`；构建可复现，见 [BUILDING.md](BUILDING.md)），以及在 QEMU 里运行它的测试：

```bash
firmware/build.sh
```

```bash
sudo python3 -m pytest firmware/qemu/tests -v
```

## 文档

- [用户指南](docs/guide/README.md)（中文、英文）：安装与首次设置、总览的各种状态、节点、线路、系统设置、故障排查。
- [DESIGN.md](docs/DESIGN.md)：威胁模型、决策记录、防火墙、数据面、控制面、测试清单和路线图。
- [sim-findings.md](docs/sim-findings.md)：每一轮测试的记录，以及发现的问题和改法。
- [v0.1-release.md](docs/v0.1-release.md)：发布清单和已知限制。
- [BUILDING.md](BUILDING.md)（英文）：如何构建固件，以及如何核对官方镜像是用这份源代码编出来的。
- [CONTRIBUTING.md](CONTRIBUTING.md)（英文）：如何报告问题和贡献代码。
- [SECURITY.md](SECURITY.md)（英文，末尾有中文说明）：如何私下报告安全漏洞。

## 许可

Copyright (C) 2026 Lynhold contributors.

本仓库的代码和文档是自由软件：可以按自由软件基金会发布的 GNU 通用公共许可证（GPL）第 3 版或者（由你选择）任何更新的版本再发布和修改（SPDX：`GPL-3.0-or-later`）。不提供任何担保。全文见 [LICENSE](LICENSE)。

下面这些文件沿用其中包含或修改的第三方作品的许可证：

- `sim/*.patch`：对 sing-box、sing-tun 和 sing-box 所用 Tailscale 分支的修改。每个补丁沿用所改代码的许可证。
- `firmware/build.sh` 构建镜像时修改几个 OpenWrt 文件。这些修改沿用所改文件的许可证。固件的许可声明列出了这些文件及其许可证。
- `site/assets/fonts/` 及其在 `site/dist/` 里的副本：字体使用 SIL Open Font License 1.1，许可证全文和字体放在一起。

固件镜像由许多独立的程序组成，每个程序有自己的许可证。每次构建固件都会生成许可声明，位于镜像的 `/usr/share/mask/licenses/THIRD_PARTY_NOTICES.txt`（见 `firmware/licenses/`）；`firmware/source-bundle.sh` 收集一次构建的全部源代码。

许可证不授予 Lynhold 这个名称的使用权（GPL-3.0 第 7 条 (e)）。你分发的修改版固件请换一个名称。只有官方构建用官方发布密钥签名。
