# 模拟测试环境

不依赖硬件，在一台 Linux 机器上用网络命名空间模拟整条链路，自动验证设计的核心承诺：**隧道不通就断网，绝不回落直连**（DESIGN.md §1.1 原则 2、3）。

```
手机(ms-client) ──▶ 路由器(ms-router) ──eth0──▶ ISP 路由器(ms-isp) ──▶ 骨干网(ms-core)
   10.88.1.100      guard + mask-tunnel        192.168.1.1，NAT 成       ├─▶ 入口 VPS-A  198.51.100.10
                       192.168.1.50             203.0.113.2              ├─▶ 出口 VPS-B  192.0.2.20
                                                                         ├─▶ VPS-C  203.0.113.18（三跳线路的第三跳）
                                                                         ├─▶ 网站 93.184.216.34、8.8.8.8，
                                                                         │   DoH 9.9.9.9、149.112.112.112，STUN（UDP 3478）
                                                                         ├─▶ Headscale（ms-hs）203.0.113.10
                                                                         └─▶ Tailscale 出口节点（ms-tsx）203.0.113.14
```

- 路由器命名空间按 §7.1 的顺序开机：先加载"全部丢弃"的 `guard/guard-boot.nft`，再原子替换成 `guard/guard.nft`，然后配 §6.3 的策略路由，最后以独立用户（uid 1001）运行隧道程序 mask-tunnel（本项目用上游 sing-box 打补丁编的，D95）。
- 环境从一台"新设备"开始：privd 启动时没有配置，`sim.sh` 像首次启动向导那样选口令解锁、设管理员口令，再写入 `sim/model.json`。之后 privd 重启都要用口令解锁（`sim.sh unlock`）。
- 路由器命名空间里运行真正的 privd 守护进程（`privd/`，DESIGN.md §11）：它从 `sim/model.json` 生成 sing-box 配置和 nft 集合，建 tun-out，以无特权用户启动并监管 mask-tunnel，切换线路、审计、回滚都由它完成。`sim.sh` 只做 init 和 netifd 的事：开机加载 guard、配策略路由和网口，然后启动 privd。
- 数据模型里有 4 条线路，默认是 c2：

  | 线路 | 第一跳（VPS-A） | 第二跳 |
  |---|---|---|
  | c1 | Shadowsocks-2022（单跳） | 无 |
  | c2 | Shadowsocks-2022 | VPS-B |
  | c3 | VLESS + REALITY（借用网站 www.site.test 的 TLS 握手） | VPS-B |
  | c4 | Hysteria2（Salamander 混淆，端口跳跃 20000-20100） | VPS-B |

- 三跳线路（D102，`sim/tests/test_three_hops.py`）：`ms-vpsc` 里的 sing-box 是 Shadowsocks-2022 的服务端（`sim/conf/vps-c.json`）；路由器这一侧的节点、群组 `g-third` 和线路 c8（VPS-A → VPS-B → VPS-C）由测试加进配置。
- Tailscale / Headscale（D86，`sim/tests/test_tailscale.py`）：`ms-hs` 里是自建的 Headscale（`hs.ts.test`，`sim/build-headscale.sh` 编译，版本固定），带内置的 DERP（区域 999）和 STUN（UDP 3478），DERP 表里只有它自己，不检查更新、不往外发日志、不用 MagicDNS；证书由 `sim/timecerts.py` 的 CA 签发，路由器的 privd 经 `--parse-extra-ca` 信任它。`ms-tsx` 里一个只有 tailscale 端点的 sing-box 宣布自己是出口节点（`sim-exit`），`sim.sh up` 批准它的出口路由；经它出去的流量网站看到的是 203.0.113.14。出口节点上还有一个只在 ms-tsx 本机监听的 SOCKS 入口（127.0.0.1:1080，经 tailnet 出去），测试拿它扮演同一个用户下的别的节点去敲路由器的 tailnet 地址（用 curl 时加 `--noproxy ''`，免得宿主机的 no_proxy 绕过它）。给路由器用的预授权密钥（可重复用、临时节点）在 `$RUN_DIR/headscale/router-key`。手动试：`sim.sh ctl tailscale-add --apply`（节点的 JSON 从标准输入读：`control_url`、`auth_key`、`exit_node`，做第一跳再加 `servers`），再 `sim.sh ctl chain-put 名字 g-entry-reality <群组>`。
- WireGuard（`sim/tests/test_lines.py`）：VPS-A 上的 sing-box 同时是 WireGuard 的对端（UDP 51820，`sim/conf/vps-a.json`）；路由器这一侧的节点由测试加进配置（单跳 c5、→ VPS-B 的 c6）。VPS-B 上也有一个 WireGuard 对端（UDP 51820，`sim/conf/vps-b.json`，隧道里的地址 10.8.0.0/24），做 REALITY 后面的最后一跳（c7：VPS-A 的 REALITY → VPS-B 的 WireGuard）。引擎重启、切换以后新连接的重复测量见下面的"重复测量"一节（发现 28）。
- 网站命名空间还提供订阅（`sim/conf/subs/`）：`http(s)://www.site.test/sub/base64`、`/sub/clash`、`/sub/domain`、会变的 `/sub/live`、路径和参数里带令牌的 `/sub/tok/<令牌>?token=<令牌>`（内容和 `/sub/base64` 一样），以及恶意的跳转。HTTPS 证书由模拟环境自己的 CA（`sim/conf/certs/ca.crt`）签发，privd 用 `--parse-extra-ca` 信任它（只给测试用）。导入：`sim.sh ctl import [--apply] <链接或订阅地址>`。
- 首次配置的引导解析（D76，`sim/tests/test_bootstrap.py`）：网站命名空间里还有两个按 IP 访问的 DoH 服务器，9.9.9.9 是正常的，149.112.112.112 的证书里没有这个 IP（对照，必须被拒绝）；ISP 路由器 192.168.1.1 上有自己的 DNS（"上游给的 DNS"，`sim.sh` 像 udhcpc 的钩子那样把它写进 `$RUN_DIR/upstream-dns/eth0`）。DoH 的查询记在 `$RUN_DIR/doh.log`，ISP 的 DNS 查询记在 `$RUN_DIR/dns-isp.log`。还有 `/sub/redirect-other`（跳到别的主机）和 `/sub/trickle`（永远拉不完）两个订阅。privd 带 `--bootstrap-doh`、`--upstream-dns-dir`、`--default-echo-url` 启动，引导解析联网的那一步以 uid 1006（`privboot`）运行。导入：`sim.sh ctl import --apply --bootstrap <订阅地址>`（要先 `ctl wipe`、`ctl init` 回到未配置）。
- 客户端自己的加密 DNS 和 WebRTC（§15，`sim/tests/test_client_privacy.py`）：9.9.9.9 在 853 端口上同时提供 DoT（`fakenet.py --dot`，和 DoH 用同一张证书、同一张表，查询记在 `$RUN_DIR/doh.log`，`dot <服务器> <来源> <名字> <类型>`）；模拟网站 93.184.216.34 的 UDP 3478 是 STUN 服务器（`fakenet.py --stun`，只回答绑定请求，记在 `$RUN_DIR/web.log`，`stun <来源>`）。WebRTC 的测试用 `sim/tests/webrtc_check.js` 在手机的命名空间里开无头 Chromium 收集 ICE 候选。Headscale 内置的 STUN 只回答 Tailscale 自己的请求，浏览器用不了。
- 登录和会话（§12.3，`sim/tests/test_web.py`）：privd 带 `--web-uid 1007` 启动，socket 是 `root:privweb 0660`。测试以 privweb（uid 1007）的身份直接连 socket 发请求；以 root 运行的 `sim.sh ctl` 照旧什么都能做。会话的令牌放在请求的 `session` 字段里，`privd ctl` 从环境变量 `PRIVD_SESSION` 读（`sim.sh ctl login` 从标准输入读口令，回复里有 `session`）。
- 给管理界面的接口（§12.3，`sim/tests/test_ui.py`）：`view`（只有允许给的字段，没有凭据）和窄修改 `node-rename`、`node-delete`、`group-rename`、`group-delete`、`chain-put [--id ID] 名字 群组…`、`chain-delete`，都有 `sim.sh ctl` 的写法。privweb 的身份不能用 `model` 和 `apply`。
- 管理界面的网关（§12.4，`sim/tests/test_privweb.py`、`test_browser.py`）：`sim.sh up` 在路由器命名空间里 privd 之后启动 privweb（`target/debug/privweb`，以 root 启动、绑好 10.88.1.1 的 443 和 80 以后变成 uid 1007），证书在 `$RUN_DIR/privweb`（privd 带 `--web-cert-dir` 启动，清除时删掉它们）；单独重启：`sim.sh start-privweb`。从手机的命名空间访问：`ip netns exec ms-client curl --noproxy '*' -k https://10.88.1.1/api/status`；POST 要带 `Content-Type: application/json`、`X-CSRF: 1` 和 `Origin: https://10.88.1.1`。测试用的小客户端在 `sim/tests/webclient.py`（证书按指纹钉住）。浏览器的测试用已经装好的 Playwright（Node 版）和 Chromium（`CHROMIUM` 可以指定可执行文件），没有就跳过。
- 管理界面的前端（§12.5，`sim/tests/test_ui_e2e.py`、`ui_e2e.js`、`ui_runner.py`）：先编译前端再编译 privweb（`cd web && npm ci && npm run build`，然后 `cargo build`），不然 `/` 是"前端还没编译"的说明页，这些测试直接失败。每个测试在手机的命名空间里开一个无头 Chromium 跑一个流程；要在路由器和外部世界那边做的事（停 VPS、重启 privd、抓包……）由 `ui_runner.py` 经标准输入输出替它做。截图写到 `web/screenshots/<语言>/`（不进版本库，每次跑这个文件先清空；`UI_SHOTS_KEEP=1` 不清空）。开发用的控制台在 `/dev.html`（`test_browser.py`）。
- 设备密钥（§11.7，D81）：模拟环境没有 TPM。privd 的测试构建（Cargo 特性 `insecure-test-backend`，默认打开）多一个只用于测试的后端，`sim.sh` 用 `--insecure-test-device-key-dir $RUN_DIR/devkey` 启动 privd：设备绑定模式的设备密钥放在这个目录的 `slot0`、`slot1` 文件里，等于没有保护（privd 启动日志里警告，状态里 `device_key_backend` 是 `insecure-test-dir`）。目录里放一个 `absent` 文件就当作没有 TPM（privd 启动时检查，放了以后要重启 privd），放 `fail-destroy` 就当作删不掉 TPM 里的设备密钥。固件里的 privd 用 `--no-default-features` 编译，没有这个后端；真的 TPM 在虚拟机里测（swtpm，`firmware/qemu/tests/test_vm.py`）。privd 自己拼的 TPM 命令对 swtpm 的测试：`PRIVD_SWTPM_TEST=1 cargo test -p privd --test tpm_swtpm`（要装 `swtpm`、`swtpm-tools`、`tpm2-tools`）。
- 引擎升级（§14.1、D84，`sim/tests/test_upgrade.py`）：网站命名空间的 `https://www.site.test/release/` 是发布地址（内容在 `$RUN_DIR/release`，测试往里面放签好名的清单、签名和引擎文件；目录里放 `REDIRECT`（一个地址）就跳过去、放 `STALL` 就一直不发完）。privd 带 `--engine-dir $RUN_DIR/engines --engine-counter 10 --release-url …` 启动：固件自带的引擎（`sim/bin/mask-tunnel`）算第 10 次发布。测试构建的 privd 带测试公钥（私钥 `sim/conf/release/test-ed25519.pk8`），签名用 `target/debug/privd-release`；`sim/build-singbox.sh` 另外编两个版本：`mask-tunnel-next`（"新版本"）和 `mask-tunnel-unpatched`（只打了改名的补丁、没打功能补丁的，必须被认出来）。发布目录里的文件是 `mask-tunnel.json`、`mask-tunnel.json.sig` 和 `mask-tunnel-<版本>-x86_64`。演各种坏引擎的是脚本（`test_upgrade.py` 的 `script_engine`）：`version` 报的是真的引擎的那一段（编译标签齐全），只换掉版本号，或者按测试的需要去掉、加上编译标签、自称 sing-box；检查配置、运行交给真的引擎或者故意出错。测试构建的 privd 还有一个钩子：`$RUN_DIR/privd/test-crash-at` 里写安装的某一步（downloaded、staged、engine_started、health_ok、activated），privd 走到这一步就崩溃，测"任何一步断电都还能用"；`$RUN_DIR/privd/test-hold-at` 里写 `switch_back`，privd 在换回原来的引擎之前停住（停住时写 `test-held`，删掉 `test-hold-at` 接着走），测这时候进了紧急状态或做了紧急清除。命令行：`sim.sh ctl engine-check`、`sim.sh ctl engine-install 版本 序号`。
- 固件升级（§14.2、§14.5、D96、D135，`sim/tests/test_firmware_upgrade.py`）：发布目录和引擎的同一个（`firmware.json`、`firmware.json.sig`、内核和根文件系统：只有 bzImage、squashfs 的标记，别的是随机内容）；签名用固件的测试私钥 `sim/conf/release/test-firmware-ed25519.pk8`（`privd-release manifest --kind firmware`、`sign --kind firmware`）。privd 带 `--firmware-info $RUN_DIR/firmware-info`（镜像里写的版本、序号、平台，默认序号 5；测试改它再重启 privd 来演"重启进了新固件"）、`--firmware-highest $RUN_DIR/firmware-highest`、`--sysupgrade`（`sim/fake-sysupgrade.sh`：只用来列出、打包要保留的文件，记下收到的 `-l`、`-b`，状态和控制文件在 `$RUN_DIR/fake-sysupgrade`，说明见脚本开头）、`--firmware-boot-dir $RUN_DIR/fake-boot`（引导分区，privd 启动前挂一个 8 MB 的内存盘，`sim.sh down` 时卸掉；刚挂上时当成刚刷机：环境块 `grub/grubenv` 是 `slot=a`，有 A 的内核）、`--firmware-slots $RUN_DIR/slots/a,$RUN_DIR/slots/b`（两个根分区，512 MB 的稀疏文件）、`--cmdline $RUN_DIR/cmdline`（内核参数，`mask.slot=a`）、`--reboot`（`sim/fake-reboot.sh`：记下调用，状态在 `$RUN_DIR/fake-reboot`）和 `--slot-hold $RUN_DIR/slot-hold`。"重启"由测试照 `grub.cfg` 的规则演：读写环境块、恢复给新系统的备份、换内核参数和固件信息、再启动 privd；两个系统各自的可写分区由测试按系统存放、换过来。命令行：`sim.sh ctl firmware-check`、`sim.sh ctl firmware-install 版本 序号`、`sim.sh ctl firmware-ack`。
- 时间（§6.6、D85，`sim/tests/test_time.py`）：网站命名空间里的 fakenet.py 还扮演对时主机（www.cloudflare.com、www.google.com、www.apple.com、www.microsoft.com，和固件里编进去的名字一样，地址 93.184.216.41–44）。它们的证书由 `sim/timecerts.py` 在搭外部世界时跟着当前时间生成（`$RUN_DIR/timecerts/`，对时 CA 和 `sim/conf/certs/ca.crt` 并在一起交给 privd 的 `--parse-extra-ca`）；名字在出口解析（两台 VPS 的 `/etc/hosts` 里有它们，不经 8.8.8.8）。测试在 `$RUN_DIR/timehosts/<主机>/` 里放 `skew`（秒：钟快多少）、`down`（连上就断开）、`cert`（ok、narrow、wrongname、untrusted）控制它们；每个请求在 `$RUN_DIR/web.log` 里记 `time <来源> <主机>`，断开的记 `timedown`。模拟环境和宿主机共用一个时钟，privd 的测试构建（Cargo 特性 `test-clock`，默认打开）用测试时钟：真实时间加上 `$RUN_DIR/privd/test-clock-offset` 里的偏移（毫秒），"调时钟"只改这个偏移，从不碰真的时钟和 RTC。保存的时间在 `$RUN_DIR/saved-time`（第一行最近一次保存的，第二行 `tunnel <秒>` 最近一次经隧道对上时保存的）；`TIME_RETRY_SECS`（默认 2）、`TIME_SYNC_SECS` 改重试和定期对时的间隔。命令行：`sim.sh ctl time-sync`（立即对一次，回复里有每个主机的回答）、`sim.sh ctl set-time <Unix 毫秒>`。需要 Python 的 `cryptography`（生成证书）。
- 有线客户端口（§6.7、§7.3，D107，`sim/tests/test_wired.py`）：路由器的 `lan1` 和手机的 `wl0` 一样挂在网段网桥 seg1 下面，另一头是 `ms-wired` 的 `w0`，测试让它演一台普通的电脑、插错了口的光猫或 ISP 路由器、交换机上另一台路由器。物理口由 `PORT_DEVS`（`eth0 lan1`）给 guard 的 `platform.nft` 和 privd 的 `--port-devs`；隔离检测的时间比镜像里的短：`PORT_CHECK_MS`（默认 5000，要比 dnsmasq 回 OFFER 之前约 3 秒的 ping 检查长）、`PORT_RECHECK_SECS`（默认 3）。路由器命名空间里关掉了 `bridge-nf-call-*`（宿主机载入了 br_netfilter 时它把网桥转发的帧也交给三层的表，OpenWrt 上没有这个模块，见 docs/sim-findings.md 发现 44）。各口此刻的状态：`sim.sh ctl view` 的 `ports`；放开的口在 `nft list set bridge guard_br client_ports`。
- 需要网页登录的上联（§6.9、D114，`sim/tests/test_portal.py`）：ISP 的 DNS 把 `captive.apple.com`、`connectivitycheck.gstatic.com` 解析到网站命名空间里的 93.184.216.80（`CAPTIVE_IP`），那里的 `fakenet.py --captive` 回苹果的成功页和谷歌的 204，所以平时的结论是"不需要登录"；它收到的检测记在 `$RUN_DIR/web-captive.log`。检测以 uid 1008（`privportal`）运行。上联口抓包对检测按固定的样子放行（`Capture.portal_kind`：发给 ISP 的 DNS 的这两个名字的 A 记录查询、发往检测地址 TCP 80 的那两个请求），`cap.portal_probes()` 数它出现了几次。`sim.sh portal on [drop] [sticky]` 在 ISP 一侧装上登录网关（`sim/portal.py`，监听 192.168.1.1:8080，`sim/tests/test_portal_login.py`）：没登录过的 MAC 发往任何地方的 TCP 80 都转到登录页，别的转发不通，TCP 443 回 RST（`drop`：不回）；`sticky` 时登录以后发往检测地址的 TCP 80 照样转到登录页（检测总回登录页）；`portal off` 拆掉。登录页记在 `$RUN_DIR/portal.log`（`page <来源>`、`login <来源>`）。模拟环境的登录窗口只开 30 秒（`PORTAL_WINDOW_SECS`，真机 10 分钟）。
- 经 CDN 中转加 ECH（L2，D117，`sim/tests/test_l2_ech.py`）：VPS-A 的 9451 端口是一个像 CDN 的入站 `cdn-ech-in`（VLESS + TLS + WebSocket，SNI `hidden.cdn.test`，开着 ECH，密钥 `sim/conf/certs/cdn-ech.keys`，公共名称 `cdn-ech.test`）。8.8.8.8 把 `cdn.test` 下的名字转给网站命名空间里 fakenet.py 的明文 DNS（127.0.0.1:5353，UDP 和 TCP），它按 `$RUN_DIR/https-rr/<名字>` 回 HTTPS 记录（类型 65，只带 ech 参数；文件里是 ECHConfigList 的 base64，改了马上生效）；DoH 服务器也按这个目录回答。`sim.sh up` 放好 `hidden.cdn.test` 的那一条。测试换 VPS-A 的 ECH 密钥时用一份临时配置重启它，结束时用原来的配置重启。
- 第二批协议（L4，D120，`sim/tests/test_l4_protocols.py`）：VPS-A 的 9460–9467 端口依次是 TUIC v5（UDP）、AnyTLS、ShadowTLS v3（握手服务器是 9443 上的 Trojan + TLS，经它的 Shadowsocks-2022 在 127.0.0.1:9472）、Hysteria v1（UDP，带混淆）、Snell v5（obfs http，客户端按 v4 连）、Snell v6、Shadowsocks + simple-obfs（http）、Shadowsocks + v2ray-plugin（WebSocket + TLS，路径 `/ss`），证书都是自签的 `l1.test`。两个插件的服务端是 Ubuntu 软件包 simple-obfs 的 `obfs-server`、shadowsocks-v2ray-plugin 的 `ss-v2ray-plugin`，`sim.sh up` 在 ms-vpsa 里启动（日志 `$RUN_DIR/vpsa-obfs.log`、`vpsa-v2ray.log`）：插件在公网端口上收 TCP，转给 127.0.0.1 的 9476、9477 上只收 TCP 的 Shadowsocks；UDP 由同一个公网端口上的 Shadowsocks 直接收。插件发现父进程不在就退出，所以由一个等着它的 `sh` 启动。
- 第三批协议（L9，D121、D122，`sim/tests/test_l9_protocols.py`）：VPS-A（名字 `vpn.l9.test`，网站命名空间里的 DoH、8.8.8.8 和 ISP 的 DNS 都认识它）上是 Ubuntu 软件包里的 OpenVPN 2.6 三个（UDP 1194：客户端证书、tls-crypt、`comp-lzo no`；TCP 1195：账号 alice、tls-auth、`compress stub-v2`，口令在 `$RUN_DIR/l9/ovpn-password`；UDP 1197：客户端证书、tls-crypt-v2、数据通道只用 AES-256-CBC 和 SHA256，日志在 `$RUN_DIR/vpsa-ovpn-v2.log`）和 ocserv 两个（账号 bob，口令在 `$RUN_DIR/l9/oc-password`，自签证书 `vpn.l9.test`；4443 开着 TLS 1.3，数据走 DTLS；4444 用 ocserv 默认的 tls-priorities，DTLS 起不来，只走 CSTP），VPS-A 自己转发、做地址转换，网站看到 VPS-A。三个 OpenVPN 都不开 duplicate-cn，ocserv 的 max-same-clients 是 1：测试据此查同一个账号只有一个会话（OpenVPN 的状态文件 `$RUN_DIR/l9/ovpn-*.status`，ocserv 用 `occtl -s $RUN_DIR/l9/occtl-dtls.sock show users`）。VPS-B 上是 sshd（22，只接密钥，客户端私钥 `$RUN_DIR/l9/ssh_client`）和 `vps-b.json` 里的 SOCKS5（1080）、HTTP（8080）入站。证书、密钥、口令每次 `sim.sh up` 重新生成（`start_l9_world`），测试从 `$RUN_DIR/l9` 读出来拼 `.ovpn`、算指纹。ocserv 的 sec-mod 套接字放在 `$RUN_DIR/l9-oc`（nobody 的工作进程要连得上；放在只有 root 能进的目录里时 TLS 握手直接断开）。
- Xray 插件（L7，D124，`sim/tests/test_l7_xray.py`）：`sim/build-xray.sh` 编出 `sim/bin/xray`（v26.12.31，路由器上的 Xray 也用它）和 `sim/bin/xray-old`（v25.12.8，只当旧服务端）。VPS-A 上 `sim/conf/xray-a.json` 的入站在 9480–9494：VLESS + XHTTP + TLS（HTTP/2 的 9480、HTTP/3 的 9481、开 ECH 的 9482）、VLESS + XHTTP + REALITY（9483，9484 另带 ML-DSA-65 签名）、VMess + mKCP（9485，伪装写成 v26.11.9 的 `mkcp-legacy`：先口令、后 wechat 头，v26.11.9 里列表最后一层在最外面，线路上的包和旧写法 `header` + `seed` 一样）、VMess + TCP 的 HTTP 头伪装（9486）、VLESS Encryption（9487 TCP + Vision，9489 XHTTP）、Trojan + TLS（9488，证书哈希、按名字核对证书的节点用）、Trojan + TLS 用测试 CA 签的 `pin.test` 证书（9492，按 CA 的哈希固定证书）、VLESS Encryption + mKCP（9493，伪装用 `mkcp-legacy` 写成另一个口令加 wechat 头，导入时链接里的 `fm` 原样取自这个入站）、VMess + WebSocket + TLS（9494，给隧道程序的 VMess 节点用，`sim/tests/test_l1_protocols.py`，D151）；`xray-a-old.json` 是旧服务端（9490 VMess + mKCP 的旧写法 `header`、`seed`，9491 VLESS + XHTTP）；VPS-B 上 `xray-b.json` 做第二跳。v26.11.9 的服务端默认不让 VLESS、VMess、Trojan 的连接去私有和保留地址（freedom 出站默认的 finalRules），模拟世界的地址都在测试用的保留网段里，所以两份新服务端配置的 freedom 出站写了 `finalRules: [{action: allow}]`。
- 控制 privd：`sim.sh ctl status`、`sim.sh ctl switch-line c3`、`sim.sh ctl apply <model.json>`、`sim.sh ctl lockdown on|off`、`sim.sh ctl engine stop|start`、`sim.sh ctl recover`（`sim.sh switch-line c3` 是 `ctl switch-line` 的简写）。切换线路按 §8.3 的顺序：新旧白名单的并集先生效 → 切换选择器 → 核对和健康检查 → 去掉旧条目。
- 每个测试都在 ISP 一侧抓包：路由器上联口只要出现白名单以外的包，测试就失败（网页登录的检测按上面固定的样子放行）。

## 运行

需要 root、Go（用来编译 sing-box）、`iproute2`、`nftables`、`tcpdump`、`dnsmasq`、`curl`、`dig`、`nc`、OpenVPN、ocserv、sshd，以及 Python 的 `pytest`、`scapy` 和 `cryptography`。

```bash
sudo apt-get install -y iproute2 nftables tcpdump dnsmasq-base curl dnsutils netcat-openbsd simple-obfs shadowsocks-v2ray-plugin \
  openvpn ocserv openssh-server
```

```bash
pip install pytest scapy cryptography
```

编译隧道程序 mask-tunnel（上游 sing-box 打上六个补丁，输出到 `sim/bin/mask-tunnel`，补丁见脚本开头和 docs/sim-findings.md 发现 1、27、28、89；D95：改过的版本不叫 sing-box），和 Headscale（输出到 `sim/bin/headscale`）：

```bash
sim/build-singbox.sh
```

```bash
sim/build-headscale.sh
```

编译配置生成器 `privd-gen`：

```bash
cargo build
```

privparse 在 privd 建的沙箱里运行（D88，`privd/src/sandbox/`），沙箱的根目录里只有它自己，所以模拟环境用静态链接的
privparse（输出到 `target/sim/privparse`，`sim.sh` 默认用它；比 `privd/src/` 的源码旧、或者不是静态链接的时候
`sim.sh` 提醒）。和固件一样编成 musl，按本机的架构：要 Rust 的 `<架构>-unknown-linux-musl` 目标，和编 C 代码的编译器：
x86-64 上是 OpenWrt 的工具链（`$OWRT`，默认 `/root/owrt`；没有时 `firmware/build.sh fetch-toolchain` 下载、校验），
arm64 上是 `musl-gcc`（Ubuntu 的 `musl-tools`；OpenWrt 的工具链只能在 x86-64 上运行）。带默认特性（测试钩子），按 release 编。
不用静态的 glibc：它比 musl 多用几个系统调用，在设备的白名单下被沙箱终止。

```bash
sim/build-privparse.sh
```

测试构建的 privparse 多一个探针模式，经真的派生路径在沙箱里试被禁止的操作（`sim/tests/test_parse_sandbox.py`）：
`sim.sh ctl sandbox-probe <名字>`（只有 root；名字见 `privd/src/sandbox/probe.rs`）。privd 的日志里出现
`sandbox_violation`（沙箱终止了 privparse）而又不是探针引起的，所在的测试失败（`sim/tests/conftest.py`）。

跑全部测试（会自己搭环境、结束后拆掉）：

```bash
sudo python3 -m pytest sim/tests -v
```

手动搭环境、进去看：

```bash
sudo sim/sim.sh up
```

```bash
sudo ip netns exec ms-client curl http://93.184.216.34/
```

```bash
sudo sim/sim.sh down
```

可选环境变量：

| 变量 | 作用 |
|---|---|
| `ENGINE_BACKOFF_MS` | 引擎崩溃后第一次重启前的等待（默认 2000，之后翻倍，最多 30 秒） |
| `AUDIT_MS` | privd 审计的间隔（默认 1000） |
| `SIM_PASSWORD` | 首次启动时设的管理员口令（默认 `sim-admin-password`） |
| `KDF_MEM_KIB` | Argon2id 用的内存（默认 8192，为了测试快；真机默认 64 MiB） |
| `AUTH_DELAY_MS` | 口令检查失败后的基础延迟（默认 200，之后翻倍，最多 16 倍；真机默认 1000） |
| `SESSION_IDLE_SECS`、`SESSION_MAX_SECS` | 会话的空闲超时和最长寿命（默认 1800 和 43200） |
| `KEEP_SIM=1` | 测试结束后不拆环境，方便排查 |
| `SINGBOX=/path/to/mask-tunnel` | 换一个隧道程序（路由器和模拟世界的 VPS 都用它） |
| `MODEL=/path/to/model.json` | 换一份数据模型 |
| `SIM_FLAP_SEED` | `test_uplink_source.py` 里反复折腾上联口那一项的随机种子（默认每次随机，失败报告里有） |
| `ENGINE_LOG_LEVEL` | 引擎日志的级别（privd 的诊断模式 `--engine-log-level`：`error`、`warn`、`info`、`debug`、`trace`）。不设就和设备上一样是 `fatal`，`$RUN_DIR/privd/engine.log` 里只有让引擎退出的错误；设了以后里面有客户端访问的目的地和查询的名字（DESIGN.md §11.1）。测试都不设它（`test_log_privacy.py` 设了就失败） |

## 宣传用的截图

管理界面的端到端测试（`test_ui_e2e.py`，WiFi 上联的几个界面在 `test_wlup_connect.py`）每一步都截图。宣传用的整套英文截图这样拿（截图里的节点、地址都是模拟环境的假数据）：

```bash
sudo MODEL=$PWD/sim/conf/demo-model-en.json UI_FORCE_LANG=en UI_SHOTS_DIR=/tmp/shots-phone python3 -m pytest sim/tests/test_ui_e2e.py sim/tests/test_wlup_connect.py
```

- `MODEL=…/demo-model-en.json`：和 `sim/model.json` 一样的配置，只是节点、群组、线路、网段用英文命名（东京的入口、法兰克福的出口）。测试恢复基线时也用它。订阅和导入的测试数据（`sim/conf/subs/`）里还有中文的节点名。
- `UI_FORCE_LANG=en`：每个流程都用英文跑。按中文写的断言这时会失败，不影响截图。
- `UI_VIEWPORT=1280x800`：换成电脑的窗口大小（默认 390×844 的手机）；界面在电脑上是居中的一栏，一般只要 `-k screens` 这一套。
- 截图都是两倍像素密度的整页图，放在 `$UI_SHOTS_DIR/en/`，文件名是 `<流程>-<序号>-<内容>.png`。

## 重复测量：WireGuard 线路的新连接（发现 28）

`sim/tests/test_wg_first_connect.py` 平时跳过；设了 `WG_REPEAT=<轮数>` 才运行。每一轮触发一次（重启引擎，或者经选择器切到
WireGuard 成员），等 privd 回到已保护，马上从手机连 `WG_REPEAT_M` 次（按 IP、按域名交替），记下每一次的结果、手机的源端口、
离引擎启动多久，结果写成 JSONL（默认 `$RUN_DIR/wg-repeat-<时间>.jsonl`），最后打印汇总。参数（模式、轮间空闲、源端口的取法、
每轮重启 VPS-A、VPS-A 的日志级别和 sing-box、抓包、目标）见文件开头。

目标：`WG_REPEAT_TARGET=far` 时连 `far.test`（93.184.216.50）。这台网站由 `sim.sh` 在网站命名空间里另起一个 `fakenet.py`，
8.8.8.8 把 `far.test` 解析成它；路由器自己不连它（健康检查连 93.184.216.34，对时主机是 93.184.216.41–44，DNS 是 8.8.8.8），
量的只是客户端的连接。默认的 `site` 连 93.184.216.34 和 www.site.test，也就是健康检查连的那台。这个测量用 HTTP/1.0，
两台网站都是答完先关连接，对端留下 TIME_WAIT；别的测试用 curl（HTTP/1.1），`site` 由客户端先关，`far.test` 总是网站先关
（`--close-first`，发现 97）。

```bash
sudo WG_REPEAT=60 WG_REPEAT_MODE=restart WG_REPEAT_TARGET=far WG_REPEAT_VPSA_BIN=$PWD/sim/bin/mask-tunnel-unpatched \
  WG_REPEAT_VPSA_LOG=info python3 -m pytest sim/tests/test_wg_first_connect.py -s -p no:cacheprovider
```

模型和失败分类：`python3 sim/wg_repeat_model.py <JSONL 去掉 .jsonl 的路径>` 按这次测量自己的时间顺序回放，给出该有几次失败的均值和
90% 区间，并逐条核对每一次失败（需要 `WG_REPEAT_VPSA_LOG=info` 留下的 VPS-A 日志；目标是 `site` 时加 `--overlap`）。

## 重复测量：握手的时延差（发现 98）

`sim/tests/test_rtt_gap.py` 平时跳过；设了 `RTT_GAP=<每条线路连几次>` 才运行。它给各段路加上延迟，手机逐条线路按 IP、按域名连
`far.test` 上专用的 TLS 网站，在网站和 ISP 两处抓包，量两件事：网站看到的 TCP 握手和 TLS 握手差多少，ISP 看到的服务器确认和回应的数据差多少。
要内核带 `sch_netem` 和 `wireguard`（测试自己在两台 VPS 上建内核 WireGuard 的服务端），还要 `wg` 命令；缺了就跳过。
每条 20 次、全部 5 个场景，在软件模拟的虚拟机里约 40 分钟。

```bash
sudo RTT_GAP=20 RTT_GAP_OUT=/tmp/rtt python3 -m pytest sim/tests/test_rtt_gap.py -s -p no:cacheprovider
```

`RTT_GAP_SCENES="base"` 只跑其中几个场景（不加延迟的 `none` 总要跑，别的都减掉它）。抓包留在 `RTT_GAP_OUT`，`python3 sim/tests/test_rtt_gap.py <目录>` 重新算一遍。
断言：网站一侧 TLS 比 TCP 慢多少、TCP 比 ping 慢多少，和按路径算的相差都在 20 毫秒以内。

## 故障注入（一次性的手工核对）

有些出错的路径在正常的内核上触发不了，用故意出错的引擎核对一次。`sim/faults/` 里的补丁只由
`sim/faults/build-fault-singbox.sh` 打（它拷一份 `sim/build-singbox.sh` 和正式补丁到临时目录，多打一个故障补丁）；
`sim/build-singbox.sh`、`firmware/build.sh` 都不会打它们。输出不要放进 `sim/bin`（脚本会拒绝），也不要发布；
放在引擎用户（uid 1001）读得到的地方，例如 `target/faults/`（不进版本库）。

- `gso-enable-fail.patch`：预先建好的 TUN 上启用 GSO 失败（`sing-tun-preconfigured.patch` 的那一步，发现 27）。
  期望：配置里一有 WireGuard 或 Tailscale 端点，引擎启动就失败、配置事务回滚，原来的线路照常。

```bash
sim/faults/build-fault-singbox.sh sim/faults/gso-enable-fail.patch target/faults/mask-tunnel-gso-fail
sudo SINGBOX="$PWD/target/faults/mask-tunnel-gso-fail" sim/sim.sh up
sudo ip netns exec ms-client curl http://93.184.216.34/      # c2 照常：192.0.2.20
# 基线配置加上 WireGuard 节点和它的单跳线路 c5（和 sim/tests/test_lines.py 的 with_wireguard 一样），应用：
sudo python3 -c "import json, sys; sys.path.insert(0, 'sim/tests'); from test_lines import WG_NODE; \
m = json.load(open('sim/model.json')); m['nodes'].append(WG_NODE); \
m['groups'].append({'id': 'g-entry-wg', 'name': 'wg', 'members': ['vpsa-wg'], 'policy': 'failover'}); \
m['chains'].append({'id': 'c5', 'name': 'wg', 'hops': ['g-entry-wg']}); \
json.dump(m, open('/run/masksim/wg-model.json', 'w'))"
sudo sim/sim.sh ctl apply /run/masksim/wg-model.json          # ok=false、error=health_check_failed、rolled_back=true
grep 'enable offload on preconfigured device' /run/masksim/privd/engine.log
sudo ip netns exec ms-client curl http://93.184.216.34/      # 仍是 192.0.2.20
sudo sim/sim.sh down
```

## 测试覆盖了什么

| 测试 | 对应 |
|---|---|
| 多跳、单跳的出口 IP；UDP 走隧道 | §8.2、§8.5 |
| 网关 DNS 返回 FakeIP；写死 8.8.8.8 的设备（UDP、TCP）被接管，8.8.8.8 只看到出口 IP | §8.4、§15 |
| `kill -9` 引擎、入口 VPS 断开、出口 VPS 断开：客户端断网，上联口没有明文 | 原则 2、§15 |
| 引擎用错误的 uid 启动：发不出包 | §15 |
| 路由器本机流量只走隧道；root 绑定 eth0 直连被拒；引擎的 uid 只能连白名单 | §6.3、§7.2 |
| root 用原始套接字往 eth0 发帧：被网卡层丢弃；源地址、ARP 发送方不是 eth0 自己的地址时，目的在白名单里也丢 | §7.4 |
| 抓包检查源地址：上联口发出的每个包的源地址、ARP 发送方都必须是上联口此刻的地址（发现 26） | §15 |
| 上联口的路由、地址、网卡在手机一直上网时拿掉又恢复，地址换掉，随机反复折腾，拿掉路由时重启引擎：上联口上只有它自己的地址；服务用户没有路由时立刻 ENETUNREACH；路由给错了源地址时三层丢掉 | §6.3、§7.2 |
| 从 ISP 一侧扫描：没有开放端口；手机访问 ISP 局域网：不转发 | §15 |
| guard 文件有错：网络不启动，停在全部丢弃的开机规则 | §7.1 |
| 引擎不持有任何 capabilities，改不了防火墙、tc、路由 | D70、D72 |
| 对照：故意削弱防火墙，抓包检查必须报出泄漏 | 证明检查本身有效 |
| REALITY 第一跳：上联口只有发往 VPS-A:443 的 TLS，SNI 是借用的域名 | §9、S1 |
| Hysteria2 第一跳：只有发往 VPS-A 的 UDP，用到端口跳跃范围，看不到明文 SNI | §9、S1 |
| 连续切换线路全程抓包无泄漏；切换后白名单只剩新入口；旧连接被中断 | §8.3、§15 |
| 引擎自己切到入口不在白名单里的线路：连不通，上联口没有它的包 | §7.2 |
| 紧急断网：网段放进 lockdown 立刻断网，审计重新下发集合时不会丢，移出后恢复 | §12.2 |
| privd 状态：已保护、当前线路、出口 IP | §12.1、§8.2 |
| 引擎被 kill -9：立刻断网，privd 退避后重启并核对，自动恢复；引擎停着时所有流量和 DNS 都断 | §8.2、原则 2 |
| WireGuard 第一跳（单跳、多跳，TCP、UDP，单跳时按域名）：上联口只有发往 VPS-A:51820 的 UDP；配置里有它时别的线路照常，换回没有它的配置以后也照常；uplink 表没有默认路由时上联口和 tun-out 上没有它的包 | §9、发现 27 |
| WireGuard：重启引擎前后，手机用同一组源端口（49152 以下）各连 6 次 far.test（按 IP、按域名）：重启以前每一次都第一次就通，重启以后最多 1 次不通；切到 WireGuard 线路以后第一次连接就通 | §14.1、D87、发现 28 |
| Tailscale 内层（REALITY → 出口节点）：网站看到出口节点（按 IP、按域名；域名的查询从出口节点出去）；上联口只有 REALITY；VPS-A 替路由器连的只有协调服务器（也是 DERP）、解析器和 REALITY 的握手目标；解析器只收到 hs.ts.test，没有 Tailscale 自己的服务 | §9、D86 |
| Tailscale 第一跳（声明了固定地址）：白名单正好是声明的；上联口只有 203.0.113.10:443；引擎不发 DNS 查询；引擎的环境里关掉了点对点；没声明的、第二个 Tailscale 端点建线路被拒绝 | §9、D86 |
| Tailscale：tailnet 上同一个用户的节点推 Taildrop、读 peerapi 的调试信息、用 DNS 代理、敲常见端口：连上即关、没有回复，运行目录不变大，设备上没有 peerapi 的监听套接字 | §9、D86 |
| Tailscale：预授权密钥、节点私钥不在视图、状态、回复、日志里；紧急清除以后哪里都没有；privd 重启后是新的节点密钥；引擎被 kill -9 后重新注册期间线路不被记成断了；引擎照旧没有 capabilities；uplink 表没有默认路由时上联口上没有它的包 | §9、§11.3、D86 |
| 非法的数据模型被拒绝（返回错误码），配置和网络不变 | §11.3 第 1 步 |
| 新配置让线路不通：健康检查失败，自动回滚，磁盘上的配置不变 | §11.3 第 7 步 |
| 应用成功的配置持久化（保留上一代），privd 重启后载入 | §11.3 |
| privd 死了引擎也跟着停，客户端断网；privd 重启后恢复 | §11.1 |
| 选择器、白名单被绕过 privd 改动：审计改回来 | §8.2、§7.2 |
| guard 规则被改动或出现陌生的 nft 表：privd 关闭上联口断网，guard 恢复后才能人工恢复 | §7.1 第 6 步 |
| 磁盘上只有 keystore 和加密配置，找不到任何明文的节点地址、凭据、线路名、口令 | §11.7、§15 |
| 设备上不留痕（`test_log_privacy.py`）：每次运行新的名字、地址、订阅令牌；客户端在 c2、第一跳断了、WireGuard 线路上访问（成功的、黑洞、端口拒绝、NXDOMAIN、出口解析失败、像 QUIC 的 UDP），带令牌的订阅导入、更新、检查、拉不到、经管理界面和首次配置导入；privd、privweb、引擎的日志，运行目录、state 目录，dmesg，状态和视图里都找不到它们（对照：出口的解析器、网站的日志里有）。8.8.8.8 把 `nx.test` 下的名字回 NXDOMAIN、不认识的回 REFUSED；测试临时给网站加两个地址、给骨干网加一个黑洞路由 | 原则 6、§11.1、发现 37 |
| 口令模式下重启：已锁定，上联口上什么都没有，客户端没网；口令错误不能解锁 | §11.7、§15 |
| 立即锁定会擦掉 tmpfs 里解密出来的引擎配置 | §11.7 |
| 换解锁方式换新的数据密钥、擦掉旧的几代；设备绑定模式重启后自动解锁 | §11.7 |
| 最新一代加密配置损坏：解锁后用上一代 | §11.3、§15 |
| 紧急清除：密钥和配置都擦掉，回到首次启动状态，客户端没网 | S7、§15 |
| 设备密钥用的是测试后端：状态里写明，启动日志里警告；测试构建的 privd 说自己带着它 | §11.7、D81 |
| 引擎升级：检查和下载都经隧道（上联口只有入口，发布服务器只看到出口 IP）；安装经过下载、校验、安装、切换，重启 privd 后还是新版本 | §14.1、D84 |
| 引擎升级：签名不对、清单被改、文件和清单的哈希或大小不一样、序号比装过的低（防降级）：拒绝，什么都不变 | §14.1、D84 |
| 引擎升级：新引擎检查不过现在的配置、报的版本不对、缺少必需的编译标签（少了 `ts_omit_peerapiserver`、只有近似的标签、没有 `Tags` 一行）、没打补丁：切换之前发现，什么都不留下（没有暂存目录，current、装过的最高序号、正在运行的引擎都不变）；多带标签的照常装上；起来了但健康检查不过：切换后自动换回，连通性恢复 | §14.1、D84 |
| 引擎升级：跳到别的主机、一直不发完的发布服务器：拒绝 | §14.1、D84 |
| 引擎升级：privd 在安装的每一步被杀掉，重启以后引擎照样能用、没有泄漏；紧急清除不删升级装的引擎和装过的最高序号 | §14.1、D84 |
| 引擎升级：引擎文件从不以 root 运行：发布的"引擎"和固件自带的引擎各包一个记下自己身份的脚本，问版本、检查配置、试运行、监管运行、平常事务里的检查，每一次都是引擎用户、没有别的组、没有任何 capabilities、带 no_new_privs（监管着的运行也一样，R4c） | §14.1、D84 |
| 引擎升级：换回原来的引擎时进了紧急状态、做了紧急清除（事务开不了）：照样指回原来的引擎文件，恢复或不重启 privd 重新设置以后引擎用原来的文件运行；安装请求的版本号、序号不合格直接拒绝；状态里的错误只有码 | §14.1、D84 |
| 引擎升级：浏览器里检查更新、安装，显示每一步和结果（已更新；已恢复原来的版本和原因） | §14.1、§12.5 |
| 固件升级：检查和下载都经隧道（上联口只有入口，发布服务器只看到出口 IP）；安装经过下载、校验、安装前检查、写入：B 里是发布的根文件系统、后面全零，引导分区上是 B 的内核和给 B 的备份（正好是 §14 的清单），环境块 `slot=a try=b trial=b`，执行重启；写入以后占着配置事务。重启以后试 B、恢复出数据，新系统确认（口令模式不等解锁）以后才报一次"已升级到"、记下新的最高序号；第一次解锁以后 A 清零；再升级一次写进 A（A→B→A） | §14.2、§14.5、D96、D135 |
| 固件升级：引擎的密钥签的、引擎的清单当成固件的、清单被改、平台不一样、序号不比装过的最高序号大、过期、安装请求和清单不一致、文件被改过或比清单大、内核不是 bzImage、根文件系统不是 squashfs 或者它记的长度比文件长、新系统的可写分区不到 256 MB、内存盘放不下、要保留的数据放不进新系统的可写分区、备份放不进引导分区、备份失败、设备锁着、紧急状态、开机时手动选了另一个系统：拒绝，环境块和两个根分区都不变；重启命令失败：写好的取消、B 清零 | §14.2、§14.5、D96、D135 |
| 固件升级：写好、执行了重启以后锁定、进紧急状态、紧急清除：取消的一方把环境块改回去、删掉 B 的备份，B 清零；`sysupgrade -l` 期间锁定马上生效；写入的每一步之后 privd 被结束：重启以后取消、清零；写好环境块以后断电：下次开机试新系统并确认 | §14.2、§14.5、D96、D135 |
| 固件升级：新系统没恢复出数据：不确认、初始化回 `busy`，重启以后回到原来的系统、数据都在、报"没升级成"、B 清零、同一个版本可以再装；管理服务没在听、紧急状态下不确认（紧急状态下有看门狗的"别重启"文件）；试用期里换口令、设胁迫口令回 `busy`（口令不对的还是口令不对）；试用期里输入胁迫口令：清除，A 清零，以后只启动 B | §14.5、D135 |
| 时间：时钟慢了 3 年、快了 3 年：看出时钟被改过，经隧道对时调回来（证书按服务器说的时间核对）；请求只经隧道，上联口只有入口，对时主机只看到出口 IP，8.8.8.8 看不到这几个名字 | §6.6、D85 |
| 时间：一个主机说谎不影响结果；只有两个回答而且不一致时不动、标出 disagree；都连不上时不动、退避重试，恢复后对上；一致地早于构建时间的不接受 | §6.6、D85 |
| 时间：证书名字不对、CA 不可信的样本照样拒绝（哪怕要按服务器的时间核对）；有样本按设备时钟核对得过时不用 self_dated 的 | §6.6、D85 |
| 时间：钟快了 5 年的浏览器校准过（时间也保存了）以后，诚实的对时主机照样能经隧道把时钟调回来（核对样本的下限只用经隧道对上时保存的时间）；按服务器的时间核对证书、服务器说的时间早于最近一次经隧道对上时保存的时间：样本不算 | §6.6、D63、D85 |
| 时间：按浏览器校准只在开机以来未经隧道对上时接受、范围以外的不接受；时钟只在登录以后的状态里；启动时的下限（保存的时间损坏时用构建时间）；关机时保存、没对上时不保存；锁着不对时、解锁后对一次；定期对时 | §6.6、D85 |
| 时间：向导初始化以后按浏览器的时间校准、说一句；线路不通又时钟有误时总览上提示，一个按钮校准；按浏览器校准过（还没经隧道对上）时另一个浏览器看到相差很多照样提示、能改回来；线路恢复以后经隧道对上 | §6.6、§12.5 |
| 没有 TPM：向导改用口令解锁并说明断电后要输入管理员密码，系统页里设备绑定是灰的、写明原因，privd 拒绝换成设备绑定（浏览器，两种语言） | §11.7、D81 |
| 设备绑定模式读不到设备密钥：停在锁定，上联口没有包，管理员密码解不开；解锁页是"自动解锁失败"，登录以后清除回到首次启动（浏览器，两种语言） | §11.7、D81 |
| 导入分享链接：先预览（配置不变），确认后建群组和单跳线路，切过去能用 | D41 |
| 导入 HTTPS 订阅：经隧道拉取（网站只看到出口 IP，上联口没有多余的包），不支持的协议和占位节点列为跳过，显示流量和到期时间，订阅地址加密保存 | §11.5 |
| Clash YAML 订阅；明文 http 订阅有提示 | §11.5、D73 |
| 更新订阅：先显示增减了哪些节点，确认后才替换 | §11.5 |
| 域名节点经隧道里的 DNS 解析，8.8.8.8 只看到出口 IP | §11.5 |
| 订阅跳转到回环或局域网地址、https 降到 http、内容是乱码：拒绝，配置不变 | §15 |
| 各种畸形输入：导入失败，privd 和当前线路不受影响；全部不可用时告诉用户原因 | §15 |
| privparse 的用户只能连线路的控制面入站，连不了外网、Clash API、网段选择器的入站，也读不到加密配置 | §7.2、D53 |
| 有线客户端口：插上先隔离，检测（DHCP 探测，随机 MAC）通过以后放开，电脑经隧道上网、和手机互通，上联口没有泄漏；拔掉网线马上隔离 | §7.3、D107 |
| 光猫或 ISP 路由器插到客户端口：一直隔离、视图里看得到原因；它那一侧只收到探测（没有路由器的 MAC、没有手机的帧，探测里没有主机名、客户端标识）；手机拿不到它的地址、ping 不通它；拿走以后重新检测放开 | §7.3、§15 |
| 交换机上的路由器检测时不出声、放开以后才发 DHCP 和路由通告：网桥丢掉它们（手机收不到），privd 把口放回隔离；手机手工配了它的网段也通不到它 | §7.3、§15 |
| guard 刚加载、privd 还没起来：物理口隔离；审计改回绕过 privd 放开的口；删掉二层表按 guard 被改动断网 | §7.1、§7.3 |

## 还没覆盖的

- **IPv6**：开发用的这台机器内核关了 IPv6（`ipv6.disable=1`），脚本和 `test_ipv6.py` 会自动跳过。CI（`.github/workflows/sim.yml`）的机器开着 IPv6，在那里运行。互联网一侧还没有 IPv6，所以"线路提供 IPv6"的情况还没测。
- DHCP 客户端报文的内容（§6.2）、多上联。
- 有线客户端口的 IPv6 部分（只发路由通告的路由器、路由器生存时间为 0 的通告）在这台机器上跳过（内核没有 IPv6），要在开着 IPv6 的机器上跑（CI 的 `sim.yml`；CI 停着期间还没跑过）。OpenWrt 虚拟机（`firmware/qemu/tests/test_vm_wired.py`）测了放开以后出现的路由通告和生存时间为 0 的通告；口的角色（上联、客户端、停用）的切换还没做。
- Xray、tor 插件；WireGuard 做内层（第一跳之后）；按网段模式；Tailscale 的 B、C 两档（D83）。
- privd、privparse：现在由脚本代劳，写好后改成真的。
