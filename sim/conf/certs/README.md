# 测试证书

只用于模拟环境（`sim/`）的自签名证书和私钥，以及 `conf/*.json`、`model.json` 里的密码、REALITY 密钥。都是公开的测试数据，不要用在任何真实设备或服务器上。

`ca.crt` 里有两张 CA：`mask sim CA`（签 `www.site.test`）和 `mask sim DoH CA`（签引导解析用的两个 DoH 服务器，D76）。
`doh.crt` 的 IP SAN 是 9.9.9.9；`doh-nosan.crt` 给 149.112.112.112 用，CN 是这个 IP，但 SAN 里只有一个域名、没有这个 IP，
按 IP 校验证书时必须失败（对照）。两张 CA 的私钥都没有保留。

`hy2.test.crt`、`l1.test.crt` 是自签的（CA 位为真），节点用 `certificate` 固定它们：前者给 VPS-A 上的 Hysteria2，
后者给 VPS-A、VPS-B 上的 Trojan、VMess、VLESS 入站（L1，D116），有效期 2026-01-01 到 2036-01-01。

`cdn.test.crt` 是自签的（CA 位为真），同时写 `hidden.cdn.test` 和 `cdn-ech.test`：给 VPS-A 上像 CDN 的入站 `cdn-ech-in`
（L2，D117），节点固定它；ECH 被拒绝时外层握手按公共名称 `cdn-ech.test` 校验。`cdn-ech.keys` 是这个入站的 ECH 密钥，
`cdn-ech.configs` 是对应的配置（ECHConfigList，`mask-tunnel generate ech-keypair cdn-ech.test` 生成），`sim.sh` 把它放进
8.8.8.8 给 `hidden.cdn.test` 的 HTTPS 记录。有效期 2026-01-01 到 2036-01-01。

`pin.test.crt` 是两张证书：`pin.test`（服务器证书）和签发它的 `mask sim pin CA`，给 VPS-A 上 Xray 的 `trojan-pin-ca-in`
（9492，L7，D124）。节点按这张 CA 的哈希固定证书（`pcs`），测试核对按 CA 固定时 Xray 仍然核对服务器名（GO-2026-6651）。CA 的私钥
没有保留。有效期 2026-01-01 到 2036-01-01。
