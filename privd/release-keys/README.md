# 发布公钥

这个目录里的公钥在构建时编进 privd（`privd/build.rs`），设备只接受由对应私钥签名的引擎发布（DESIGN.md §14.1、D84）和固件发布（§14.2、D96）。引擎和固件用两对不同的密钥：固件能换掉 privd 和 guard，比引擎的权力大，一把泄露不连累另一把。

## 文件

| 文件 | 用途 |
|---|---|
| `release-<名称>.pub` | 引擎发布的正式公钥，一个文件一把，内容是 64 个十六进制字符。可以多把并存，用于更换密钥。 |
| `firmware-<名称>.pub` | 固件发布的正式公钥，格式同上。和引擎的公钥不能是同一把（构建失败）。 |
| `test-ed25519.pub` | 引擎发布的测试公钥，仅在 `test-release-key` 特性打开时编入。对应私钥在 `sim/conf/release/`，已公开。 |
| `test-firmware-ed25519.pub` | 固件发布的测试公钥，同上（私钥 `sim/conf/release/test-firmware-ed25519.pk8`）。 |

目录中没有 `release-*.pub` 时，设备拒绝一切引擎升级（`release_key_missing`）；没有 `firmware-*.pub` 时拒绝一切固件升级（`firmware_key_missing`）。

## 生成正式密钥

正式密钥由产品负责人在自己的电脑上生成，私钥只存放在加密的 U 盘上。生成和签名都在断网时进行。私钥文件本身没有加密，放在电脑的硬盘上（尤其是"桌面""文稿"这类目录）会在联网以后被 iCloud、Time Machine 之类的同步和备份上传，所以私钥从生成起就只在 U 盘上。

发布工具 `privd-release` 能在 macOS 和 Linux 上编译（只编这一个程序：`--bin privd-release`，其余的程序只在 Linux 上）；Windows 用 WSL（Ubuntu）按 Linux 的步骤做。macOS 上的编译只做过不链接的检查（Apple 芯片和 Intel 两种），没有在真的 Mac 上编过。

1. 联网时准备工具（只做一次）：
   - macOS 先安装命令行工具：`xcode-select --install`
   - 按 <https://rustup.rs> 的说明安装 Rust（稳定版）。
   - 取代码并编译：

     ```bash
     cd ~ && git clone https://github.com/lynhold/lynhold.git
     ```

     ```bash
     cd ~/lynhold && cargo build --release -p privd --bin privd-release
     ```

   - 编好的工具在 `~/lynhold/target/release/privd-release`。
2. 准备两个 U 盘，各格式化为加密的卷：macOS 用"磁盘工具"，格式选"APFS（加密）"；Linux 用 LUKS。U 盘的口令和私钥一样重要，记在纸上，和 U 盘分开存放。
3. 断网：关掉 WiFi，拔掉网线。
4. 插上第一个 U 盘，进入 U 盘（macOS 是 `/Volumes/<U 盘名>`，Linux 一般是 `/media/<用户名>/<U 盘名>`）：

   ```bash
   cd /Volumes/<U 盘名>
   ```

5. 在 U 盘上生成两对密钥，第一对给引擎，第二对给固件：

   ```bash
   ~/lynhold/target/release/privd-release keygen release.pk8 | tee release.pub
   ```

   ```bash
   ~/lynhold/target/release/privd-release keygen firmware.pk8 | tee firmware.pub
   ```

   每条命令在屏幕上打印一行 64 个十六进制字符（公钥），同时存进 `.pub` 文件。`.pk8` 是私钥。
6. 把 `release.pk8`、`firmware.pk8`、`release.pub`、`firmware.pub` 复制到第二个 U 盘。在第二个 U 盘上核对备份（打印的公钥要和 `.pub` 文件里的一样）：

   ```bash
   ~/lynhold/target/release/privd-release pubkey release.pk8; cat release.pub
   ```

   ```bash
   ~/lynhold/target/release/privd-release pubkey firmware.pk8; cat firmware.pub
   ```

7. 推出两个 U 盘以后再联网。两个 U 盘分开存放（比如一个在家，一个在别处）。
8. 公钥不是秘密：把两行公钥交给维护者，或者自己保存为本目录下的 `release-<名称>.pub`、`firmware-<名称>.pub` 并提交（名称用中性的，比如 `release-2026a.pub`）。私钥文件不发给任何人，不上传，不复制到电脑上。

私钥禁止进入仓库、CI 和任何联网的机器。

## 发布一个版本

清单在构建机上生成，签名在断网的电脑上做，私钥不离开 U 盘。

1. 在构建机上，对已经通过测试的引擎文件生成清单（序号每次发布加一；可选 `--expires-at <Unix 秒>` 设置清单有效期，防冻结攻击）：

   ```bash
   target/debug/privd-release manifest --version 1.14.5-mask --counter 2 --min-privd 0.1.0 --artifact x86_64=mask-tunnel-1.14.5-mask-x86_64 --artifact aarch64=mask-tunnel-1.14.5-mask-aarch64 > mask-tunnel.json
   ```

2. 把 `mask-tunnel.json` 拷到签名用的电脑上。断网，插上存私钥的 U 盘，签名：

   ```bash
   ~/lynhold/target/release/privd-release sign --key /Volumes/<U 盘名>/release.pk8 mask-tunnel.json > mask-tunnel.json.sig
   ```

3. 推出 U 盘，把 `mask-tunnel.json.sig` 拷回构建机，在任何一台机器上核对签名：

   ```bash
   target/debug/privd-release verify --key-hex "$(cat privd/release-keys/release-<名称>.pub)" mask-tunnel.json mask-tunnel.json.sig
   ```

将 `mask-tunnel.json`、`mask-tunnel.json.sig` 和引擎文件上传到发布地址的同一个目录，两个引擎文件用上面的名称。几个平台共用一个发布地址和一份清单，设备按自己的架构取文件：少写一个架构，那个架构的设备就装不了这个版本。引擎是 `sim/build-singbox.sh` 编出来的 `mask-tunnel`（D95：本项目改过的 sing-box 不用 sing-box 这个名字；`mask-tunnel version` 第一行的版本要和 `--version` 一样，设备安装时核对）。只发布一个架构时也可以写 `--arch <架构> --file <名称> <引擎文件>`（不写 `--arch` 时取构建机的架构，只在 Linux 上）。发布主机须直接提供文件并带 `Content-Length`；跳转到其他主机的下载链接会被设备拒绝。

## 发布一个固件版本

用 `firmware/build.sh` 编好镜像（`FIRMWARE_COUNTER` 每次发布加一，输出目录的 `firmware.env` 里有版本、序号、平台和要发布的两个文件 `FIRMWARE_KERNEL`、`FIRMWARE_ROOTFS`）。升级发布的是内核和根文件系统（发布清单第 2 版，DESIGN.md §14.5），刷机镜像（`…-squashfs-combined*.img.gz`）只给首次刷机用。和引擎一样，清单在构建机上生成，签名在断网的电脑上做：

```bash
target/debug/privd-release manifest --kind firmware --version 25.12.6-mask.2 --counter 2 --platform x86-64-generic --image kernel=openwrt-25.12.6-mask-x86-64-generic-kernel.bin --image rootfs=openwrt-25.12.6-mask-x86-64-generic-rootfs.squashfs > firmware.json
```

```bash
~/lynhold/target/release/privd-release sign --kind firmware --key /Volumes/<U 盘名>/firmware.pk8 firmware.json > firmware.json.sig
```

```bash
target/debug/privd-release verify --kind firmware --key-hex "$(cat privd/release-keys/firmware-<名称>.pub)" firmware.json firmware.json.sig
```

- 不是 x86-64 的平台（D153）各有一份清单，文件名是 `firmware-<平台>.json`（平台、版本、序号、镜像的文件名在 `firmware.env` 里）。没有备用分区的平台（Flint 2）只写刷写镜像一个文件 `--image sysupgrade=<FIRMWARE_SYSUPGRADE>`，设备只提示有新版本，由用户手动刷写：

  ```bash
  target/debug/privd-release manifest --kind firmware --version 25.12.6-mask.2 --counter 2 --platform mediatek-filogic-glinet_gl-mt6000 --image sysupgrade=openwrt-25.12.6-mask-mediatek-filogic-glinet_gl-mt6000-squashfs-sysupgrade.bin > firmware-mediatek-filogic-glinet_gl-mt6000.json
  ```

- 安全更新加 `--security`（界面上标"安全更新"，D97）；`--expires-at <Unix 秒>` 同引擎。
- 将 `firmware.json`、`firmware.json.sig`、内核和根文件系统上传到发布地址（和引擎的发布同一个目录），文件名和清单里的一样。BIOS 和 UEFI 启动的设备下载的是同样两个文件。
- `sign --kind firmware` 只签格式合格的固件清单；用引擎的命令签固件清单（或者反过来）会被拒绝。

## 私钥泄露或丢失

- 泄露：生成新密钥，提交新公钥并删除旧公钥，发布新固件。设备升级固件后停止接受旧私钥的签名。
- 丢失引擎的私钥：现有设备无法再验证新的引擎发布，只能经固件升级取得新引擎和新公钥。
- 丢失固件的私钥：已经售出的设备再也无法升级固件，只能由用户重新刷机。所以两把私钥都存两份（上面第 6 步），并定期用 `pubkey` 核对两个 U 盘还能读出。

## 正式构建

```bash
RELEASE=1 firmware/build.sh
```

正式构建要求存在引擎和固件的正式公钥和 HTTPS 发布地址，并在编入测试公钥或任何测试特性时失败。

发布地址是 `https://dl.lynhold.com/`（D142，正式构建默认用它，`RELEASE_URL` 可以换）。它编进镜像，设备之后只认这个地址，所以用自己域名下的地址：以后换存储服务只改 DNS，地址不变。第一次正式构建以前，用候选的服务按设备的要求（`privd/src/parse/release.rs`）试一遍：

- 用 HTTP/1.1、带 `Accept-Encoding: identity` 请求一个小的 `.json` 和一个几十 MB 的文件，响应都带 `Content-Length`，不是分块传输。
- 不跳转到别的主机（同一主机内最多跳转 3 次）。GitHub 发布页的下载链接会跳转到别的主机，不能用。
- 证书链到 Mozilla 根证书列表里的根（webpki-roots）。
- 设备经隧道下载，出口是 VPN 或机房的地址：服务对这类地址不出人机验证、不限流。
