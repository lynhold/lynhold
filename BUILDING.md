# Building the firmware

This page explains how to build the Lynhold firmware image from source and how to check that an official image was built from the published source code. The build options are also described (in Chinese) at the top of `firmware/build.sh`. How to build and test the other parts is in the [README](README.md#building-and-testing).

## What the build produces

`firmware/build.sh` writes these files to `firmware/out/` (`firmware/out-release/` for an official build):

| File | Use |
| --- | --- |
| `…-squashfs-combined.img.gz` | Flashing image for computers that start with BIOS |
| `…-squashfs-combined-efi.img.gz` | Flashing image for computers that start with UEFI |
| `…-kernel.bin`, `…-rootfs.squashfs` | The two files of a firmware upgrade |
| `sha256sums` | Checksums of the four files above |
| `THIRD_PARTY_NOTICES.txt` | License notices; the same file is in the image |
| `source-info/` | Versions and checksums of everything that went into the image, and the build options (`build.txt`) |
| `….bom.cdx.json`, `….manifest` | Package list (CycloneDX and OpenWrt formats) |
| `setup-wifi.txt` | Name and password of the setup WiFi (readable only by root) |
| `firmware.env`, `profiles.json`, `build.log` | Data for the release tools, and the build log |

### Other platforms

`PLATFORM=<name>` selects a file in `firmware/platforms/`. The default is `x86-64-generic`, which the rest of this page describes.

| Platform | Device | State |
| --- | --- | --- |
| `x86-64-generic` | Mini PCs and other x86-64 computers | Main platform |
| `mediatek-filogic-glinet_gl-mt6000` | GL.iNet Flint 2 (GL-MT6000) | Experimental: not tested on the device yet |
| `armsr-armv8-generic` | 64-bit ARM virtual machines | For testing only, no official builds |

The output goes to `firmware/out-<name>/`. The ARM platforms are also built on x86-64 Linux, and need two more things: the `qemu-user-static` package (the build runs the finished ARM programs to check them), and the `aarch64-unknown-linux-musl` target of Rust. They have no second system partition, so they have no files for a firmware upgrade, no GRUB and no `firmware.env`.

## Requirements

- Linux on x86-64. The builds are tested on Ubuntu 24.04. GRUB comes from Ubuntu 24.04 and its `grub-mkimage` needs glibc 2.39 or later.
- About 10 GB of free disk space: OpenWrt Image Builder, SDK and toolchain (about 5 GB in `$OWRT`, default `/root/owrt`), the Go module and build caches, and the Rust build directory.
- Packages: `git curl zstd gawk file rsync unzip python3 dpkg`, and the build dependencies of the OpenWrt SDK (`build-essential` and the packages listed on the OpenWrt page "Build system setup").
- Rust 1.97.0 with the `x86_64-unknown-linux-musl` target. `rust-toolchain.toml` selects this version, and rustup installs it on first use. To install it in advance:

  ```bash
  rustup toolchain install 1.97.0 --target x86_64-unknown-linux-musl
  ```

- Go 1.21 or later. The build downloads and uses Go 1.27.5 for the tunnel programs.
- Node.js 22, for the admin page.
- Network access to `downloads.openwrt.org`, `cdn.kernel.org` or `sources.openwrt.org`, `github.com`, `snapshot.ubuntu.com` (or `archive.ubuntu.com` when it is down), `proxy.golang.org`, `sum.golang.org`, `index.crates.io`, `static.crates.io` and `registry.npmjs.org`. The build checks every download against a SHA-256 checksum from OpenWrt, Ubuntu, the Go checksum database or a lock file.

## Build

```bash
git clone https://github.com/lynhold/lynhold.git
```

```bash
cd lynhold && firmware/build.sh
```

The first build also builds the tunnel programs and the AmneziaWG kernel module, and takes longer. Later builds reuse them and take about five minutes.

When no setup WiFi is given, the build makes a random name and password and writes them to `setup-wifi.txt`. To choose them:

```bash
SETUP_WIFI_SSID=MySetup SETUP_WIFI_PASSWORD=choose-a-password firmware/build.sh
```

Other options:

| Variable | Meaning |
| --- | --- |
| `OUT_DIR` | Output directory |
| `OWRT` | Directory for the OpenWrt downloads (default `/root/owrt`) |
| `FIRMWARE_COUNTER`, `FIRMWARE_VERSION` | Release number and version of the firmware. A device installs only a higher release number. |
| `ENGINE_COUNTER` | Release number of the tunnel program in the image |
| `TEST_RELEASE_KEY=1` | Adds the public test key for updates (for the virtual machine tests only) |
| `RELEASE=1`, `RELEASE_URL` | Official build: needs the official public keys in `privd/release-keys/`. The update address `RELEASE_URL` is `https://dl.lynhold.com/` unless you give another one |

## Reproducible builds

The same commit built with the same options and the same tools gives byte-identical flashing images, kernel and root file system:

- All time stamps use the time of the commit (`SOURCE_DATE_EPOCH`).
- The Rust programs are built with `--remap-path-prefix`, so the paths of the build computer are replaced by `/src` and `/cargo`. The Go programs are built with `-trimpath`.
- The versions of OpenWrt, the kernel, GRUB, Go and every Go, Rust and npm package are fixed in the repository and checked by SHA-256.
- The package list (`…-bom.cdx.json`) has the time of the commit, and its serial number is derived from its content.

Files that differ between builds: `build.log`, and `setup-wifi.txt` when the setup WiFi is random. Image Builder signs its package index with a key it makes in each new `$OWRT` directory. This key is not in the image.

How this was tested: one commit was built twice on one Ubuntu 24.04 computer, both times as root. The second build used a new clone in another directory, a new `$OWRT` directory (a new Image Builder and toolchain, and the kernel modules built again from source), its own `CARGO_HOME` and `GOCACHE`, umask 002, another time zone and another locale. The flashing images, kernel, root file system, package lists, license notices and `source-info/` were identical. The two builds ran a few minutes apart; the kernel modules were rebuilt from source a day after the first build of them and were identical too.

Not tested yet: builds on other Linux distributions, as a user other than root, or on a freshly installed system (the package list under Requirements comes from the build scripts, not from a clean installation), and an official build (`RELEASE=1`), because the server behind the update address `https://dl.lynhold.com/` is not set up yet.

### Check an official build

Each official release on the [releases page](https://github.com/lynhold/lynhold/releases) has the flashing images, `sha256sums` and the source code archive `lynhold-source-<commit>.tar`. The file `build-info/build.txt` in the source code archive lists everything you need to build the same image.

1. Read `build.txt`. You need these lines: `repo_commit`, `rust_version`, `node_version`, `firmware_version`, `firmware_counter`, `engine_counter`, `release_url`, `setup_wifi_ssid` and `setup_wifi_password`. Official builds have `release=yes` and `setup_wifi_public=yes`.
2. Get the source code at that commit with git. The build takes its time stamps from the commit, so it needs the git history (the copy in `project/` of the archive has none):

   ```bash
   git clone https://github.com/lynhold/lynhold.git && cd lynhold && git checkout <repo_commit>
   ```

3. Install Rust `<rust_version>` with the musl target (see Requirements) and Node.js `<node_version>`.
4. Build with the values from `build.txt`:

   ```bash
   RUSTUP_TOOLCHAIN=<rust_version> RELEASE=1 RELEASE_URL=<release_url> FIRMWARE_VERSION=<firmware_version> FIRMWARE_COUNTER=<firmware_counter> ENGINE_COUNTER=<engine_counter> SETUP_WIFI_PUBLIC=1 SETUP_WIFI_SSID=<setup_wifi_ssid> SETUP_WIFI_PASSWORD=<setup_wifi_password> firmware/build.sh
   ```

5. Compare your files with the checksums of the release:

   ```bash
   cd firmware/out-release && sha256sum -c /path/to/release/sha256sums
   ```

   Every line must say `OK`. Your `source-info/build.txt` must also be the same as `build-info/build.txt` in the source code archive.

If a file is different, please open an issue with both `build.txt` files and the output of `diffoscope` on the two files, if you have it.
