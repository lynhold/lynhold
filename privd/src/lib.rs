//! privd 的核心逻辑（DESIGN.md §11）：数据模型、校验、配置生成。
//!
//! 这里只放纯函数，不碰系统：给定数据模型，算出 sing-box 配置和 guard 集合的期望状态。
//! 真正应用到系统（写文件、调 nft、管进程）由 privd 守护进程负责，后续实现。

// 发布的签名和校验（release.rs）在任何系统上都编得出来：发布工具 privd-release 要在产品负责人自己的离线电脑上
// 生成密钥、签发布（privd/release-keys/README.md），那台电脑可能是 macOS。其余的只在 Linux 上（设备、模拟环境）
pub mod release;

/// 只在 Linux 上编的部分：给里面每一项加上 `#[cfg(target_os = "linux")]`
macro_rules! linux_only {
    ($($item:item)*) => { $( #[cfg(target_os = "linux")] $item )* };
}

linux_only! {
    pub mod check;
    pub mod daemon;
    pub mod ech;
    pub mod guard;
    pub mod ipdb;
    pub mod kwg;
    pub mod model;
    pub mod parse;
    pub mod sandbox;
    pub mod singbox;
    pub mod time;
    pub mod tpm;
    pub mod xray;

    pub use model::Model;

    /// 从 /dev/urandom 取随机字节（MAC、ULA 前缀、密钥）。
    pub fn rand_bytes(buf: &mut [u8]) {
        use std::io::Read;
        std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(buf)).expect("读不到 /dev/urandom");
    }

    pub fn load(text: &str) -> Result<Model, String> {
        serde_json::from_str(text).map_err(|e| format!("数据模型格式错误：{e}"))
    }
}
