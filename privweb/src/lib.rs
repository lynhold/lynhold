//! privweb：管理界面的网关（DESIGN.md §11.1、§12.2、§12.3）。
//!
//! 非特权进程（uid 1007）：在每个管理网段的网关地址上监听 HTTPS 443（和只做跳转的 80），提供内置页面和
//! /api/。每个 API 路由对应 privd 的一种请求，privweb 从校验过的字段自己拼请求、带上 Cookie 里的会话令牌，
//! 经 unix socket 转给 privd。认证、会话、权限都在 privd 里；privweb 不存任何凭据和状态，被攻破也只能做
//! 没登录时能做的事。

pub mod cert;
pub mod http;
pub mod limits;
pub mod privs;
pub mod routes;
pub mod server;
