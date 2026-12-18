# 管理界面的前端

Svelte 5 + Vite + TypeScript（DESIGN.md §12.5）。编译出来的文件由 privweb 在编译时编进程序（`privweb/build.rs`），
设备上不需要 Node，也不从文件系统读页面。

## 编译

要 Node.js 22（`package.json` 的 `engines`；CI 和 `firmware/build.sh` 都只认 22 这一个大版本）。

```sh
cd web
npm ci            # 按 package-lock.json 装，版本都是写死的
npm run build     # 输出到 web/dist（不进版本库）
cd .. && cargo build
```

先编前端、再编 privweb：privweb 编译时看 `web/dist` 有没有、变没变。没编过前端也能 `cargo build`、`cargo test`，
这时 `/` 是一页"前端还没编译"的说明，开发用的控制台照样在 `/dev.html`。`firmware/build.sh` 会先编前端，
镜像里的 privweb 没编进前端就停（`NODE_DIR` 可以指定 Node 的 bin 目录）。

## 检查和测试

```sh
npm run check     # svelte-check（TypeScript）
npm test          # vitest：翻译表、页面里用到的键、文案规范（D80）、不碰浏览器存储、WiFi 名称的 _nomap（D92）、
                  # 二维码识别（D91，测试图片在 tests/qr/，由 tests/qr/make_fixtures.py 生成）
```

错误码的翻译是否齐全在 Rust 那边查：`cargo test -p privweb --test i18n_codes` 从 privd、privweb 的源码里扫出所有码，
两张翻译表（`src/i18n/zh.json`、`en.json`）缺一个就失败。浏览器里的端到端测试在模拟环境里
（`sim/tests/test_ui_e2e.py`，截图在 `web/screenshots/`）。

## 约定

- 给人看的字都在 `src/i18n/*.json` 里，组件里用 `t('键')`；privd 的错误码用 `codeText(码)`，配置检查的提示用 `issueText(码)`。
- 文案按 DESIGN.md §12.6（D80）写：书面、简洁的产品文档语体，肯定陈述（状态 → 原因 → 可执行操作），不用否定对比和口语词，术语按那里的术语表，英文不用缩写形式。
- 不用 UI 框架、网络字体、任何会联网的依赖；图标是 `src/components/Icon.svelte` 里的内联 SVG。
- 运行时的依赖（`package.json` 的 `dependencies`）只有识别二维码的 jsQR（D91），按需加载、单独成一个文件。加运行时依赖要写死版本，许可证写进 `THIRD_PARTY_NOTICES`（编进主文件的 Svelte 运行时也在里面）。
- privweb 的 CSP 不放宽：不写内联脚本、内联样式（`style="…"`）、`eval`，不用 `data:` 地址。动态的样式用 `style:属性` 指令（走 CSSOM，CSP 不管）。
- 不用 localStorage、sessionStorage、IndexedDB、service worker，不往地址栏里放任何东西；会话只在 HttpOnly 的 Cookie 里。
