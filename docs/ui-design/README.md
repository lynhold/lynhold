# 管理界面的设计稿

## 改版方案（D100，`d100/`）

`d100/` 是设计画布"管理界面改版方案"（2026-11-30 产品负责人确认方向）
各个画板的副本，是界面改版的依据，优先于下面第一版的画板：

| 文件 | 内容 |
|---|---|
| `Main.dc.html` | 总览（已保护） |
| `OverviewBlocked.dc.html` | 总览（断网保护中，标出断开的是哪一跳） |
| `Lines.dc.html` | 线路（底部是分流的入口，D99） |
| `Nodes.dc.html` | 节点 |
| `Group.dc.html` | 群组详情 |
| `System.dc.html` | 系统 |
| `Tokens.dc.html` | 设计规范：颜色（浅色、深色两套）、字号、间距、圆角、状态的颜色加图标加文字、列表行、按钮层级 |
| `Before.dc.html` | 改版前的截图对照（截图是画布里上传的图片，这里引用不到；改版前的界面见 `docs/guide/img/`） |

实现时注意：

- 画板里的 Google Fonts 只是画布预览用。管理界面不从外部加载任何东西（privweb 的 CSP、§12），字体用系统字体栈；
- 文案以 §12.6（D80）和翻译表为准；画板里的文字只用来对照意思和层级；
- 画板里没有画到的页面（向导、锁定、登录、WiFi、紧急清除等）按 `Tokens.dc.html` 的规范统一改。

## 第一版（v0.1）

这里是第一版设计画布里各个画板的副本，给实现界面时对照用。
每个 `*.dc.html` 是一屏（390 像素宽的手机界面），`canvas.json` 是画板的标题、分组和说明。
文件里引用的 `support.js` 是画布自己的运行时，这里没有；直接看 HTML 里的结构、文字和样式即可。

第一版（v0.1）只做：向导（Wizard1、Wizard3、WizardUplink、Wizard4、Wizard5）、总览（Main 和各个 Overview-*）、
线路（Exit、ChainEdit、ChainHop、ChainNoEnc）、节点（Nodes、Import、ImportSub、SubDiff、Group）、
系统（System、Wizard2、WiFi、Wipe）、锁定和登录（Lock、Login）、底部导航（TabBar，四项）。
其余画板（设备、Tor、多网段、泄漏自检等）是完整版，以后再做。见 DESIGN.md §12.1、§16.1。

深色模式（Overview-Dark）和波斯语（Overview-FA）两屏还是旧版首页，没有同步。

画板上的文字早于 D80（2026-11-20 的文案规范，DESIGN.md §12.6），是口语的写法；文案以 §12.6 和翻译表（`web/src/i18n/zh.json`、`en.json`）为准，画板只用来对照布局和结构。
