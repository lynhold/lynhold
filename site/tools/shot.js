// 用法：node shot.js <页面.html> <输出.png> <宽> <高> [倍数]
// 把一个本地 HTML 截成固定大小的 PNG（官网的分享预览图、主屏幕图标、README 的横幅用）。倍数默认 1，
// 给 2 时输出的像素是宽高的两倍。需要 Playwright 自带的 Chromium。
const { chromium } = require('playwright');
const path = require('path');
const [src, out, w, h, scale] = process.argv.slice(2);
(async () => {
  const b = await chromium.launch();
  const p = await b.newPage({ viewport: { width: +w, height: +h }, deviceScaleFactor: +(scale || 1) });
  await p.goto('file://' + path.resolve(src), { waitUntil: 'load' });
  await p.evaluate(() => document.fonts.ready);
  await p.screenshot({ path: out });
  await b.close();
})();
