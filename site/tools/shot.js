// 用法：node shot.js <页面.html> <输出.png> <宽> <高>
// 把一个本地 HTML 截成固定大小的 PNG（官网的分享预览图和主屏幕图标用）。需要 Playwright 自带的 Chromium。
const { chromium } = require('playwright');
const path = require('path');
const [src, out, w, h] = process.argv.slice(2);
(async () => {
  const b = await chromium.launch();
  const p = await b.newPage({ viewport: { width: +w, height: +h } });
  await p.goto('file://' + path.resolve(src), { waitUntil: 'load' });
  await p.evaluate(() => document.fonts.ready);
  await p.screenshot({ path: out });
  await b.close();
})();
