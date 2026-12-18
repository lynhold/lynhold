// 用法：node promo_shots.js <网站地址> <输出目录>（site/README.md"宣传用的截图"）
// 官网的宣传截图：电脑（1440 宽）和手机（390 宽），两倍像素密度；两个首屏版本（index、b）在动画的 0.8、3、6 秒，
// 每一节，整页。需要 Playwright 自带的 Chromium。
const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');
const BASE = process.argv[2];
const OUT = process.argv[3];
const SECTIONS = ['how', 'guard', 'device', 'setup', 'spec', 'timeline', 'faq', 'notify'];
(async () => {
  const browser = await chromium.launch();
  for (const [kind, vp] of [['desktop', { width: 1440, height: 900 }], ['phone', { width: 390, height: 844 }]]) {
    const dir = path.join(OUT, kind);
    fs.mkdirSync(dir, { recursive: true });
    const ctx = await browser.newContext({ viewport: vp, deviceScaleFactor: 2, locale: 'en-US' });
    const page = await ctx.newPage();
    for (const [name, url] of [['a', '/'], ['b', '/b.html']]) {
      await page.goto(BASE + url, { waitUntil: 'networkidle' });
      for (const t of [800, 3000, 6000]) {
        await page.waitForTimeout(t === 800 ? 800 : t - (t === 3000 ? 800 : 3000));
        await page.screenshot({ path: path.join(dir, `hero-${name}-${t}ms.png`) });
      }
    }
    await page.goto(BASE + '/', { waitUntil: 'networkidle' });
    for (const [i, id] of SECTIONS.entries()) {
      const el = page.locator('#' + id);
      await el.scrollIntoViewIfNeeded();
      await page.waitForTimeout(1500);
      await el.screenshot({ path: path.join(dir, `section-${String(i + 1).padStart(2, '0')}-${id}.png`) });
    }
    // 整页：先滚到底让按滚动出现的内容都出来
    for (let y = 0; y < 20000; y += 600) {
      await page.evaluate((v) => window.scrollTo(0, v), y);
      await page.waitForTimeout(120);
    }
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.waitForTimeout(1000);
    await page.screenshot({ path: path.join(dir, 'full-page.png'), fullPage: true });
    await ctx.close();
  }
  await browser.close();
})().catch((e) => { console.error(e); process.exit(1); });
