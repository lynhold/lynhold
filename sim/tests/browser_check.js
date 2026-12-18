// 无头浏览器（Playwright + 已经装好的 Chromium）里走一遍开发用的调试页面（/dev.html）：初始化、登出、登录、读视图。
// 正式的界面（web/）在 test_ui_e2e.py 里测。
// 由 test_browser.py 在手机的命名空间里运行。结果打印成一行 JSON。
'use strict';
const { chromium } = require('playwright');

const BASE = 'https://10.88.1.1';
const PASSWORD = process.env.PASSWORD;

(async () => {
  const launch = { args: ['--no-sandbox', '--disable-dev-shm-usage'] };
  if (process.env.CHROMIUM) launch.executablePath = process.env.CHROMIUM;
  const browser = await chromium.launch(launch);
  // 自签名证书：这里直接接受（测试另外按指纹核对过同一张证书）
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await ctx.newPage();
  const out = { requests: [], console: [], csp: [] };
  page.on('request', (r) => out.requests.push(r.url()));
  page.on('console', (m) => out.console.push(`${m.type()}: ${m.text()}`));
  page.on('pageerror', (e) => out.console.push(`pageerror: ${e.message}`));
  // 在页面自己的脚本之前挂上，CSP 违规一个都不漏
  await ctx.addInitScript(() => {
    window.__csp = [];
    document.addEventListener('securitypolicyviolation', (e) => window.__csp.push(`${e.violatedDirective} ${e.blockedURI}`));
  });
  // 点一下，等"回复"那一栏出现新的内容，返回它
  const act = async (selector) => {
    await page.evaluate(() => { document.getElementById('out').textContent = ''; });
    await page.click(selector);
    await page.waitForFunction(() => document.getElementById('out').textContent.trim() !== '', null, { timeout: 30000 });
    return JSON.parse(await page.textContent('#out'));
  };

  await page.goto(BASE + '/dev.html');
  out.title = await page.title();
  await page.waitForFunction(() => document.getElementById('status').textContent.includes('unconfigured'));
  // 初始化
  await page.fill('#init-password', PASSWORD);
  await page.selectOption('#init-method', 'passphrase');
  out.init = await act('#init-form button[type=submit]');
  out.cookies = (await ctx.cookies()).map((c) => ({ name: c.name, httpOnly: c.httpOnly, secure: c.secure,
    sameSite: c.sameSite, expires: c.expires }));
  out.document_cookie = await page.evaluate(() => document.cookie);
  // 登出、登录
  out.logout = await act('#logout');
  out.cookies_after_logout = (await ctx.cookies()).length;
  await page.fill('#login-password', PASSWORD);
  out.login = await act('#login');
  out.document_cookie_after_login = await page.evaluate(() => document.cookie);
  await page.click('#view');
  await page.waitForFunction(() => document.getElementById('view-out').textContent.includes('"configured"'));
  out.view = JSON.parse(await page.textContent('#view-out'));
  out.fingerprint = await page.textContent('#fingerprint');
  out.csp = await page.evaluate(() => window.__csp);
  out.console_before_probe = out.console.slice();
  // 页面里能不能用 fetch 跨站带走东西：CSP 的 connect-src 'self' 应该挡住
  out.cross_fetch = await page.evaluate(async () => {
    try {
      await fetch('https://192.0.2.1/x', { mode: 'no-cors' });
      return 'sent';
    } catch (e) {
      return 'blocked';
    }
  });
  out.csp_after = await page.evaluate(() => window.__csp);
  await browser.close();
  console.log(JSON.stringify(out));
})().catch((e) => {
  console.log(JSON.stringify({ error: String(e && e.stack || e) }));
  process.exit(1);
});
