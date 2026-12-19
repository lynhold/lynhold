// 管理界面（web/，DESIGN.md §12、路线图 R3b）的端到端测试：真的 Chromium 在手机的命名空间里打开 https://10.88.1.1/，
// 后面是真的 privweb、privd、引擎。由 test_ui_e2e.py 启动，一次跑一个流程（命令行第一个参数）。
//
// 要在路由器、外部世界那边做的事（停一台 VPS、重启 privd、抓包、看手机能不能上网……）通过标准输入输出问 Python：
// 往标准输出写一行 "@@HOST {cmd, args}"，Python 做完从标准输入回一行 JSON。最后写一行 "@@RESULT {...}"：
// 页面发过的全部请求（POST 另记请求体：posts）、CSP 违规、控制台错误、各个时刻浏览器存储里的东西、截图的路径。
// Python 检查这些。
'use strict';
const fs = require('fs');
const path = require('path');
const readline = require('readline');
const { chromium } = require('playwright');

const BASE = 'https://10.88.1.1';
const FLOW = process.argv[2];
const LANG = process.env.UI_LANG === 'en' ? 'en' : 'zh';
const PASSWORD = process.env.PASSWORD;
// 胁迫密码的流程用（S-1）：和管理员密码明显不同
const DURESS = 'duress-horse-42';
const SHOTS = process.env.SHOTS_DIR || '';
const VIEWPORT = (() => {
  const m = /^(\d+)x(\d+)$/.exec(process.env.UI_VIEWPORT || '');
  return m ? { width: Number(m[1]), height: Number(m[2]) } : { width: 390, height: 844 };
})();
const REPO = path.resolve(__dirname, '../..');
const TABLES = {
  zh: JSON.parse(fs.readFileSync(path.join(REPO, 'web/src/i18n/zh.json'), 'utf8')),
  en: JSON.parse(fs.readFileSync(path.join(REPO, 'web/src/i18n/en.json'), 'utf8')),
};
// 二维码导入（D91）的测试图片（web/tests/qr/make_fixtures.py 生成）和二维码里的分享链接
const QR_DIR = path.join(REPO, 'web/tests/qr');
const QR_LINK = fs.readFileSync(path.join(QR_DIR, 'share-link.txt'), 'utf8').trim();

/** 页面上应该出现的文字（和页面用同一张翻译表，单数的选法也和页面的 t() 一样：n 是 1 且有 键@one 时用它） */
function tt(key, params = {}, lang = LANG) {
  const s = TABLES[lang][params.n === 1 && key + '@one' in TABLES[lang] ? key + '@one' : key];
  if (s === undefined) throw new Error(`翻译表里没有 ${key}`);
  return s.replace(/\{(\w+)\}/g, (_, k) => (k in params ? String(params[k]) : ''));
}

/** 线路的名字，按 id 从设备上读（MODEL 换成英文命名的演示数据时流程照样认得出，sim/README.md"宣传用的截图"） */
async function lineName(id) {
  return (await host('view')).chains.find((c) => c.id === id).name;
}

// ---------- 和 Python 说话 ----------
const input = readline.createInterface({ input: process.stdin });
const waiters = [];
input.on('line', (l) => waiters.shift()?.(JSON.parse(l)));
async function host(cmd, ...args) {
  const r = await new Promise((res) => {
    waiters.push(res);
    process.stdout.write(`@@HOST ${JSON.stringify({ cmd, args })}\n`);
  });
  if (r && typeof r === 'object' && r.__error) throw new Error(`host ${cmd}: ${r.__error}`);
  return r;
}

// ---------- 记录 ----------
const out = { flow: FLOW, lang: LANG, requests: [], posts: [], csp: [], console: [], storage: [], shots: [], urls: [], notes: [],
  other: [] };
let browser;
const contexts = [];
let last = null;

async function open(lang = LANG) {
  const ctx = await browser.newContext({
    ignoreHTTPSErrors: true, // 自签名证书；测试另外按指纹核对过（test_privweb.py）
    // 默认是手机的窗口；UI_VIEWPORT=宽x高 换别的（宣传用的电脑宽度的截图）
    viewport: VIEWPORT,
    deviceScaleFactor: 2,
    locale: lang === 'en' ? 'en-US' : 'zh-CN',
    // 向导按浏览器的时区推"设备所在的国家或地区"的默认值（D125）：默认和模拟环境出厂的 US 一致，"保留当前设置"照旧
    // 直接下一步；推出别的国家的流程（wizard_country）用 UI_TZ 换时区
    timezoneId: process.env.UI_TZ || 'America/New_York',
  });
  // 在页面自己的脚本之前挂上，重新加载以后照样记
  await ctx.exposeBinding('__cspViolation', (_src, v) => out.csp.push(v));
  await ctx.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) =>
      window.__cspViolation(`${e.violatedDirective} ${e.blockedURI} ${e.sourceFile}:${e.lineNumber}`));
  });
  ctx.on('request', (r) => {
    // 别的标签页（网页登录时打开的登录页）发的请求另记在 other 里：管理界面这一页只请求它自己
    let elsewhere = false;
    try {
      elsewhere = r.frame().page() !== page;
    } catch {
      // 拿不到所属的帧：新标签页在帧建好以前发的第一个导航请求（算别的标签页），或者 service worker 的请求（照常记）
      elsewhere = r.isNavigationRequest();
    }
    if (elsewhere) {
      out.other.push(`${r.method()} ${r.url()}`);
      return;
    }
    out.requests.push(`${r.method()} ${r.url()}`);
    // 发给设备的内容：POST 的请求体（字节数、类型、前 4 KB 的文字），检查图片没有发出去、WiFi 名称和导入的文字对不对
    if (r.method() === 'POST') {
      const b = r.postDataBuffer();
      out.posts.push({ url: r.url(), type: r.headers()['content-type'] ?? '', len: b ? b.length : 0,
        body: b ? b.toString('utf8').slice(0, 4096) : '' });
    }
  });
  const page = await ctx.newPage();
  page.on('console', (m) => {
    if (m.type() === 'error' || m.type() === 'warning') out.console.push(`${m.type()}: ${m.text()}`);
  });
  page.on('pageerror', (e) => out.console.push(`pageerror: ${e.message}`));
  page.on('framenavigated', (f) => {
    if (f === page.mainFrame()) out.urls.push(f.url());
  });
  contexts.push(ctx);
  last = page;
  return { ctx, page };
}

/** 浏览器存储里有什么：应该什么都没有（会话在 HttpOnly 的 Cookie 里，脚本看不到） */
async function storage(page, label) {
  const s = await page.evaluate(async () => ({
    local: Object.keys(localStorage),
    session: Object.keys(sessionStorage),
    idb: indexedDB.databases ? (await indexedDB.databases()).map((d) => d.name) : ['<没法列出>'],
    caches: typeof caches === 'undefined' ? [] : await caches.keys(),
    workers: navigator.serviceWorker ? (await navigator.serviceWorker.getRegistrations()).length : 0,
    cookie: document.cookie,
    url: location.href,
  }));
  out.storage.push({ label, ...s });
}

let shotN = 0;
async function shot(page, name) {
  if (!SHOTS) return;
  const dir = path.join(SHOTS, LANG);
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, `${FLOW}-${String(++shotN).padStart(2, '0')}-${name}.png`);
  await page.waitForTimeout(200);
  // 整页截图时底部固定的标签栏会停在原来视口的位置、盖住内容：先把视口拉到和页面一样高，截完再改回来
  const vp = page.viewportSize();
  const h = await page.evaluate(() => document.documentElement.scrollHeight);
  await page.setViewportSize({ width: vp.width, height: Math.max(vp.height, h) });
  await page.waitForTimeout(100);
  await page.screenshot({ path: file });
  await page.setViewportSize(vp);
  out.shots.push(path.relative(REPO, file));
}

/** 一闪而过的状态（例如"正在应用配置"）：截完图再看一眼它还在不在，不在了就不算（删掉这张） */
async function shotWhile(page, name, id) {
  if (!(await page.$(sel(id)))) return false;
  await shot(page, name);
  if (await page.$(sel(id))) return true;
  fs.unlinkSync(path.join(REPO, out.shots.pop()));
  return false;
}

/** 模拟环境基线配置里的回显地址（sim/model.json） */
const ECHO_URL = 'http://93.184.216.34/';
const sel = (id) => `[data-test="${id}"]`;
const see = (page, id, timeout = 30000) => page.waitForSelector(sel(id), { timeout });
const gone = (page, id, timeout = 30000) => page.waitForSelector(sel(id), { state: 'detached', timeout });
const click = (page, id) => page.click(sel(id));
const tab = (page, name) => page.click(`[data-tab="${name}"]`);
const text = (page, s, timeout = 30000) =>
  page.waitForFunction((x) => document.body.innerText.includes(x), s, { timeout });
const noText = (page, s, timeout = 30000) =>
  page.waitForFunction((x) => !document.body.innerText.includes(x), s, { timeout });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function until(fn, timeout = 30000, what = '') {
  const end = Date.now() + timeout;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) throw new Error(`等不到：${what}`);
    await sleep(300);
  }
}

/** 打开管理界面。手机的地址正好在连接建立时变了（虚拟机里网段的 IPv6 前缀跟着清除、初始化换），Chromium 报
 * ERR_NETWORK_CHANGED（发现 95）：和用户刷新一下一样，重新打开，记在 notes 里。只认这一种错误 */
const ERROR_PAGE = 'chrome-error://chromewebdata/';
async function go(page) {
  for (let i = 1; ; i++) {
    try {
      return await page.goto(BASE + '/');
    } catch (e) {
      if (i > 3 || !String(e).includes('net::ERR_NETWORK_CHANGED')) throw e;
      out.notes.push(`ERR_NETWORK_CHANGED，第 ${i} 次重新打开`);
      // 等浏览器自己的错误页显示完（framenavigated 记进 out.urls）再打开，不然新的导航会被它打断
      await until(() => out.urls.includes(ERROR_PAGE), 5000).catch(() => null);
      out.urls = out.urls.filter((u) => u !== ERROR_PAGE);
    }
  }
}

/** 打开页面、在登录页上选这个流程的语言（登录以后存到设备上），登录，停在总览 */
async function login(page, lang = LANG) {
  await go(page);
  await page.waitForSelector('input[type=password]');
  await page.click(`[data-lang="${lang}"]`);
  await text(page, tt('auth.login_title', {}, lang));
  await page.fill('input[type=password]', PASSWORD);
  await click(page, 'auth-submit');
  await page.waitForSelector('nav.tb');
  await text(page, tt('tab.overview', {}, lang));
}

/** 等总览变成某个状态。线路检查只在有人用的时候做（§11.4）：等的时候手机一直在试着上网 */
async function seeWhileUsed(page, id, timeout = 90000) {
  await until(async () => {
    await host('client_http');
    return page.$(sel(id));
  }, timeout, id);
}

/** 页面没有重新加载过（流程开始时做个记号，最后看它还在不在） */
const mark = (page) => page.evaluate(() => (window.__mark = 1));
const marked = (page) => page.evaluate(() => window.__mark === 1);

// ---------- 首次启动向导 ----------

/** 第 1 步：语言、密码。返回时停在第 2 步（WiFi） */
async function wizardStart(page) {
  await go(page);
  await text(page, tt('wizard.pw_title'));
  await shot(page, 'wizard-1-password');
  const pw = await page.$$('input[type=password]');
  // 规则先说出来；太短、两次不一样时按钮是灰的，点了说还差什么
  await text(page, tt('wizard.pw_rule', { n: 8 }));
  await pw[0].fill('short');
  await pw[1].fill('short');
  await click(page, 'init');
  await see(page, 'init-error');
  out.pw_short = await page.textContent(sel('init-error'));
  await pw[0].fill(PASSWORD);
  await pw[1].fill(PASSWORD + 'x');
  await see(page, 'pw-mismatch');
  await shot(page, 'wizard-1-password-mismatch');
  await click(page, 'init');
  out.pw_mismatch = await page.textContent(sel('init-error'));
  await pw[1].fill(PASSWORD);
  await gone(page, 'pw-mismatch');
  await click(page, 'init');
  await text(page, tt('wizard.wifi_title'));
  await storage(page, '初始化以后');
}

/** 向导里重新打开页面（会话还在，接着在第 2 步）：WiFi 表单重新按设备上现在的 WiFi 填 */
async function wizardAgain(page) {
  await page.reload();
  await text(page, tt('wizard.wifi_title'));
  await see(page, 'wifi-final');
}

/** WiFi 表单现在的样子：输入框里的名称、"防止定位服务收录"开关、下面写的最终的名称（页面上看得到的那句话也核对） */
async function wifiForm(page) {
  const final = await page.getAttribute(sel('wifi-final'), 'data-ssid');
  await text(page, tt('wifi.final_name', { ssid: final }), 5000);
  return { ssid: await page.inputValue('input[name=ssid]'), nomap: await page.isChecked('input[name=nomap]'), final };
}

/** 改 WiFi 以后等它生效、确认（页面一直在问状态，算从新 WiFi 连回来了）；返回视图里的 WiFi */
async function wifiApplied(ssid) {
  return until(async () => {
    const w = await host('wifi');
    return w.ssid === ssid && !w.setup && !w.applying && !w.awaiting_confirm && w;
  }, 20000, `WiFi「${ssid}」生效并确认`);
}

/** 页面发给 wifi_set 的名称（一个一个） */
const wifiSent = () => out.posts.filter((p) => p.url.endsWith('/api/wifi_set')).map((p) => JSON.parse(p.body).ssid);

/** 上联口没拿到地址：多出一步；接通以后自己往下走 */
async function uplinkDetour(page) {
  await host('uplink', 'down');
  await click(page, 'wifi-skip');
  await text(page, tt('wizard.uplink_waiting'), 5000);
  await shot(page, 'wizard-2b-waiting-uplink');
  await text(page, tt('wizard.uplink_title'), 40000);
  await shot(page, 'wizard-3-uplink');
  await host('uplink', 'up');
  await text(page, tt('wizard.import_title'), 15000);
}

async function wizardCheck(page, exitIp) {
  await text(page, tt('wizard.check_title'));
  await see(page, 'exit-ip', 240000);
  await until(async () => (await page.textContent(sel('exit-ip'))) === exitIp, 30000, `出口 ${exitIp}`);
  await shot(page, 'wizard-4-check');
  await click(page, 'wizard-done');
  await see(page, 'state-ok');
  await until(async () => (await page.textContent(sel('overview-exit-ip'))) === exitIp, 15000, '总览上的出口');
  await shot(page, 'overview-protected');
}

/** Chromium 默认开着 HTTPS 自动升级（HttpsUpgrades），Playwright 启动时把它关了（和别的几项一起放在
 *  --disable-features 里；另传 --enable-features 也还是关着）。先启动一次读出实际的命令行，去掉这一项重新启动。
 *  Chrome 154 起默认打开"始终使用安全连接"（公共网站那一档）：https 不通时先问用户再退回 http（docs/sim-findings.md
 *  发现 83）。默认的问法是浏览器自己的对话框，标签页里是空白页，自动化点不到；关掉 HttpsFirstDialogUi 换成整页的
 *  提示页，按钮一样（返回、继续访问网站），测试照用户的做法点"继续访问网站" */
async function withHttpsUpgrades(launch) {
  // 读命令行要 --enable-automation（只给这一次试探的启动）
  const probe = await chromium.launch({ ...launch, args: [...launch.args, '--enable-automation'] });
  const argv = (await (await probe.newBrowserCDPSession()).send('Browser.getBrowserCommandLine')).arguments;
  await probe.close();
  const dis = argv.find((a) => a.startsWith('--disable-features='));
  const had = dis ? dis.slice('--disable-features='.length).split(',') : [];
  out.https_upgrades = had.includes('HttpsUpgrades') ? 'enabled' : 'default';
  const kept = [...had.filter((f) => f !== 'HttpsUpgrades'), 'HttpsFirstDialogUi'];
  return chromium.launch({
    ...launch,
    ignoreDefaultArgs: dis ? [dis] : [],
    args: [...launch.args, `--disable-features=${kept.join(',')}`],
  });
}

/** 网页登录（§6.9）的登录页：点"打开登录页"，在新标签页里打开（Chromium 默认先试 https；开着"始终使用安全连接"时
 *  先出提示页，点"继续访问网站"），勾选条款、登录 */
async function portalLogin(page) {
  // 登录页没有出来时要知道原因：新标签页发出的请求（浏览器有没有先换成 https://）、失败的请求和浏览器的错误代码
  const ctx = page.context();
  const sent = [];
  const failed = [];
  // 只记新标签页的（管理页自己一直在查状态）
  const other = (r) => {
    try {
      return r.frame().page() !== page;
    } catch {
      return true;
    }
  };
  const onReq = (r) => other(r) && sent.length < 12 && sent.push(r.url());
  const onFail = (r) => other(r) && failed.length < 12 && failed.push(`${r.url()}：${r.failure()?.errorText ?? ''}`);
  ctx.on('request', onReq);
  ctx.on('requestfailed', onFail);
  let popup;
  try {
    [popup] = await Promise.all([page.waitForEvent('popup'), click(page, 'portal-page')]);
    const stuck = async (e) => {
      // 停在了哪里（例如浏览器自己的提示页）：地址、标题、错误代码和页面上的字
      // 浏览器的出错页上 content() 是空的，在页面里读。出错页刚打开时读会碰上"执行环境已经销毁"，隔一会儿再读；
      // 读不出时说出来（不当成"页面上没有字"）
      const grab = async (fn) => {
        let why = '';
        for (let i = 0; i < 4; i++) {
          try {
            return await popup.evaluate(fn);
          } catch (err) {
            why = err.message.split('\n')[0];
            await new Promise((r) => setTimeout(r, 500));
          }
        }
        return `（读不出：${why}）`;
      };
      const body = await grab(() => (document.body ? document.body.innerText : '（没有 body）'));
      const html = await grab(() => document.documentElement.outerHTML);
      const codes = [...new Set(html.match(/(?:net::)?ERR_[A-Z0-9_]+/g) ?? [])].slice(0, 6);
      const title = await popup.title().catch(() => '');
      const version = ctx.browser()?.version() ?? '';
      // 浏览器自己的提示页（例如"始终使用安全连接"的警告）：标题在 loadTimeData 里，按钮有固定的 id
      const heading = (html.match(/"heading":"([^"]{0,200})"/) ?? [])[1] ?? '';
      const ids = ['proceed-button', 'proceed-link', 'primary-button', 'details-button', 'main-message'].filter((id) =>
        html.includes(`id="${id}"`),
      );
      const plain = html
        .replace(/<(script|style)[\s\S]*?<\/\1>/g, ' ')
        .replace(/<[^>]+>/g, ' ')
        .replace(/\s+/g, ' ')
        .trim();
      throw new Error(
        `${e.message}\n登录页没有出来。浏览器：${version}；标签页：${popup.url()}（标题：${title}）\n` +
          `错误代码：${codes.join(' ') || '无'}\n发出的请求：${sent.join(' ') || '无'}\n` +
          `失败的请求：${failed.join('；') || '无'}\n页面上的字：${body.slice(0, 400)}\n` +
          `页面（${html.length} 字节）：标题 ${heading || '无'}；按钮 ${ids.join(' ') || '无'}；文字 ${plain.slice(0, 300)}`,
      );
    };
    await popup.waitForSelector('#login, #proceed-button', { timeout: 30000 }).catch(stuck);
    if (await popup.$('#proceed-button')) {
      // "始终使用安全连接"的提示页（https 不通）：记下标题，照用户的做法点"继续访问网站"。提示页刚打开时点了
      // 不一定有反应（开发机上紧接着点过一次，15 秒没动），点了没走就隔一会儿再点
      out.http_warning = await popup.title();
      await shot(popup, 'portal-http-warning');
      await until(
        async () => {
          if (!popup.url().startsWith('chrome-error:')) return true;
          await popup.click('#proceed-button', { timeout: 2000 }).catch(() => {});
          await sleep(1500);
          return !popup.url().startsWith('chrome-error:');
        },
        20000,
        '点"继续访问网站"以后打开登录页',
      );
      await popup.waitForSelector('#login', { timeout: 30000 }).catch(stuck);
    }
  } finally {
    ctx.off('request', onReq);
    ctx.off('requestfailed', onFail);
  }
  out.popup_title = await popup.title();
  out.popup_url = popup.url();
  await shot(popup, 'portal-login-page');
  await popup.check('input[name=agree]');
  await popup.click('#login');
  await popup.waitForSelector('#connected', { timeout: 15000 });
  await popup.close();
}

const FLOWS = {
  /** 向导走完：订阅链接、同意首次联网，手机从出口出去。中间上联口没接通过一次 */
  async wizard_subscription() {
    const { page } = await open();
    await wizardStart(page);
    await shot(page, 'wizard-2-wifi');
    await uplinkDetour(page);
    await shot(page, 'wizard-3-import');
    await host('cap', 'start', 'bootstrap');
    await page.fill('textarea', process.env.SUB_DOMAIN);
    await click(page, 'import-go');
    await see(page, 'consent');
    await text(page, 'www.site.test');
    await shot(page, 'wizard-3-consent');
    await click(page, 'consent-yes');
    await wizardCheck(page, process.env.EXIT_SINGLE);
    out.phone = await host('client_http');
    await host('cap', 'stop');
    await storage(page, '向导走完');
  },

  /** 向导走完：不导入，用 OpenConnect 服务器（L9，D121）。服务器写成名字：先说要联系谁，同意以后才解析；
   *  自签证书按指纹固定；自检里手机从 VPS-A 出去 */
  async wizard_oc() {
    const { page } = await open();
    await wizardStart(page);
    await click(page, 'wifi-skip');
    await text(page, tt('wizard.import_title'));
    await click(page, 'wizard-oc');
    await see(page, 'oc-form');
    out.oc_name_field = await page.isVisible('input[name=oc-name]');
    await host('cap', 'start', 'oc');
    await page.fill('input[name=oc-server]', process.env.OC_SERVER);
    await page.fill('input[name=oc-user]', 'bob');
    await page.fill('input[name=oc-pass]', process.env.OC_PASSWORD);
    await page.fill('input[name=oc-pin]', process.env.OC_PIN);
    await shot(page, 'wizard-3-openconnect');
    await click(page, 'oc-check');
    await see(page, 'consent', 60000);
    out.consent = (await page.textContent(sel('consent'))).trim();
    await shot(page, 'wizard-3-openconnect-consent');
    await click(page, 'consent-yes');
    await wizardCheck(page, process.env.EXIT_SINGLE);
    out.phone = await host('client_http');
    await host('cap', 'stop');
    await storage(page, '向导走完');
  },

  /** 向导走完：节点地址是 IP 的分享链接，不用同意；第 2 步改了 WiFi（兼容老设备） */
  async wizard_ip_link() {
    const { page } = await open();
    await wizardStart(page);
    await page.fill('input[name=ssid]', 'Home-E2E_nomap');
    await page.fill('input[name=wifi-password]', 'e2e-wifi-pass-1');
    await page.check('input[name=compat]');
    await text(page, tt('wifi.password_hint_compat'));
    await shot(page, 'wizard-2-wifi');
    await click(page, 'wifi-save');
    await text(page, tt('wifi.sent_title'));
    await shot(page, 'wizard-2-wifi-sent');
    out.wifi = await until(async () => {
      const w = await host('wifi');
      return w.ssid === 'Home-E2E_nomap' && !w.awaiting_confirm && w;
    }, 20000, '新 WiFi 生效并确认（页面一直在问状态，算从新 WiFi 连回来了）');
    await click(page, 'wifi-next');
    await text(page, tt('wizard.import_title'));
    await host('cap', 'start', 'reality');
    await page.fill('textarea', process.env.REALITY_LINK);
    await click(page, 'import-go');
    await wizardCheck(page, process.env.EXIT_SINGLE);
    out.phone = await host('client_http');
    await host('cap', 'stop');
    await storage(page, '向导走完');
  },

  /** "防止定位服务收录"（D92）：设置用 WiFi 的名称以 _nomap 结尾，开关打开、输入框里是去掉后缀的部分；输入不带后缀的
   *  名称，下面写着、发给设备的、"正在切换"里写的都是加上 _nomap 的名称；加上以后超过 32 个字节时当场说，不发请求。
   *  导入这一步（和节点页共用 ImportForm）也能扫二维码 */
  async wifi_nomap() {
    const { page } = await open();
    await wizardStart(page);
    out.initial = await wifiForm(page);
    // 普通的镜像（设置用 WiFi 不是公开的，D93）：照旧有"保留当前设置"，没有要求换掉的提示
    out.keep_shown = !!(await page.$(sel('wifi-skip')));
    out.public_notice = !!(await page.$(sel('wifi-public')));
    await page.fill('input[name=ssid]', 'MyHome');
    await until(async () => (await wifiForm(page)).final === 'MyHome_nomap', 5000, '最终的名称');
    await shot(page, 'wizard-2-wifi-nomap');
    // 9 个汉字 27 个字节：加上 _nomap 超过 32 个字节
    await page.fill('input[name=ssid]', '家里的无线网络名称');
    await see(page, 'wifi-too-long', 5000);
    out.too_long_live = await page.textContent(sel('wifi-too-long'));
    await page.fill('input[name=wifi-password]', 'e2e-wifi-pass-2');
    await click(page, 'wifi-save');
    await page.waitForSelector('form [role=alert]');
    out.too_long_alert = await page.textContent('form [role=alert]');
    await shot(page, 'wizard-2-wifi-too-long');
    out.sent_after_too_long = wifiSent();
    await page.fill('input[name=ssid]', 'MyHome');
    await click(page, 'wifi-save');
    await see(page, 'wifi-sent');
    out.sent_text = await page.textContent(sel('wifi-sent'));
    await shot(page, 'wizard-2-wifi-sent-nomap');
    out.wifi = await wifiApplied('MyHome_nomap');
    out.wifi_sent = wifiSent();
    await click(page, 'wifi-next');
    await text(page, tt('wizard.import_title'));
    await page.setInputFiles(sel('import-qr'), path.join(QR_DIR, 'clean.png'));
    await see(page, 'qr-read', 30000);
    out.qr_wizard = await page.inputValue('textarea');
    await shot(page, 'wizard-3-import-qr');
    await storage(page, 'WiFi 加上 _nomap 以后');
  },

  /** 只改密码时 WiFi 名称一个字节都不变（D92）：设置用 WiFi（以 _nomap 结尾）上只改密码；改成一个不带后缀的名称
   *  （关掉开关）；重新打开，开关按现在的名称是关着的，打开开关时下面写明会改成什么，关回去，只改密码 */
  async wifi_keep_name() {
    const { page } = await open();
    await wizardStart(page);
    out.setup = await wifiForm(page);
    await page.fill('input[name=wifi-password]', 'keep-name-pass-1');
    await click(page, 'wifi-save');
    await see(page, 'wifi-sent');
    out.sent_setup = await page.textContent(sel('wifi-sent'));
    await wifiApplied(out.setup.final);
    await wizardAgain(page);
    out.setup_again = await wifiForm(page);
    await page.fill('input[name=ssid]', 'Café-E2E');
    await page.uncheck('input[name=nomap]');
    await until(async () => (await wifiForm(page)).final === 'Café-E2E', 5000, '最终的名称');
    await page.fill('input[name=wifi-password]', 'keep-name-pass-2');
    await click(page, 'wifi-save');
    await see(page, 'wifi-sent');
    await wifiApplied('Café-E2E');
    await wizardAgain(page);
    out.plain = await wifiForm(page);
    await page.check('input[name=nomap]');
    out.toggled = (await wifiForm(page)).final;
    await shot(page, 'wizard-2-wifi-nomap-on');
    await page.uncheck('input[name=nomap]');
    out.toggled_back = (await wifiForm(page)).final;
    await page.fill('input[name=wifi-password]', 'keep-name-pass-3');
    await click(page, 'wifi-save');
    await see(page, 'wifi-sent');
    out.sent_plain = await page.textContent(sel('wifi-sent'));
    out.wifi = await wifiApplied('Café-E2E');
    out.wifi_sent = wifiSent();
    await storage(page, '只改密码以后');
  },

  /** 设置用 WiFi 是公开的（D93，官方发布的镜像）：向导第 2 步没有"保留当前设置"，写明原因。
   *  1. 改了 WiFi，页面随即断开（手机没连上新 WiFi）：设备到点改回设置用 WiFi，页面回来时表单回来，规则不变；
   *  2. 改了 WiFi、在生效之前点了"下一步"，到了导入这一步页面才断开：改回以后回到第 2 步；
   *  3. 换掉（页面一直在问状态，算从新 WiFi 连回来了）：照常往下走，停在导入这一步 */
  async wifi_public() {
    const { ctx, page } = await open();
    await host('public', 'on');
    await wizardStart(page);
    await see(page, 'wifi-final');
    out.keep_shown = !!(await page.$(sel('wifi-skip')));
    out.public_text = await page.textContent(sel('wifi-public'));
    await shot(page, 'wizard-2-wifi-public');
    const lost = async (name, pw) => {
      await page.fill('input[name=ssid]', name);
      await page.fill('input[name=wifi-password]', pw);
      await click(page, 'wifi-save');
      await see(page, 'wifi-sent');
    };
    // 设备先换到新 WiFi，没人连回来，再改回设置用 WiFi
    const revertedFrom = async (ssid) => {
      await until(async () => (await host('wifi')).ssid === ssid, 15000, `换到「${ssid}」`);
      return until(async () => {
        const w = await host('wifi');
        return w.notice === 'wifi_reverted' && w.setup && !w.applying && w;
      }, 40000, '改回设置用 WiFi');
    };
    // 1
    await lost('Lost-E2E', 'lost-wifi-pass-1');
    await ctx.setOffline(true);
    out.reverted = await revertedFrom('Lost-E2E_nomap');
    await ctx.setOffline(false);
    await see(page, 'wifi-public', 20000);
    out.after_revert = {
      keep: !!(await page.$(sel('wifi-skip'))),
      sent: !!(await page.$(sel('wifi-sent'))),
      notice: await page.textContent(sel('wifi-notice')),
      form: await wifiForm(page),
    };
    await shot(page, 'wizard-2-wifi-public-reverted');
    // 2
    await lost('Lost-E2E-2', 'lost-wifi-pass-2');
    await click(page, 'wifi-next');
    await text(page, tt('wizard.import_title'), 10000);
    await ctx.setOffline(true);
    out.reverted2 = await revertedFrom('Lost-E2E-2_nomap');
    await ctx.setOffline(false);
    await text(page, tt('wizard.wifi_title'), 20000);
    await see(page, 'wifi-public', 10000);
    out.back_to_wifi = { keep: !!(await page.$(sel('wifi-skip'))), notice: await page.textContent(sel('wifi-notice')) };
    await shot(page, 'wizard-2-wifi-public-back');
    // 3
    await page.fill('input[name=ssid]', 'Home-Public-E2E');
    await page.fill('input[name=wifi-password]', 'home-public-pass');
    await click(page, 'wifi-save');
    await see(page, 'wifi-sent');
    out.wifi = await wifiApplied('Home-Public-E2E_nomap');
    await click(page, 'wifi-next');
    await text(page, tt('wizard.import_title'));
    // 视图又刷新了两次：留在导入这一步
    await sleep(2 * 4000 + 1000);
    out.stays_on_import = await page.evaluate(([a, b]) => document.body.innerText.includes(a) &&
      !document.body.innerText.includes(b), [tt('wizard.import_title'), tt('wizard.wifi_title')]);
    out.wifi_sent = wifiSent();
    await storage(page, '公开的设置用 WiFi 换掉以后');
  },

  /** 普通的镜像（设置用 WiFi 不是公开的）：向导第 2 步改了 WiFi，页面随即断开（手机没连上新 WiFi），设备到点改回原来的；
   *  页面回来时"正在切换"那一块换回表单，带着设备的提示，照旧有"保留当前设置"，没有要求换掉的提示 */
  async wifi_revert_wizard() {
    const { ctx, page } = await open();
    await wizardStart(page);
    await see(page, 'wifi-final');
    await page.fill('input[name=ssid]', 'Gone-E2E');
    await page.fill('input[name=wifi-password]', 'gone-wifi-pass-1');
    await click(page, 'wifi-save');
    await see(page, 'wifi-sent');
    await ctx.setOffline(true);
    await until(async () => (await host('wifi')).ssid === 'Gone-E2E_nomap', 15000, '换到新 WiFi');
    out.reverted = await until(async () => {
      const w = await host('wifi');
      return w.notice === 'wifi_reverted' && w.setup && !w.applying && w;
    }, 40000, '改回设置用 WiFi');
    await ctx.setOffline(false);
    await see(page, 'wifi-notice', 20000);
    out.after_revert = {
      sent: !!(await page.$(sel('wifi-sent'))),
      keep: !!(await page.$(sel('wifi-skip'))),
      public_notice: !!(await page.$(sel('wifi-public'))),
      notice: await page.textContent(sel('wifi-notice')),
      form: await wifiForm(page),
    };
    await shot(page, 'wizard-2-wifi-reverted');
    // 保留当前设置：往下走
    await click(page, 'wifi-skip');
    await text(page, tt('wizard.import_title'));
    await storage(page, 'WiFi 改回以后');
  },

  /** 国家或地区（W1，D125）：浏览器的时区是柏林（UI_TZ），向导第 2 步默认是德国（设备出厂是 US）；"保留当前设置"只改
   *  国家代码，名称和密码不发，照样"正在切换"、确认、下一步。第 2 步没有频段和信道、扫码加入（只在"系统"页） */
  async wizard_country() {
    const { page } = await open();
    await wizardStart(page);
    await see(page, 'wifi-country');
    out.country = await page.inputValue(sel('wifi-country'));
    out.country_label = await page.$eval(sel('wifi-country'), (s) => s.selectedOptions[0].textContent);
    out.bands_shown = !!(await page.$(sel('wifi-bands')));
    out.qr_shown = !!(await page.$(sel('wifi-qr-open')));
    await shot(page, 'wizard-2-wifi-country');
    await click(page, 'wifi-skip');
    await see(page, 'wifi-sent');
    out.sent_text = await page.textContent(sel('wifi-sent'));
    out.wifi = await until(async () => {
      const w = await host('wifi');
      return w.country === 'DE' && !w.applying && !w.awaiting_confirm && w;
    }, 20000, '国家代码生效并确认');
    await click(page, 'wifi-next');
    await text(page, tt('wizard.import_title'));
    out.wifi_posts = out.posts.filter((p) => p.url.endsWith('/api/wifi_set')).map((p) => JSON.parse(p.body));
  },

  /** 扫码加入（W4）、频段和信道（W2）："系统"页的 WiFi。扫码加入：点了才问设备（wifi_join），二维码（在页面上按它的
   *  路径画到画布上、用 jsQR 识别，看内容）、名称、遮住的密码，点开看，关掉就没了。两个射频：5 GHz 选 100 信道
   *  （标着先检测雷达）、40 MHz，密码留空：发名称、国家代码和射频，不发密码，生效、确认 */
  async wifi_bands() {
    const { page } = await open();
    await login(page);
    await tab(page, 'system');
    await click(page, 'open-wifi');
    await see(page, 'wifi-bands');
    out.join_before = out.requests.filter((u) => String(u.url ?? u).includes('/api/wifi_join')).length;
    await click(page, 'wifi-qr-open');
    await see(page, 'wifi-qr');
    const qr = `${sel('wifi-qr')} svg`;
    const px = await page.$eval(qr, (svg) => {
      const w = Number(svg.getAttribute('viewBox').split(' ')[2]);
      const k = 8;
      const c = document.createElement('canvas');
      c.width = c.height = w * k;
      const g = c.getContext('2d');
      g.fillStyle = '#fff';
      g.fillRect(0, 0, c.width, c.height);
      g.scale(k, k);
      g.fillStyle = '#000';
      g.fill(new Path2D(svg.querySelector('path').getAttribute('d')));
      return { w: c.width, data: Array.from(g.getImageData(0, 0, c.width, c.height).data) };
    });
    const jsQR = require(path.join(REPO, 'web/node_modules/jsqr'));
    out.qr = {
      decoded: jsQR(Uint8ClampedArray.from(px.data), px.w, px.w)?.data ?? null,
      ssid: await page.textContent(sel('wifi-qr-ssid')),
      masked: await page.textContent(sel('wifi-qr-password')),
    };
    await shot(page, 'system-wifi-qr');
    await click(page, 'wifi-qr-reveal');
    out.qr.revealed = await page.textContent(sel('wifi-qr-password'));
    await click(page, 'wifi-qr-close');
    await gone(page, 'wifi-qr', 5000);
    out.qr.closed_html_has_password = (await page.content()).includes(out.qr.revealed);
    await storage(page, '扫码加入以后');
    out.bands = await page.$$eval(sel('wifi-band'), (els) => els.map((e) => e.dataset.band));
    out.placeholder = await page.getAttribute('input[name=wifi-password]', 'placeholder');
    const r5 = `${sel('wifi-band')}[data-band="5g"]`;
    out.channels_5g = await page.$$eval(`${r5} ${sel('wifi-channel')} option`, (os) => os.map((o) => o.textContent));
    await page.selectOption(`${r5} ${sel('wifi-channel')}`, { label: tt('wifi.channel_dfs', { ch: 100 }) });
    await page.selectOption(`${r5} ${sel('wifi-width')}`, { label: tt('wifi.width_mhz', { mhz: 40 }) });
    await shot(page, 'system-wifi-bands');
    await click(page, 'wifi-save');
    await see(page, 'wifi-sent');
    out.wifi = await until(async () => {
      const w = await host('wifi');
      return w.radios?.[1]?.channel === 100 && !w.applying && !w.awaiting_confirm && w;
    }, 20000, '射频生效并确认');
    out.wifi_posts = out.posts.filter((p) => p.url.endsWith('/api/wifi_set')).map((p) => JSON.parse(p.body));
    out.join_posts = out.posts.filter((p) => p.url.endsWith('/api/wifi_join')).length;
  },

  /** 开源软件许可（D94）："系统"页的一行在新标签页里打开 /licenses.txt（纯文本）。模拟环境里是仓库里管理界面的那一份 */
  async licenses() {
    const { ctx, page } = await open();
    await login(page);
    await tab(page, 'system');
    await see(page, 'open-licenses');
    await text(page, tt('system.licenses'));
    out.link = await page.evaluate((s) => {
      const a = document.querySelector(s);
      return { href: a.getAttribute('href'), target: a.target, rel: a.rel, text: a.textContent };
    }, sel('open-licenses'));
    await shot(page, 'system-licenses');
    const [pop] = await Promise.all([ctx.waitForEvent('page'), click(page, 'open-licenses')]);
    await pop.waitForLoadState('domcontentloaded');
    const body = await pop.evaluate(() => document.body.innerText);
    out.popup = {
      url: pop.url(),
      type: await pop.evaluate(() => document.contentType),
      length: body.length,
      has: Object.fromEntries(['jsQR', 'Svelte', 'clsx', 'Apache License'].map((w) => [w, body.includes(w)])),
    };
    await pop.close();
    out.still_on_system = await page.isVisible(sel('open-licenses'));
    await storage(page, '看过许可声明以后');
  },

  /** 虚拟机（真固件）：向导走完，订阅链接、同意首次联网，页面上显示出口 IP。虚拟机没有射频，WiFi 这一步说一声就过 */
  async vm_wizard() {
    const { page } = await open();
    await wizardStart(page);
    await text(page, tt('wifi.no_radio'));
    await click(page, 'wifi-skip');
    await text(page, tt('wizard.import_title'), 60000);
    await host('cap', 'start');
    await page.fill('textarea', process.env.SUB_DOMAIN);
    await click(page, 'import-go');
    await see(page, 'consent', 120000);
    await click(page, 'consent-yes');
    await wizardCheck(page, process.env.EXIT_SINGLE);
    out.exit_ip = await page.textContent(sel('overview-exit-ip'));
    out.phone = await host('client_http');
    await host('cap', 'stop');
    await storage(page, '向导走完');
  },

  /** 引擎升级（§14.1、D84）：系统 → 隧道程序 → 检查更新（经隧道）→ 安装。记下页面上依次出现过的进度
   *  （data-state，来自 privd 的状态，每一步截一张图）和结果。EXPECT：done（已更新）或 rolled_back（新版本没通过，
   *  已恢复原来的版本） */
  async engine_upgrade() {
    const { page } = await open();
    await login(page);
    await tab(page, 'system');
    await click(page, 'open-engine');
    await see(page, 'engine-version');
    out.old_version = (await page.textContent(sel('engine-version'))).trim();
    await shot(page, 'engine-current');
    await host('cap', 'start', 'entry');
    await click(page, 'engine-check');
    const found = await until(async () => {
      for (const id of ['engine-available', 'engine-latest', 'engine-error']) if (await page.$(sel(id))) return id;
      return null;
    }, 120000, 'engine-check');
    if (found !== 'engine-available') throw new Error(`检查更新的结果是 ${found}：${await page.textContent('main')}`);
    out.new_version = (await page.textContent(sel('engine-new-version'))).trim();
    await text(page, tt('engine.install_note'));
    await shot(page, 'engine-available');
    await click(page, 'engine-install');
    out.states = [];
    const shotStates = new Set();
    out.result = await until(async () => {
      const p = await page.$(sel('engine-progress'));
      if (p) {
        const s = await p.getAttribute('data-state');
        if (s && out.states[out.states.length - 1] !== s) out.states.push(s);
        if (s && !shotStates.has(s)) {
          shotStates.add(s);
          await shot(page, 'engine-' + s);
        }
      }
      const r = await page.$(sel('engine-result'));
      return r ? r.getAttribute('data-state') : null;
    }, 300000, 'engine-result');
    out.result_text = await page.textContent(sel('engine-result'));
    await shot(page, 'engine-' + out.result);
    out.phone = await host('client_http');
    await host('cap', 'stop');
    if (process.env.EXPECT && out.result !== process.env.EXPECT) throw new Error(`结果是 ${out.result}：${out.result_text}`);
    await storage(page, '引擎升级');
  },

  /** 每天检查更新（§14.3、D97）：检查（privd ctl update-check，和每天的检查同一套规则）到隧道程序的安全更新以后，
   *  总览提示，"查看"打开引擎页：可用的版本、"安全更新"、上次检查直接显示（页面没有发 engine_check）；"系统"页那一行
   *  标"安全更新"。打开"安全更新自动安装"（只保存，引擎不重启），再检查一次就自动装上，引擎页写明是自动进行的，
   *  总览不再提示 */
  async updates() {
    const { page } = await open();
    await login(page);
    out.first = await host('update_check');
    await see(page, 'security-update');
    out.hint = (await page.textContent(sel('security-update'))).trim();
    await shot(page, 'overview-security-update');
    await click(page, 'security-update-open');
    await see(page, 'engine-available');
    out.security_mark = !!(await page.$(sel('engine-security')));
    await see(page, 'engine-last-check');
    out.last_check = (await page.textContent(sel('engine-last-check'))).trim();
    await shot(page, 'engine-security-update');
    await page.click('.back');
    await see(page, 'open-engine-update');
    out.row_mark = (await page.textContent(sel('open-engine-update'))).trim();
    out.auto_before = await page.isChecked(sel('auto-update'));
    const pid = (await host('status')).engine_pid;
    await page.check(sel('auto-update'));
    await text(page, tt('system.auto_update_on'));
    out.auto_view = (await host('view')).auto_update;
    out.pids = [pid, (await host('status')).engine_pid];
    await shot(page, 'system-auto-update');
    out.second = await host('update_check');
    await click(page, 'open-engine');
    out.result = await until(async () => {
      const r = await page.$(sel('engine-result'));
      return r ? r.getAttribute('data-state') : null;
    }, 300000, 'engine-result');
    await see(page, 'engine-auto');
    out.auto_note = (await page.textContent(sel('engine-auto'))).trim();
    await shot(page, 'engine-auto-' + out.result);
    out.engine_checks = out.posts.filter((p) => p.url.endsWith('/api/engine_check')).length;
    await tab(page, 'overview');
    await see(page, 'state-ok');
    await until(async () => !(await page.$(sel('security-update'))), 15000, '总览的安全更新提示消失');
    out.phone = await host('client_http');
    await storage(page, '检查更新');
  },

  /** 固件升级（§14.2、D96，虚拟机）：系统 → 固件 → 检查更新（经隧道）→ 安装 → 确认（设备重启、所有设备断网约 3 分钟、
   *  请勿断电、保留的数据和恢复默认的设置、重启后要输密码）→ 下载、校验、安装前检查（data-state，来自 privd 的状态，每一步
   *  截一张图）→ 写入并重启（页面显示重启的说明）。Python 等虚拟机重启、冷启动（host wait_reboot）以后：页面自己重新连上，
   *  口令模式下是解锁页（语言是设备上保留的），解锁以后总览上显示一次"已升级到 …"，点"确定"以后不再显示 */
  async firmware_upgrade() {
    const { page } = await open();
    await login(page);
    await tab(page, 'system');
    await click(page, 'open-firmware');
    await see(page, 'firmware-version');
    out.old_version = (await page.textContent(sel('firmware-version'))).trim();
    await shot(page, 'firmware-current');
    await host('cap', 'start');
    await click(page, 'firmware-check');
    const found = await until(async () => {
      for (const id of ['firmware-available', 'firmware-latest', 'firmware-error']) if (await page.$(sel(id))) return id;
      return null;
    }, 180000, 'firmware-check');
    if (found !== 'firmware-available') throw new Error(`检查更新的结果是 ${found}：${await page.textContent('main')}`);
    out.new_version = (await page.textContent(sel('firmware-new-version'))).trim();
    out.security = !!(await page.$(sel('firmware-security')));
    await shot(page, 'firmware-available');
    // 先确认：写明后果，取消就什么都不做
    await click(page, 'firmware-install');
    await see(page, 'firmware-confirm');
    for (const k of ['firmware.confirm_restart', 'firmware.confirm_offline', 'firmware.confirm_power', 'firmware.confirm_kept',
      'firmware.confirm_reset', 'firmware.confirm_unlock']) await text(page, tt(k));
    out.confirm_text = await page.textContent(sel('firmware-confirm'));
    await shot(page, 'firmware-confirm');
    await click(page, 'firmware-confirm-no');
    await gone(page, 'firmware-confirm');
    if ((await host('status')).firmware_upgrade?.state === 'downloading') throw new Error('取消以后开始了安装');
    await click(page, 'firmware-install');
    await click(page, 'firmware-confirm-yes');
    out.states = [];
    const shotStates = new Set();
    await until(async () => {
      const p = await page.$(sel('firmware-progress'));
      if (p) {
        const s = await p.getAttribute('data-state');
        if (s && out.states[out.states.length - 1] !== s) out.states.push(s);
        if (s && !shotStates.has(s)) {
          shotStates.add(s);
          await shot(page, 'firmware-' + s);
        }
      }
      return (await page.$(sel('firmware-rebooting'))) || (await page.$(sel('firmware-result')));
    }, 900000, 'firmware-rebooting');
    if (await page.$(sel('firmware-result'))) {
      throw new Error(`没有开始写入：${await page.textContent(sel('firmware-result'))}`);
    }
    await text(page, tt('firmware.rebooting'));
    out.rebooting_text = await page.textContent(sel('firmware-rebooting'));
    await shot(page, 'firmware-rebooting');
    // 下载、检查都做完了（写入已经开始）：上联口的抓包到这里
    await host('cap', 'stop');
    await host('wait_reboot');
    // 设备重新上线：口令模式，锁着 → 解锁页（页面自己每 2 秒问一次状态）
    await page.waitForSelector('input[type=password]', { timeout: 600000 });
    await text(page, tt('auth.locked_title'), 120000);
    await shot(page, 'firmware-unlock');
    await page.fill('input[type=password]', PASSWORD);
    await click(page, 'auth-submit');
    await page.waitForSelector('nav.tb', { timeout: 120000 });
    await tab(page, 'overview');
    await see(page, 'firmware-done', 60000);
    out.done_text = (await page.textContent(sel('firmware-done'))).trim();
    await shot(page, 'firmware-done');
    await click(page, 'firmware-done-ok');
    await gone(page, 'firmware-done');
    out.after_ack = (await host('status')).firmware_upgrade ?? null;
    // 系统页的固件一行是新版本
    await tab(page, 'system');
    await see(page, 'open-firmware');
    out.system_version = (await page.textContent(sel('open-firmware') + ' .val')).trim();  // 这一行左边是名称，右边是版本
    await storage(page, '固件升级');
  },

  /** 固件安装的确认对话框（§14.2、D96，虚拟机，设备绑定模式的升级）：系统 → 固件 → 检查更新（经隧道）→ 安装 →
   *  确认对话框。写明的后果和上面 firmware_upgrade 的一样，"重启后需输入管理员密码解锁"那一句只在口令模式下有：
   *  这里返回对话框的文字和有没有那一句，由测试判断。取消，不安装（安装由测试经 privd 发起，重启以后不经浏览器解锁） */
  async firmware_confirm() {
    const { page } = await open();
    await login(page);
    await tab(page, 'system');
    await click(page, 'open-firmware');
    await see(page, 'firmware-version');
    await click(page, 'firmware-check');
    const found = await until(async () => {
      for (const id of ['firmware-available', 'firmware-latest', 'firmware-error']) if (await page.$(sel(id))) return id;
      return null;
    }, 180000, 'firmware-check');
    if (found !== 'firmware-available') throw new Error(`检查更新的结果是 ${found}：${await page.textContent('main')}`);
    out.new_version = (await page.textContent(sel('firmware-new-version'))).trim();
    await click(page, 'firmware-install');
    await see(page, 'firmware-confirm');
    for (const k of ['firmware.confirm_restart', 'firmware.confirm_offline', 'firmware.confirm_power', 'firmware.confirm_kept',
      'firmware.confirm_reset']) await text(page, tt(k));
    out.confirm_text = await page.textContent(sel('firmware-confirm'));
    out.unlock_note = out.confirm_text.includes(tt('firmware.confirm_unlock'));
    await shot(page, 'firmware-confirm-device');
    await click(page, 'firmware-confirm-no');
    await gone(page, 'firmware-confirm');
    out.after_cancel = (await host('status')).firmware_upgrade ?? null;
    await storage(page, '固件安装的确认');
  },
  /** 固件升级没确认、回到了原来的系统（§14.5、D135，模拟环境）：测试已经演完"退回"，设备锁着。解锁以后总览上显示一次
   *  "固件升级未完成，已回到升级前的版本"和说明，"系统 → 固件"里是同一句；点总览上的"确定"以后不再显示 */
  async firmware_rolled_back() {
    const { page } = await open();
    await page.goto(BASE + '/');
    await page.waitForSelector('input[type=password]');
    await page.click(`[data-lang="${LANG}"]`);
    await text(page, tt('auth.locked_title'));
    await page.fill('input[type=password]', PASSWORD);
    await click(page, 'auth-submit');
    await page.waitForSelector('nav.tb', { timeout: 120000 });
    await see(page, 'firmware-rolled-back', 60000);
    out.notice = (await page.textContent(sel('firmware-rolled-back'))).trim();
    await shot(page, 'firmware-rolled-back');
    await tab(page, 'system');
    await click(page, 'open-firmware');
    await see(page, 'firmware-result');
    out.form_state = await page.getAttribute(sel('firmware-result'), 'data-state');
    out.form_text = (await page.textContent(sel('firmware-result'))).trim();
    out.form_rebooting = !!(await page.$(sel('firmware-rebooting')));
    await shot(page, 'firmware-form-rolled-back');
    await tab(page, 'overview');
    await click(page, 'firmware-rolled-back-ok');
    await gone(page, 'firmware-rolled-back');
    out.after_ack = (await host('status')).firmware_upgrade ?? null;
    await storage(page, '固件升级退回以后');
  },

  /** 只能手动刷写固件的型号（没有备用分区，D153，模拟环境）：系统 → 固件写明此型号不支持在线安装；检查到新版本时列出备份、
   *  下载、恢复三步，没有安装按钮 */
  async firmware_manual() {
    const { page } = await open();
    await login(page);
    await tab(page, 'system');
    await click(page, 'open-firmware');
    await see(page, 'firmware-version');
    await text(page, tt('firmware.check_note_manual'));
    await click(page, 'firmware-check');
    await see(page, 'firmware-available', 120000);
    out.new_version = (await page.textContent(sel('firmware-new-version'))).trim();
    out.security = !!(await page.$(sel('firmware-security')));
    out.steps = await page.$$eval(sel('firmware-manual') + ' li', (ls) => ls.map((l) => l.textContent.trim()));
    out.title = (await page.textContent(sel('firmware-manual') + ' p')).trim();
    out.install = !!(await page.$(sel('firmware-install')));
    await shot(page, 'firmware-manual');
    // 安全更新在总览上也提示，点进去是同一页
    await tab(page, 'overview');
    out.overview = (await page.textContent('main')).includes(out.new_version);
    await shot(page, 'overview-manual');
    await storage(page, '手动刷写的提示');
  },

  /** 没有能用的 TPM（D81）：向导第 1 步说明改用密码解锁、断电以后要输密码，初始化成口令模式；
   *  导入一个节点地址是 IP 的分享链接；系统页里设备绑定是灰的、写明原因 */
  async notpm_wizard() {
    const { page } = await open();
    await page.goto(BASE + '/');
    await text(page, tt('wizard.pw_title'));
    await see(page, 'no-tpm');
    await text(page, tt('wizard.no_tpm_text'));
    out.no_tpm = await page.textContent(sel('no-tpm'));
    await shot(page, 'wizard-1-no-tpm');
    const pw = await page.$$('input[type=password]');
    await pw[0].fill(PASSWORD);
    await pw[1].fill(PASSWORD);
    await click(page, 'init');
    await text(page, tt('wizard.wifi_title'));
    out.method = (await host('status')).unlock_method;
    await click(page, 'wifi-skip');
    await text(page, tt('wizard.import_title'), 60000);
    await host('cap', 'start', process.env.IMPORT_CAP || 'entry');
    await page.fill('textarea', process.env.IMPORT_LINK);
    await click(page, 'import-go');
    await wizardCheck(page, process.env.EXIT_SINGLE);
    out.phone = await host('client_http');
    await host('cap', 'stop');
    await tab(page, 'system');
    await click(page, 'open-password');
    await see(page, 'device-off');
    out.device_off = await page.textContent(sel('device-off'));
    out.device_radio_disabled = await page.$eval('#m-device', (e) => e.disabled);
    await shot(page, 'system-device-unavailable');
    await storage(page, '向导走完');
  },

  /** 设备绑定模式读不到 TPM 里的设备密钥（D81）：解锁页换成"自动解锁失败"，写明原因、管理员密码解不开；
   *  登录以后只给紧急清除。WIPE=1 时真的清除，回到首次启动向导 */
  async device_key_fail() {
    const { page } = await open();
    await page.goto(BASE + '/');
    await see(page, 'device-key-fail', 60000);
    await text(page, tt('auth.device_key_text'));
    out.page_text = await page.evaluate(() => document.body.innerText);
    await shot(page, 'unlock-device-key-fail');
    await page.fill('input[type=password]', PASSWORD);
    await click(page, 'auth-submit');
    await see(page, 'device-wipe');
    await shot(page, 'unlock-device-key-fail-signed-in');
    await click(page, 'device-wipe');
    await see(page, 'device-wipe-q');
    await shot(page, 'unlock-device-key-fail-wipe-confirm');
    if (process.env.WIPE === '1') {
      await click(page, 'device-wipe-yes');
      await text(page, tt('wizard.pw_title'), 30000);
      out.after = await host('status');
    }
    await storage(page, '自动解锁失败');
  },

  /** 订阅链接，不同意：什么都不发，页面回到可以重填的样子 */
  async wizard_no_consent() {
    const { page } = await open();
    await wizardStart(page);
    await uplinkDetour(page);
    await host('cap', 'start', 'none');
    const logs = await host('logs');
    await page.fill('textarea', process.env.SUB_DOMAIN);
    await click(page, 'import-go');
    await see(page, 'consent');
    await shot(page, 'wizard-3-consent');
    await click(page, 'consent-no');
    await gone(page, 'consent');
    await see(page, 'import-go');
    await sleep(3000);
    out.logs_changed = JSON.stringify(await host('logs')) !== JSON.stringify(logs);
    out.after = await host('status');
    await host('cap', 'stop');
    await storage(page, '不同意以后');
  },

  /** 口令模式：privd 重启以后页面变成解锁页（不用刷新）；输错和对的；另开一个浏览器是登录页，输错一样 */
  async unlock() {
    const { page } = await open();
    await login(page);
    await mark(page);
    await host('restart_privd');
    await text(page, tt('auth.locked_title'), 30000);
    out.locked_phone = await host('client_http');
    await shot(page, 'unlock');
    await page.fill('input[type=password]', 'wrong-password-1');
    await click(page, 'auth-submit');
    await see(page, 'auth-error');
    const wrongUnlock = await page.textContent(sel('auth-error'));
    await shot(page, 'unlock-wrong');
    await page.fill('input[type=password]', PASSWORD);
    await click(page, 'auth-submit');
    await see(page, 'state-ok', 60000);
    out.no_reload = await marked(page);
    out.unlocked_phone = await until(() => host('client_http'), 20000, '解锁以后手机能上网');
    await storage(page, '解锁以后');

    const b = await open();
    await b.page.goto(BASE + '/');
    await text(b.page, tt('auth.login_title'));
    await shot(b.page, 'login');
    await b.page.fill('input[type=password]', 'wrong-password-2');
    await click(b.page, 'auth-submit');
    await see(b.page, 'auth-error');
    out.wrong_same = wrongUnlock === (await b.page.textContent(sel('auth-error'))) && wrongUnlock === tt('auth.wrong');
    await shot(b.page, 'login-wrong');
    // 连续输错：回复越来越慢，页面只说"请稍等"，不说错了几次
    let sawWait = false;
    for (let i = 0; i < 4 && !sawWait; i++) {
      await b.page.fill('input[type=password]', `wrong-password-${i + 3}`);
      await click(b.page, 'auth-submit');
      sawWait = await b.page.waitForFunction((x) => document.body.innerText.includes(x), tt('auth.wait'), { timeout: 8000 })
        .then(() => true, () => false);
      await b.page.waitForSelector(`${sel('auth-submit')}:not([disabled])`, { timeout: 30000 });
    }
    out.saw_wait = sawWait;
    out.counter_shown = /\d+\s*(次|attempt)/i.test(await b.page.innerText('body'));
    await b.page.fill('input[type=password]', PASSWORD);
    await click(b.page, 'auth-submit');
    await see(b.page, 'state-ok', 60000);
    await storage(b.page, '登录以后');
  },

  /** 切换线路：进度和结果；切到一条健康检查过不去的线路，自动回滚，总览上说清楚 */
  async switch_line() {
    const { page } = await open();
    await login(page);
    await tab(page, 'lines');
    await see(page, 'switch-c1');
    await shot(page, 'lines');
    await click(page, 'switch-c1');
    await text(page, tt('lines.switching', { name: await lineName('c1') }), 5000).catch(() => out.notes.push('切换太快，没看到"正在切换"'));
    await text(page, tt('lines.switched', { name: await lineName('c1') }), 60000);
    await shot(page, 'lines-switched');
    out.after_switch = await until(async () => (await host('client_http')) === process.env.EXIT_SINGLE && process.env.EXIT_SINGLE, 15000, '换到单跳的出口');
    // 出口 VPS 停掉，再切到要经过它的多跳：检查不过，回滚到单跳
    await host('sim', 'stop-vps', 'b');
    await click(page, 'switch-c2');
    await text(page, tt('lines.rolled_back', { why: tt('code.health_check_failed') }), 90000);
    await shot(page, 'lines-rolled-back');
    out.after_rollback = await host('status');
    await tab(page, 'overview');
    await see(page, 'rollback');
    await shot(page, 'overview-rolled-back');
    await host('sim', 'start-vps', 'b');
    await tab(page, 'lines');
    await click(page, 'switch-c2');
    await text(page, tt('lines.switched', { name: await lineName('c2') }), 90000);
    out.back = await until(async () => (await host('client_http')) === process.env.EXIT_MULTI && process.env.EXIT_MULTI, 15000, '换回多跳');
    await storage(page, '切换以后');
  },

  /** 线路断了：不刷新页面就变成"已断网"，有下一步；恢复了也自己变回来。固定的节点断了说的是另一句话 */
  async line_down() {
    const { page } = await open();
    await login(page);
    await see(page, 'state-ok');
    await mark(page);
    await host('sim', 'stop-vps', 'b');
    await seeWhileUsed(page, 'state-down');
    await text(page, tt('code.line_down'));
    await see(page, 'goto-lines');
    await shot(page, 'overview-line-down');
    out.down_phone = await host('client_http');
    await host('sim', 'start-vps', 'b');
    await seeWhileUsed(page, 'state-ok');
    out.no_reload = await marked(page);
    await storage(page, '恢复以后');
  },

  /** 分流规则（D99）：当前线路是单跳（只经 VPS-A），规则交给多跳（经 VPS-B）。线路页底部进去；没有规则时有说明和
   *  "新建规则"；不合格的行说出行号、什么都不发；保存以后列表里有它，命中的网站经规则线路；规则线路断了，总览有提示，
   *  点它直接到分流页，规则上标着"线路连接失败"；恢复以后提示消失；删除以后回到空的样子 */
  async split() {
    out.line = await host('switch', 'c1');
    const { page } = await open();
    await login(page);
    await tab(page, 'lines');
    await see(page, 'split-count');
    out.count_before = await page.textContent(sel('split-count'));
    await click(page, 'open-split');
    await see(page, 'split-empty');
    await shot(page, 'split-empty');
    await click(page, 'split-first');
    await see(page, 'split-form');
    out.default_chain = await page.inputValue(sel('split-chain'));
    await page.fill(sel('split-name'), '视频');
    await page.selectOption(sel('split-chain'), 'c2');
    await page.fill(sel('split-names'), 'sfx.site.test\nbad name\nfull:full.site.test\nkeyword:kwmatch\nhttp://x/');
    const before = out.posts.length;
    await click(page, 'split-save');
    await text(page, tt('split.bad_names', { lines: '2' + tt('ref.sep') + '5' }));
    out.bad_posted = out.posts.slice(before).filter((p) => p.url.endsWith('/api/split_set')).length;
    await shot(page, 'split-bad');
    await page.fill(sel('split-names'), 'sfx.site.test\nfull:full.site.test\nkeyword:kwmatch');
    await page.fill(sel('split-cidrs'), '93.184.216.50');
    await click(page, 'split-save');
    await text(page, tt('split.saved'), 90000);
    await see(page, 'split-rule-1');
    await shot(page, 'split-list');
    out.saved = (await host('view')).split_rules;
    out.matched = await until(async () => (await host('http_to', 'a.sfx.site.test')) === process.env.EXIT_MULTI && process.env.EXIT_MULTI,
      15000, '命中的网站经规则线路');
    out.other = await host('http_to', 'www.site.test');
    // 规则线路断了：总览上提示，点它到分流页
    await host('sim', 'stop-vps', 'b');
    await tab(page, 'overview');
    await seeWhileUsed(page, 'split-down');
    out.down_state = (await host('status')).state;
    await see(page, 'state-ok');
    await shot(page, 'overview-split-down');
    await click(page, 'split-down-open');
    await see(page, 'split-down-rule-1');
    await shot(page, 'split-line-down');
    out.down_matched = await host('http_to', 'a.sfx.site.test');
    out.down_other = await host('http_to', 'www.site.test');
    await host('sim', 'start-vps', 'b');
    await until(async () => {
      await host('client_http');
      return !(await page.$(sel('split-down-rule-1')));
    }, 90000, '规则线路恢复');
    // 删除（在"更多操作"里，要确认）
    await click(page, 'more-split-rule-1');
    await click(page, 'split-delete-rule-1');
    await shot(page, 'split-delete');
    await click(page, 'split-delete-ok-rule-1');
    await text(page, tt('split.deleted'), 90000);
    await see(page, 'split-empty');
    out.after_delete = (await host('view')).split_rules ?? [];
    await click(page, 'split-back');
    await see(page, 'split-count');
    out.count_after = await page.textContent(sel('split-count'));
    await storage(page, '分流以后');
  },

  /** 导入订阅（先预览再导入）、固定用一个节点、改回自动、固定的节点断了、改名（引擎不重启）、删不掉时说清楚 */
  async nodes() {
    const { page } = await open();
    await login(page);
    await tab(page, 'nodes');
    await click(page, 'import-open');
    await page.fill('textarea', process.env.SUB_LINKS);
    await click(page, 'import-go');
    await see(page, 'preview', 60000);
    await shot(page, 'import-preview');
    await page.fill('input[name=group-name]', 'E2E 订阅');
    await click(page, 'import-apply');
    await text(page, tt('nodes.imported', { n: 2 }), 90000);
    await shot(page, 'nodes-imported');
    const v = await host('view');
    const g = v.groups.find((x) => x.name === 'E2E 订阅');
    out.group = g.id;
    // 固定用第二个节点
    await click(page, `group-open-${g.id}`);
    await shot(page, 'group');
    const second = g.nodes[1];
    await page.check(sel(`pin-${second.id}`));
    await text(page, tt('nodes.pinned_ok'), 60000);
    out.pinned = (await host('view')).groups.find((x) => x.id === g.id).pinned;
    await shot(page, 'group-pinned');
    // 删固定着的节点：拒绝，说清楚
    await page.click('.back');
    await click(page, `more-node-${second.id}`);
    await click(page, `del-${second.id}`);
    await text(page, tt('nodes.delete_node_q', { name: second.name, group: g.name }));
    await shot(page, 'node-delete-confirm');
    await click(page, `del-yes-${second.id}`);
    await text(page, tt('code.node_pinned'), 30000);
    out.refused_pinned = true;
    // 改回自动
    await click(page, `group-open-${g.id}`);
    await page.check('#pick-auto');
    await text(page, tt('nodes.auto_ok'), 60000);
    out.auto = (await host('view')).groups.find((x) => x.id === g.id);
    // 改名：引擎不重启
    const before = (await host('status')).engine_pid;
    await page.click('.back');
    await click(page, `more-node-${second.id}`);
    await click(page, `rename-${second.id}`);
    await page.fill(sel('rename-input'), '改过名的节点');
    await click(page, 'rename-save');
    await text(page, tt('nodes.renamed'), 30000);
    await text(page, '改过名的节点');
    out.rename_pids = [before, (await host('status')).engine_pid];
    // 删群组：线路还在用它，拒绝，说是哪条线路
    await click(page, `group-open-${g.id}`);
    await click(page, 'group-delete');
    await text(page, tt('nodes.delete_group_q', { name: g.name, n: g.nodes.length }));
    await shot(page, 'group-delete-confirm');
    await click(page, 'group-delete-yes');
    await text(page, tt('code.group_in_use'), 30000);
    out.group_refusal = await page.textContent(sel('nodes-msg'));
    await shot(page, 'group-delete-refused');
    await storage(page, '节点页以后');
  },

  /** 固定用一个节点，它断了：总览说"你固定用的节点连不上"，给两个下一步；改回自动就好了。
   *  群组里两个节点都在 VPS-A 上（REALITY 走 TCP 443，Hysteria2 走 UDP）：在骨干网上丢掉 TCP 443，只断 REALITY */
  async pinned_down() {
    const { page } = await open();
    await login(page);
    await tab(page, 'nodes');
    await click(page, 'import-open');
    await page.fill('textarea', process.env.SUB_LINKS);
    await click(page, 'import-go');
    await see(page, 'preview', 60000);
    await page.fill('input[name=group-name]', 'E2E 两个入口');
    // "导入后直接用它上网"：现在的线路能用，默认是关着的；打开它，导入完就切过去
    out.use_now_default = await page.isChecked('input[name=use-now]');
    await page.check('input[name=use-now]');
    await text(page, tt('import.use_now_on', { line: await lineName('c2') }));
    await shot(page, 'import-use-now');
    await click(page, 'import-apply');
    await text(page, tt('import.now_using', { n: 2 }), 120000);
    const v = await host('view');
    const g = v.groups.find((x) => x.name === 'E2E 两个入口');
    const chain = v.chains.find((c) => c.hops.length === 1 && c.hops[0].group === g.id);
    out.active_after_import = v.active_chain === chain.id;
    await click(page, `group-open-${g.id}`);
    const reality = g.nodes.find((n) => n.protocol === 'vless-reality');
    await page.check(sel(`pin-${reality.id}`));
    await text(page, tt('nodes.pinned_ok'), 60000);
    await tab(page, 'overview');
    await see(page, 'state-ok', 30000);
    await host('block_reality', 'on');
    await seeWhileUsed(page, 'state-down');
    await text(page, tt('code.pinned_line_down'));
    await see(page, 'goto-lines');
    await see(page, 'goto-nodes');
    await see(page, 'down-auto');
    out.down_import = !!(await page.$(sel('down-import')));
    await shot(page, 'overview-pinned-down');
    // "换一个节点"直接打开那个群组
    await click(page, 'goto-nodes');
    await see(page, 'group-pick');
    out.group_title = await page.textContent('h1');
    await tab(page, 'overview');
    // "改回自动"在总览上直接做
    await click(page, 'down-auto');
    await see(page, 'down-auto-msg');
    await text(page, tt('nodes.auto_ok'), 90000);
    await seeWhileUsed(page, 'state-ok');
    out.recovered = await host('status');
    out.phone = await until(() => host('client_http'), 20000, '改回自动以后能上网');
    await host('block_reality', 'off');
    await storage(page, '固定节点以后');
  },

  /** 断网保护中的下一步只给做得成的（J2）。当前线路的群组是订阅、线路断了：订阅经系统线路拉取（§11.5），全局模式下
   *  系统线路就是这条断了的线路，不给"更新订阅"（以前切换线路以后视图里的系统线路还是首次配置的那条，就给了）。
   *  隧道程序停了：原因在设备这一侧，说明对应的状态，不给切换线路、导入。群组页的订阅卡片上有用量和到期日 */
  /** 当前线路（REALITY 多跳 c3）断了（骨干网丢掉发往 VPS-A 的 TCP 443），照总览的建议导入别的节点（发现 46）。当前线路用不了，
   *  "导入后立即使用"默认打开，导入和改用新线路在同一个事务里，核对的是新线路：连不上的节点整个导入回退、什么都没加、
   *  仍是断网保护中；走 UDP 的 Hysteria2 节点导入以后就用上它，回到已保护 */
  async import_when_down() {
    const { page } = await open();
    await login(page);
    await see(page, 'state-ok', 60000);
    await host('block_reality', 'on');
    await seeWhileUsed(page, 'state-down');
    const groups = (await host('view')).groups.length;
    await tab(page, 'nodes');
    await click(page, 'import-open');
    await page.fill('textarea', process.env.DEAD_LINK);
    await click(page, 'import-go');
    await see(page, 'preview', 60000);
    out.use_now_default = await page.isChecked('input[name=use-now]');
    await click(page, 'import-apply');
    await text(page, tt('import.use_failed', { why: tt('code.health_check_failed') }), 120000);
    await shot(page, 'import-when-down-failed');
    out.after_dead = { added: (await host('view')).groups.length - groups, state: (await host('status')).state };
    await click(page, 'preview-cancel');
    await page.fill('textarea', process.env.HY2_LINK);
    await click(page, 'import-go');
    await see(page, 'preview', 60000);
    await click(page, 'import-apply');
    await text(page, tt('import.now_using', { n: 1 }), 120000);
    await tab(page, 'overview');
    await seeWhileUsed(page, 'state-ok');
    const v = await host('view');
    const chain = v.chains.find((c) => c.id === v.active_chain);
    out.after_good = {
      added: v.groups.length - groups,
      active_is_new: chain.hops.length === 1 && v.groups.find((g) => g.id === chain.hops[0].group)?.nodes.length === 1,
      state: (await host('status')).state,
      phone: await host('client_http'),
    };
    // 先前那次导入回退的提示，已被这次成功的导入取代
    out.stale_rollback = (await page.$(sel('rollback'))) !== null;
    await shot(page, 'import-when-down-ok');
  },

  async down_advice() {
    const gid = await host('sub_line');
    const { page } = await open();
    await login(page);
    await see(page, 'state-ok', 60000);
    await host('block_reality', 'on');
    await seeWhileUsed(page, 'state-down');
    await text(page, tt('code.line_down'));
    await text(page, tt('down.text'));
    await see(page, 'down-next');
    await see(page, 'goto-lines');
    const v = await host('view');
    const chain = v.chains.find((c) => c.id === v.active_chain);
    out.line_has_sub = chain.hops.some((h) => v.groups.find((g) => g.id === h.group)?.subscription);
    out.lines = { active: v.active_chain, system: v.system_chain };
    out.update_offered = !!(await page.$(sel(`down-update-${gid}`)));
    await shot(page, 'overview-sub-line-down');
    if (out.update_offered) throw new Error(`系统线路就是断了的这条，不该给"更新订阅"：${JSON.stringify(out.lines)}`);
    await host('block_reality', 'off');
    await seeWhileUsed(page, 'state-ok');
    // 订阅卡片：主机、更新时间、用量、到期日
    await tab(page, 'nodes');
    await click(page, `group-open-${gid}`);
    await see(page, 'sub-card');
    out.sub_line = await page.textContent(sel('sub-host'));
    out.usage = await page.textContent(sel('sub-usage'));
    out.expire = await page.textContent(sel('sub-expire'));
    await shot(page, 'group-sub-usage');
    // 隧道程序停了（privd ctl engine stop）
    await tab(page, 'overview');
    await host('engine', 'stop');
    await see(page, 'state-down', 30000);
    await text(page, tt('code.engine_stopped'));
    await text(page, tt('down.text_device'));
    await see(page, 'down-next');
    await see(page, 'down-device-next');
    out.device = {
      switch: !!(await page.$(sel('goto-lines'))),
      import: !!(await page.$(sel('down-import'))),
      line_text: (await page.innerText('body')).includes(tt('down.text')),
    };
    await shot(page, 'overview-engine-stopped');
    await host('engine', 'start');
    await seeWhileUsed(page, 'state-ok');
    await storage(page, '断网保护的下一步以后');
  },

  /** 订阅定时更新（D89）：定时检查发现一个新的风险类别（第一跳出现可识别的协议），变更等待确认。节点页的群组上
   *  有"查看变更"，点开就是手动更新的预览（写明原因），确认以后应用；群组里有定时更新的开关和上次检查的结果 */
  async sub_update() {
    const gid = await host('sub_held');
    const { page } = await open();
    await login(page);
    await tab(page, 'nodes');
    await see(page, `held-${gid}`);
    await text(page, tt('nodes.sub_held_chip'));
    await shot(page, 'nodes-sub-held');
    // 群组里：等待确认（写明确认前继续用原有节点）、开关（开着）、上次检查的结果
    await click(page, `group-open-${gid}`);
    await see(page, 'sub-held');
    await text(page, tt('nodes.sub_held'));
    await see(page, 'sub-last-check');
    out.last_held = await page.textContent(sel('sub-last-check'));
    out.auto_before = await page.isChecked(sel('sub-auto'));
    await shot(page, 'group-sub-held');
    // 查看变更：手动更新的预览，写明为什么等确认，确认以后应用
    await click(page, 'sub-held-review');
    await see(page, 'sub-diff', 60000);
    await see(page, 'sub-issue-entry_protocol_identifiable');
    await shot(page, 'sub-held-preview');
    await click(page, 'sub-apply');
    await text(page, tt('nodes.sub_applied'), 90000);
    await see(page, 'sub-card');
    await gone(page, 'sub-held');
    out.last_after = await page.textContent(sel('sub-last-check'));
    out.members = (await host('view')).groups.find((g) => g.id === gid).nodes.length;
    // 关掉定时更新：只保存
    const pid = (await host('status')).engine_pid;
    await page.uncheck(sel('sub-auto'));
    await text(page, tt('nodes.sub_auto_off'), 30000);
    out.auto_after = (await host('view')).groups.find((g) => g.id === gid).subscription.auto_update;
    out.pids = [pid, (await host('status')).engine_pid];
    await shot(page, 'group-sub-auto-off');
    await storage(page, '订阅更新以后');
  },

  /** 手动更新：看了预览以后机场又换了内容，按"应用变更"应用的是看过的那一份，不再拉取（D89 的返工 A） */
  async sub_confirm() {
    const gid = await host('sub_confirm', 'prepare');
    const { page } = await open();
    await login(page);
    await tab(page, 'nodes');
    await click(page, `group-open-${gid}`);
    await click(page, 'sub-check');
    await see(page, 'sub-diff', 60000);
    await text(page, 'R3');
    await shot(page, 'sub-confirm-preview');
    await host('sub_confirm', 'feed_b');
    await click(page, 'sub-apply');
    await text(page, tt('nodes.sub_applied'), 90000);
    out.result = await host('sub_confirm', 'result');
    await storage(page, '确认订阅更新以后');
  },

  /** 扫描二维码导入（D91）：图片在浏览器里识别，识别出来的文字放进输入框，用户自己点"识别"才发给设备。
   *  识别用的 jsQR 是单独的文件，选了图片才下载；干净的二维码、照片（大、转了角度、透视、噪点）、没有二维码的、
   *  不是图片的、太大的。发给设备的只有识别出来的文字（Python 查 posts） */
  async import_qr() {
    const { page } = await open();
    await login(page);
    await tab(page, 'nodes');
    await click(page, 'import-open');
    await page.waitForSelector(sel('import-qr'), { state: 'attached' });
    await shot(page, 'import-qr-start');
    out.chunk_before = out.requests.filter((u) => /\/assets\/jsQR-/.test(u));
    await page.setInputFiles(sel('import-qr'), path.join(QR_DIR, 'clean.png'));
    await see(page, 'qr-read', 30000);
    out.clean = await page.inputValue('textarea');
    out.chunk_after = out.requests.filter((u) => /\/assets\/jsQR-/.test(u));
    await shot(page, 'import-qr-read');
    await page.fill('textarea', '');
    await page.setInputFiles(sel('import-qr'), path.join(QR_DIR, 'photo.png'));
    out.photo = await until(async () => (await page.inputValue('textarea')) || null, 30000, '照片里的二维码');
    out.posts_before_check = out.posts.filter((p) => p.url.endsWith('/api/import')).length;
    await click(page, 'import-go');
    await see(page, 'preview', 60000);
    out.preview = await page.textContent(`${sel('preview')} h3`);
    await shot(page, 'import-qr-preview');
    await page.click(`${sel('preview')} .btns .btn:not(.pri)`);
    const err = async (want) => {
      await until(async () => (await page.$(sel('import-error'))) && (await page.textContent(sel('import-error'))) === want,
        30000, want);
      return want;
    };
    await page.setInputFiles(sel('import-qr'), path.join(QR_DIR, 'not-qr.png'));
    out.none = await err(tt('import.qr_none'));
    await shot(page, 'import-qr-none');
    await page.setInputFiles(sel('import-qr'), { name: 'photo.jpg', mimeType: 'image/jpeg', buffer: Buffer.from('not an image') });
    out.unreadable = await err(tt('import.qr_unreadable'));
    await page.setInputFiles(sel('import-qr'), { name: 'huge.jpg', mimeType: 'image/jpeg', buffer: Buffer.alloc(15 * 1024 * 1024 + 1) });
    out.too_large = await err(tt('import.qr_too_large', { mb: 15 }));
    await shot(page, 'import-qr-too-large');
    out.link = QR_LINK;
    out.fixture_bytes = ['clean.png', 'photo.png', 'not-qr.png'].map((f) => fs.statSync(path.join(QR_DIR, f)).size);
    await storage(page, '扫描二维码以后');
  },

  /** ECH（D117）：群组页的节点写明 ECH 和公共名称，群组页有说明；导入预览写明经 ECH 连接的节点和公共名称 */
  /** 第三批协议（L9，D121、D122）：粘贴要账号的 .ovpn，导入框下面出现账号栏，填了才识别、导入以后立即使用；
   *  "更多操作"里加 OpenConnect 节点（自签证书按指纹固定），检查、添加；只有 SOCKS5 节点的链接导入成群组，
   *  预览说只能放在第 2 跳及以后，没有"立即使用"开关 */
  async l9() {
    const { page } = await open();
    await login(page);
    await tab(page, 'nodes');
    await click(page, 'import-open');
    await page.fill('textarea', process.env.OVPN_TCP);
    await see(page, 'ovpn-account');
    await shot(page, 'import-ovpn-account');
    await page.fill('input[name=ovpn-user]', 'alice');
    await page.fill('input[name=ovpn-pass]', process.env.OVPN_PASSWORD);
    await click(page, 'import-go');
    await see(page, 'preview', 60000);
    out.ovpn_use_switch = await page.isVisible('input[name=use-now]');
    await page.check('input[name=use-now]');
    await shot(page, 'import-ovpn-preview');
    await click(page, 'import-apply');
    await text(page, tt('import.now_using', { n: 1 }), 120000);
    out.after_ovpn = await host('client_http');
    // OpenConnect
    await click(page, 'more-nodes');
    await click(page, 'oc-open');
    await see(page, 'oc-form');
    await page.fill('input[name=oc-server]', process.env.OC_SERVER);
    await page.fill('input[name=oc-user]', 'bob');
    await page.fill('input[name=oc-pass]', process.env.OC_PASSWORD);
    await page.fill('input[name=oc-pin]', process.env.OC_PIN);
    await page.fill('input[name=oc-name]', 'E2E AnyConnect');
    await shot(page, 'nodes-openconnect');
    await click(page, 'oc-check');
    await see(page, 'oc-preview', 60000);
    await shot(page, 'nodes-openconnect-preview');
    await click(page, 'oc-apply');
    await see(page, 'nodes-msg', 60000);
    out.oc_msg = (await page.textContent(sel('nodes-msg'))).trim();
    // 只做内层的 SOCKS5
    await click(page, 'import-open');
    await page.fill('textarea', process.env.SOCKS_LINK);
    out.socks_account_card = await page.isVisible(sel('ovpn-account'));
    await click(page, 'import-go');
    await see(page, 'preview', 60000);
    out.inner_notice = (await page.textContent(sel('preview-notice'))).trim();
    out.inner_use_switch = await page.isVisible('input[name=use-now]');
    await shot(page, 'import-inner-only-preview');
    await click(page, 'import-apply');
    await see(page, 'nodes-msg', 60000);
    out.inner_msg = (await page.textContent(sel('nodes-msg'))).trim();
    const v = await host('view');
    out.protocols = v.groups.flatMap((g) => g.nodes.map((n) => n.protocol));
    out.active_is_ovpn = v.chains.some((c) => c.id === v.active_chain && c.hops.length === 1
      && v.groups.find((g) => g.id === c.hops[0].group).nodes.some((n) => n.protocol === 'openvpn'));
  },

  async ech() {
    const { page } = await open();
    await login(page);
    await tab(page, 'nodes');
    await click(page, 'group-open-g-cdn');
    await see(page, 'ech-n-cdn');
    out.node = (await page.textContent(sel('ech-n-cdn'))).trim();
    out.note = (await page.textContent(sel('ech-note'))).trim();
    await shot(page, 'group-ech');
    await page.click('.back');
    await click(page, 'import-open');
    await page.fill('textarea', process.env.ECH_INPUT);
    await click(page, 'import-go');
    await see(page, 'preview', 60000);
    out.preview = (await page.textContent(sel('preview-ech'))).trim();
    await shot(page, 'import-ech-preview');
  },

  /** 系统页改 WiFi：改了以后没人从新 WiFi 连回来，自动改回去，页面上说一声 */
  async wifi() {
    const { ctx, page } = await open();
    await login(page);
    await tab(page, 'system');
    await click(page, 'open-wifi');
    await shot(page, 'system-wifi');
    await page.fill('input[name=ssid]', 'Typo-E2E_nomap');
    await page.fill('input[name=wifi-password]', 'typo-pass-123');
    await click(page, 'wifi-save');
    await text(page, tt('wifi.sent_title'));
    // 用户连不上新 WiFi：这个浏览器不再发任何请求（关掉页面）
    await ctx.close();
    out.applied = await until(async () => (await host('wifi')).ssid === 'Typo-E2E_nomap', 15000, '新 WiFi 生效');
    out.reverted = await until(async () => {
      const w = await host('wifi');
      return w.notice === 'wifi_reverted' && w;
    }, 30000, '没人连回来，改回原来的 WiFi');
    const b = await open();
    await login(b.page);
    await see(b.page, 'wifi-notice');
    await text(b.page, tt('code.wifi_reverted'));
    await shot(b.page, 'overview-wifi-reverted');
    await tab(b.page, 'system');
    await click(b.page, 'open-wifi');
    await text(b.page, tt('code.wifi_reverted'));
    await storage(b.page, 'WiFi 以后');
  },

  /** 紧急断网：确认以后手机上不了网、查不到名字，上联口上没有手机的包；页面照样打得开，在页面上恢复 */
  async lockdown() {
    const { page } = await open();
    await login(page);
    await click(page, 'lockdown-on');
    await see(page, 'lockdown-confirm');
    await shot(page, 'lockdown-confirm');
    await host('cap', 'start', 'entry');
    await click(page, 'lockdown-yes');
    await see(page, 'state-lockdown');
    await shot(page, 'overview-lockdown');
    out.during = await host('blocked');
    await page.reload();
    await see(page, 'state-lockdown');
    await click(page, 'lockdown-off');
    await see(page, 'state-ok', 60000);
    out.after = await until(() => host('client_http'), 20000, '恢复上网');
    await host('cap', 'stop');
    await storage(page, '断网以后');
  },

  /** 紧急清除：按住不到 3 秒松手什么都不发生；按满 3 秒清除，不用密码，页面回到向导 */
  async wipe() {
    const { page } = await open();
    await login(page);
    await tab(page, 'system');
    await click(page, 'open-wipe');
    await shot(page, 'wipe');
    const btn = await page.$(sel('wipe-hold'));
    const box = await btn.boundingBox();
    await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
    await page.mouse.down();
    await sleep(1200);
    await shot(page, 'wipe-holding');
    await page.mouse.up();
    await sleep(2500);
    out.short_hold = await host('status');
    await page.mouse.down();
    await sleep(3400);
    await page.mouse.up();
    await text(page, tt('wizard.pw_title'), 30000);
    out.after = await host('status');
    await shot(page, 'after-wipe');
    await storage(page, '清除以后');
  },

  /** 换语言：马上换，存在设备上；重新打开页面、换一个浏览器都还是这个语言 */
  async language() {
    const other = LANG === 'zh' ? 'en' : 'zh';
    const { page } = await open();
    await login(page);
    await tab(page, 'system');
    await page.click(`[data-lang="${other}"]`);
    await text(page, tt('tab.overview', {}, other));
    out.device = (await host('status')).language;
    await shot(page, 'system-language');
    await page.reload();
    await text(page, tt('tab.overview', {}, other));
    out.title = await page.title();
    const b = await open(LANG); // 浏览器的语言是原来那个；设备上存的优先
    await b.page.goto(BASE + '/');
    await text(b.page, tt('auth.login_title', {}, other));
    await tab(page, 'system');
    await page.click(`[data-lang="${LANG}"]`);
    await text(page, tt('tab.overview'));
    out.device_back = (await host('status')).language;
    await storage(page, '换语言以后');
  },

  /** 会话没了（Cookie 被清掉、过期）：当前页面上盖一层登录，登录后刚才填的东西还在。
   *  privweb 重启：顶上说"正在重新连接"，回来以后自己好 */
  async session() {
    const { ctx, page } = await open();
    await login(page);
    await tab(page, 'lines');
    await click(page, 'line-new');
    await page.fill('input[name=line-name]', '没保存的线路名');
    await ctx.clearCookies();
    await text(page, tt('auth.again_text'), 15000);
    await shot(page, 'login-overlay');
    await page.fill('.overlay input[type=password]', PASSWORD);
    await page.click(`.overlay ${sel('auth-submit')}`);
    await page.waitForSelector('.overlay', { state: 'detached' });
    out.kept = await page.inputValue('input[name=line-name]');
    await host('privweb', 'stop');
    await see(page, 'offline', 15000);
    await shot(page, 'reconnecting');
    await host('privweb', 'start');
    await gone(page, 'offline', 30000);
    out.kept_after_restart = await page.inputValue('input[name=line-name]');
    await storage(page, '重新连上以后');
  },

  /** 每一屏、每一种状态都截一张图（两种语言各跑一次）。只做轻的检查，重的检查在上面的流程里 */
  async screens() {
    const { ctx, page } = await open();
    await login(page);
    await see(page, 'state-ok');
    await shot(page, 'overview');
    // 线路
    await tab(page, 'lines');
    await see(page, 'line-c2');
    await shot(page, 'lines');
    // 编辑、删除在"更多操作"里（D100）：其他线路的菜单有编辑、删除，当前线路（c2）的只有编辑
    await click(page, 'more-line-c1');
    await see(page, 'line-delete-c1');
    await shot(page, 'lines-more');
    await page.keyboard.press('Escape');
    await click(page, 'more-line-c2');
    await see(page, 'line-edit-c2');
    if (await page.$(sel('line-delete-c2'))) throw new Error('当前线路的菜单里不该有删除');
    await click(page, 'line-edit-c2');
    await shot(page, 'line-edit');
    await page.click('.back');
    await click(page, 'line-new');
    await shot(page, 'line-new');
    await page.click('.back');
    // 节点
    await tab(page, 'nodes');
    await see(page, 'group-g-entry');
    await shot(page, 'nodes');
    await click(page, 'group-open-g-entry');
    await shot(page, 'group');
    await page.click('.back');
    await click(page, 'more-node-vpsa');
    await shot(page, 'node-more');
    await click(page, 'rename-vpsa');
    await shot(page, 'node-rename');
    await tab(page, 'overview');
    await tab(page, 'nodes');
    await click(page, 'more-node-vpsa');
    await click(page, 'del-vpsa');
    await shot(page, 'node-delete-confirm');
    await page.keyboard.press('Escape');
    await tab(page, 'overview');
    await tab(page, 'nodes');
    await click(page, 'import-open');
    await shot(page, 'import');
    await page.fill('textarea', process.env.SUB_LINKS);
    await click(page, 'import-go');
    await see(page, 'preview', 60000);
    await shot(page, 'import-preview');
    await page.click(`${sel('preview')} .btns .btn:not(.pri)`);
    // 跳过的多了就折起来
    const naive = [1, 2, 3].map((i) => `naive+https://x:y@1.2.3.${i}:443#N${i}`).join('\n');
    await page.fill('textarea', process.env.SUB_LINKS + '\n' + naive);
    await click(page, 'import-go');
    await see(page, 'skipped-more', 60000);
    await shot(page, 'import-preview-skipped');
    await click(page, 'skipped-more');
    await shot(page, 'import-preview-skipped-open');
    await page.click(`${sel('preview')} .btns .btn:not(.pri)`);
    // 订阅：导入一个，看它的更新
    await page.fill('textarea', process.env.SUB_BASE64);
    await click(page, 'import-go');
    await see(page, 'preview', 60000);
    await page.fill('input[name=group-name]', 'E2E');
    await page.uncheck('input[type=checkbox]');
    await click(page, 'import-apply');
    await see(page, 'nodes-msg', 90000);
    const g = (await host('view')).groups.find((x) => x.name === 'E2E');
    await click(page, `group-open-${g.id}`);
    await shot(page, 'group-subscription');
    await click(page, 'sub-check');
    await see(page, 'sub-diff', 60000);
    await shot(page, 'subscription-update');
    await page.click('.back');
    // 系统
    await tab(page, 'system');
    await see(page, 'fingerprint');
    await text(page, ':');
    await shot(page, 'system');
    await click(page, 'lock-now');
    await see(page, 'lock-confirm');
    await shot(page, 'system-lock-confirm');
    await page.click(`${sel('lock-confirm')} .btn:not(.dng)`);
    await click(page, 'open-password');
    await shot(page, 'system-password');
    await page.click('.back');
    await click(page, 'open-uplink');
    await shot(page, 'system-uplink');
    await page.check('input[value=static]');
    await shot(page, 'system-uplink-static');
    await page.check('input[value=pppoe]');
    await shot(page, 'system-uplink-pppoe');
    await page.click('.back');
    await click(page, 'open-wifi');
    await shot(page, 'system-wifi');
    await page.click('.back');
    await click(page, 'open-wipe');
    await shot(page, 'wipe');
    await page.click('.back');
    // 总览的各种状态
    await tab(page, 'overview');
    await click(page, 'lockdown-on');
    await shot(page, 'lockdown-confirm');
    await click(page, 'lockdown-yes');
    await see(page, 'state-lockdown');
    await shot(page, 'overview-lockdown');
    await click(page, 'lockdown-off');
    await see(page, 'state-ok', 60000);
    await host('uplink', 'down');
    await see(page, 'state-nouplink', 30000);
    await shot(page, 'overview-no-uplink');
    await host('uplink', 'up');
    await see(page, 'state-ok', 60000);
    await host('emergency', 'on');
    // 紧急状态下所有会话作废（privd），页面上盖一层登录；底下照样看得到发生了什么
    await see(page, 'state-emergency', 30000);
    await text(page, tt('auth.again_text'), 15000);
    await shot(page, 'overview-emergency-login');
    await page.fill('.overlay input[type=password]', PASSWORD);
    await page.click(`.overlay ${sel('auth-submit')}`);
    await page.waitForSelector('.overlay', { state: 'detached' });
    await see(page, 'state-emergency');
    await shot(page, 'overview-emergency');
    await host('emergency', 'off');
    await click(page, 'recover');
    await see(page, 'state-ok', 60000);
    out.recovered = await until(() => host('client_http'), 20000, '检查并恢复以后能上网');
    await host('sim', 'stop-vps', 'b');
    await seeWhileUsed(page, 'state-down');
    await shot(page, 'overview-line-down');
    await host('sim', 'start-vps', 'b');
    await seeWhileUsed(page, 'state-ok');
    // 配置事务进行中：先换到单跳、停掉出口 VPS，再切到要经过它的多跳——健康检查要试几次才放弃，
    // 这几秒总览上是"正在应用配置"（只在赶上的时候截图）；然后回滚，总览上说清楚
    await tab(page, 'lines');
    await click(page, 'switch-c1');
    await text(page, tt('lines.switched', { name: await lineName('c1') }), 60000);
    await host('sim', 'stop-vps', 'b');
    await click(page, 'switch-c2');
    await tab(page, 'overview');
    await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
    const busy = await see(page, 'state-busy', 8000).then(() => shotWhile(page, 'overview-applying', 'state-busy'), () => false);
    if (!busy) out.notes.push('没赶上"正在应用配置"');
    await see(page, 'rollback', 90000);
    await shot(page, 'overview-rolled-back');
    await host('sim', 'start-vps', 'b');
    await tab(page, 'lines');
    await click(page, 'switch-c2');
    await text(page, tt('lines.switched', { name: await lineName('c2') }), 90000);
    // 连不上、会话没了、锁着
    await host('privweb', 'stop');
    await see(page, 'offline', 15000);
    await shot(page, 'reconnecting');
    await host('privweb', 'start');
    await gone(page, 'offline', 30000);
    await ctx.clearCookies();
    await text(page, tt('auth.again_text'), 15000);
    await shot(page, 'login-overlay');
    await host('restart_privd');
    await text(page, tt('auth.locked_title'), 30000);
    await shot(page, 'unlock');
    await page.fill('input[type=password]', 'wrong-password-1');
    await click(page, 'auth-submit');
    await see(page, 'auth-error');
    await shot(page, 'unlock-wrong');
    await page.fill('input[type=password]', PASSWORD);
    await click(page, 'auth-submit');
    await page.waitForSelector('nav.tb', { timeout: 60000 });
    await tab(page, 'overview');
    await see(page, 'state-ok', 60000);
    const b = await open();
    await b.page.goto(BASE + '/');
    await text(b.page, tt('auth.login_title'));
    await shot(b.page, 'login');
    // 最窄的手机（320）和桌面：每一页都不横着溢出
    out.overflow = [];
    for (const [w, hgt] of [[320, 640], [1280, 800]]) {
      await page.setViewportSize({ width: w, height: hgt });
      for (const t of ['overview', 'lines', 'nodes', 'system']) {
        await tab(page, t);
        await page.waitForTimeout(150);
        const sw = await page.evaluate(() => document.documentElement.scrollWidth);
        if (sw > w) out.overflow.push(`${w}:${t}:${sw}`);
        if (t === 'overview' || w === 320) await shot(page, `${t}-${w}px`);
      }
    }
    await page.setViewportSize({ width: 390, height: 844 });
    // 深色模式（D100，跟随系统设置）：四页各截一张，记下页面的底色
    await page.emulateMedia({ colorScheme: 'dark' });
    out.dark_bg = [];
    for (const t of ['overview', 'lines', 'nodes', 'system']) {
      await tab(page, t);
      await page.waitForTimeout(150);
      out.dark_bg.push(await page.evaluate(() => getComputedStyle(document.body).backgroundColor));
      await shot(page, `${t}-dark`);
    }
    await page.emulateMedia({ colorScheme: 'light' });
    await storage(page, '截图以后');
  },

  /** 新设备的时钟慢了半小时（开机以来未校准）：初始化以后向导按浏览器的时间校准，说一句（D85） */
  async clock_wizard() {
    await host('clock', 'skew', -30 * 60000);
    const { page } = await open();
    await wizardStart(page);
    await see(page, 'clock-calibrated');
    await text(page, tt('time.calibrated'));
    await shot(page, 'wizard-2-wifi-clock');
    out.clock = (await host('status')).clock;
    await storage(page, '校准以后');
  },

  /** 线路断了、设备的时钟又和浏览器差很多（开机以来未校准）：总览上提示，一个按钮按浏览器的时间校准（D85） */
  async port_held() {
    // 有线口 lan1 上插了一台发地址的路由器（光猫插错了口）：总览上提示口已隔离和怎么处理；拿走以后提示消失
    const { page } = await open();
    await login(page);
    await see(page, 'state-ok');
    await host('wired', 'rogue');
    await see(page, 'port-held-lan1', 30000);
    out.hint = await page.textContent(sel('port-held-lan1'));
    await shot(page, 'overview-port-held');
    out.held = (await host('view')).ports.find((p) => p.dev === 'lan1');
    // 系统页的网口一栏：角色固定、只显示（D108）；隔离着的口标"已隔离"，上联口标是否接通
    await tab(page, 'system');
    await see(page, 'port-state-lan1');
    out.system = {};
    for (const d of ['eth0', 'lan1']) out.system[d] = (await page.textContent(sel('port-state-' + d))).trim();
    out.port_hint = await page.textContent(sel('port-hint'));
    await shot(page, 'system-ports-held');
    await tab(page, 'overview');
    await host('wired', 'clear');
    await gone(page, 'port-held-lan1', 30000);
    // 提示在口离开"已隔离"时就消失；重新检测通过以后放开
    out.after = await until(async () => {
      const p = (await host('view')).ports.find((q) => q.dev === 'lan1');
      return p.state === 'open' && p;
    }, 30000, 'lan1 放开');
  },

  /** 向导里遇到网页登录（§6.9）：同意首次联网以后加密 DNS 被登录网关挡着，检测出要登录：导入暂停，显示"此网络需要
   *  网页登录"；在这台设备上登录、打开登录页、登录 → "网页登录已完成"，"继续导入"（不用再同意一次）以后照常走完 */
  async wizard_portal() {
    const { page } = await open();
    await wizardStart(page);
    await click(page, 'wifi-skip');
    await text(page, tt('wizard.import_title'), 15000);
    await host('portal', 'gate');
    await page.fill('textarea', process.env.SUB_DOMAIN);
    await click(page, 'import-go');
    await see(page, 'consent');
    await click(page, 'consent-yes');
    await see(page, 'portal', 90000);
    out.card = await page.textContent(sel('portal'));
    await shot(page, 'wizard-3-portal');
    await click(page, 'portal-open');
    await see(page, 'portal-window', 15000);
    await portalLogin(page);
    await see(page, 'portal-retry', 30000);
    out.retry = await page.textContent(sel('portal-retry'));
    await shot(page, 'wizard-3-portal-done');
    await click(page, 'portal-retry-go');
    await wizardCheck(page, process.env.EXIT_SINGLE);
    out.phone = await host('client_http');
    await storage(page, '向导走完');
  },

  async portal_login() {
    // 需要网页登录的上联（§6.9、D114）：ISP 一侧装着登录网关，线路不通，检测查出要登录。总览上说明此网络需要网页登录、
    // 登录的代价；在这台设备上登录 → 窗口打开 → 新标签页打开登录页（浏览器先试 https 也没关系）→ 登录 →
    // 下一次检测成功，窗口自己关掉、卡片消失，线路恢复
    out.detected = await host('portal', 'on', process.env.PORTAL_443 || 'reset');
    const { page } = await open();
    await login(page);
    await see(page, 'portal', 30000);
    out.card = await page.textContent(sel('portal'));
    await shot(page, 'overview-portal');
    await click(page, 'portal-open');
    await see(page, 'portal-window', 15000);
    out.window = await page.textContent(sel('portal'));
    out.href = await page.getAttribute(sel('portal-page'), 'href');
    out.opened = (await host('status')).portal;
    await shot(page, 'overview-portal-window');
    await portalLogin(page);
    await gone(page, 'portal', 60000);
    await seeWhileUsed(page, 'state-ok');
    out.after = (await host('status')).portal;
    await shot(page, 'overview-portal-done');
    await storage(page, 'after-portal');
  },

  /** 总览和 WiFi 上联（§6.8）：网线拿不到地址、这台设备能做 WiFi 上联时，总览给"改用 WiFi 上联"，点了直接是系统页
   *  上联方式的 WiFi 一栏；用 WiFi 上联、记住的网络不在附近时，检查项和下一步按 WiFi 说（网线、手动地址那些不出现）；
   *  网络回到附近以后设备自己连上 */
  async wlup_overview() {
    const { page } = await open();
    await login(page);
    await see(page, 'state-ok');
    await host('uplink', 'down');
    await see(page, 'state-nouplink', 30000);
    out.wired_checks = await page.textContent(sel('nouplink-checks'));
    await see(page, 'nouplink-wifi-alt');
    await shot(page, 'overview-nouplink-wifi-alt');
    await click(page, 'nouplink-wifi-alt');
    await see(page, 'wlup-nets', 30000);
    out.alt_tab = await page.getAttribute(sel('uplink-kind-wifi'), 'aria-pressed');
    await host('uplink', 'up');
    await page.click(sel('wlup-net-' + process.env.WL_SECURE) + ' button');
    await page.fill(sel('wlup-key'), process.env.WL_KEY);
    await click(page, 'wlup-connect');
    await see(page, 'wlup-current', 120000);
    await until(async () => (await host('client_http'), (await host('status')).state === 'protected'), 120000, 'WiFi 上联以后已保护');
    // 记住的网络不在附近（附近只有一个没记住的）
    await host('air', 'office');
    await tab(page, 'overview');
    await see(page, 'state-nouplink', 120000);
    out.wifi_text = await page.textContent(sel('nouplink-text'));
    out.wifi_checks = await page.textContent(sel('nouplink-checks'));
    out.manual_shown = (await page.$(sel('nouplink-manual'))) !== null;
    await shot(page, 'overview-wlup-down');
    await click(page, 'nouplink-wifi');
    await see(page, 'wlup-nets', 30000);
    out.pick_tab = await page.getAttribute(sel('uplink-kind-wifi'), 'aria-pressed');
    await shot(page, 'overview-wlup-down-pick');
    // 网络回到附近：自己连上，回到已保护（断着时线路检查要有客户端流量）
    await host('air', 'lobby', 'cafe', 'office');
    await tab(page, 'overview');
    await until(async () => (await host('client_http'), (await host('status')).state === 'protected'), 180000, '网络回来以后已保护');
    await see(page, 'state-ok', 30000);
    out.after = (await host('view')).wlup;
  },

  /** 向导里只有 WiFi（§6.8）：网线拿不到地址，上联这一步切到 WiFi、扫描、连上以后自己进入导入这一步。
   *  网线那一栏的"手动设置"只给手动地址和拨号上网（自动获取另有"重新自动获取"按钮） */
  async wlup_wizard() {
    const { page } = await open();
    await wizardStart(page);
    await host('uplink', 'down');
    await click(page, 'wifi-skip');
    await text(page, tt('wizard.uplink_wait_title'), 5000);
    await text(page, tt('wizard.uplink_title'), 40000);
    out.manual_dhcp = (await page.$('#up-dhcp')) !== null;
    out.manual_static = (await page.$('#up-static')) !== null;
    await shot(page, 'wizard-3-uplink');
    await click(page, 'uplink-kind-wifi');
    await see(page, 'wlup-nets', 30000);
    await shot(page, 'wizard-3-uplink-wifi');
    await page.click(sel('wlup-net-' + process.env.WL_SECURE) + ' button');
    await page.fill(sel('wlup-key'), process.env.WL_KEY);
    await click(page, 'wlup-connect');
    await text(page, tt('wizard.import_title'), 120000);
    await shot(page, 'wizard-3-import-after-wifi');
    out.wlup = (await host('view')).wlup;
  },

  /** IPv6 上联（§6.10）：总览"本设备"一行写明经 IPv6、经 NAT64。模拟环境的内核没有 IPv6，这里改写状态的回复
   *  （状态里的 uplink_family 由虚拟机的 test_vm_ipv6.py 检查） */
  /** 总览上每一跳的延迟和当前吞吐（§12.2、D129）：客户端一直在下载（测试在浏览器外面开着），两跳都显示延迟；
   *  第二次询问以后显示当前吞吐，下载不是 0 */
  async hop_stats() {
    const { page } = await open();
    await login(page);
    await see(page, 'state-ok');
    const hops = () => page.$$eval('li[data-test^="hop-"] .hs', (els) => els.map((e) => e.textContent.trim()));
    out.hops = await until(async () => {
      const h = await hops();
      return h.length === 2 && h.every((x) => / ms$/.test(x)) && h;
    }, 30000, '每一跳的延迟');
    out.throughput = await until(async () => {
      const el = await page.$(sel('throughput'));
      const v = el && (await el.textContent()).trim();
      return v && !v.startsWith('↓ 0 ') && v;
    }, 20000, '当前吞吐');
    await shot(page, 'overview-hop-stats');
  },

  async new_exit() {
    // 更换出口 IP（D130）：出口群组有两个节点时总览上有这一项；点了以后出口 IP 换了，说明群组固定在新节点上
    const { page } = await open();
    await login(page);
    await see(page, 'state-ok');
    const ip = async () => (await page.textContent(sel('overview-exit-ip'))).trim();
    out.before = await ip();
    await page.click(sel('new-exit'));
    out.msg = await until(async () => {
      const el = await page.$(sel('new-exit-msg'));
      const v = el && (await el.textContent()).trim();
      return v && v !== tt('common.applying') && v;
    }, 120000, '更换出口的结果');
    await see(page, 'state-ok');
    out.after = await until(async () => {
      const v = await ip();
      return v !== out.before && v;
    }, 30000, '新的出口 IP');
    await shot(page, 'overview-new-exit');
  },

  async devices() {
    // 设备页（D131）：总览上"在线设备"一行进去。手机（浏览器所在的设备）标"当前设备"，详情里没有拉黑；
    // 电脑（PC_MAC）改名、拉黑（先确认），拉黑后在"已拉黑"里、上不了网；取消拉黑后回到在线
    const { page } = await open();
    await login(page);
    await see(page, 'state-ok');
    const pcMac = process.env.PC_MAC;
    // 模拟环境里之前的测试可能用别的 MAC 发过帧（5 分钟内还算在线）：至少手机和电脑两台
    out.count = await until(async () => {
      const v = (await page.textContent(sel('overview-devices-n'))).trim();
      const n = Number((v.match(/\d+/) || ['0'])[0]);
      return n >= 2 && v === tt('overview.devices_n', { n }) && v;
    }, 20000, '在线设备的台数');
    await click(page, 'overview-devices');
    const rows = () => page.$$eval('[data-test="device-row"]', (els) => els.map((e) => ({
      mac: e.dataset.mac, text: e.textContent.trim(), self: !!e.querySelector('[data-test="device-this"]'),
    })));
    out.rows = await until(async () => {
      const r = await rows();
      return r.some((x) => x.mac === pcMac) && r.some((x) => x.self) && r;
    }, 30000, '两台在线设备');
    await shot(page, 'devices');
    const phone = out.rows.find((r) => r.self);
    await page.click(`[data-test="device-row"][data-mac="${phone.mac}"]`);
    await see(page, 'device-detail');
    out.self_hint = (await page.textContent(sel('device-self'))).trim();
    out.self_block = !!(await page.$(sel('device-block')));
    await click(page, 'device-back');
    await page.click(`[data-test="device-row"][data-mac="${pcMac}"]`);
    await see(page, 'device-detail');
    await page.fill(sel('device-name'), 'Study PC');
    await click(page, 'device-name-save');
    out.renamed = await until(async () => {
      const el = await page.$(sel('devices-msg'));
      return el && (await el.textContent()).trim();
    }, 30000, '改名的结果');
    await click(page, 'device-block');
    await see(page, 'device-block-confirm');
    await shot(page, 'device-block-confirm');
    await click(page, 'device-block-yes');
    await see(page, 'devices-blocked');
    out.blocked_msg = (await page.textContent(sel('devices-msg'))).trim();
    out.blocked = (await page.textContent(sel('devices-blocked'))).trim();
    out.pc_blocked = await host('pc_http');
    await shot(page, 'devices-blocked');
    await click(page, 'device-unblock');
    await gone(page, 'devices-blocked');
    out.unblocked_msg = (await page.textContent(sel('devices-msg'))).trim();
    out.pc_unblocked = await until(() => host('pc_http'), 20000, '电脑重新上网');
    out.pc_row = await until(async () => {
      const r = (await rows()).find((x) => x.mac === pcMac);
      return r && r.text;
    }, 20000, '电脑回到在线');
    await click(page, 'devices-back');
    await see(page, 'state-ok');
  },

  /** 给设备指定线路（D148）：当前线路 c1，给打开管理界面的手机选 c3（REALITY 多跳）。选项、没改时不能保存、保存以后的说明、
   *  列表和详情里的线路；"检查当前设备"和那条线路的出口比；删这条线路时写明是哪台设备；线路断了时总览和详情写明，
   *  "查看设备"打开设备页；改回跟随 */
  async device_line() {
    const { page } = await open();
    await login(page);
    await see(page, 'state-ok');
    out.line = await host('switch', 'c1');
    await click(page, 'overview-devices');
    await see(page, 'devices-online');
    const phone = () => page.$('[data-test="device-row"]:has([data-test="device-this"])');
    const msg = (want) => until(async () => {
      const el = await page.$(sel('devices-msg'));
      const v = el && (await el.textContent()).trim();
      return v && v !== tt('common.applying') && (!want || v.includes(want)) && v;
    }, 60000, '指定线路的结果');
    await (await until(phone, 20000, '列表里的手机')).click();
    await see(page, 'device-line-form');
    // 刚从别处切换了当前线路：等页面自己刷新到
    out.options = await until(async () => {
      const o = await page.$$eval(`${sel('device-line')} option`, (els) => els.map((e) => [e.value, e.textContent.trim()]));
      return o.some(([v, x]) => v === 'c1' && x.endsWith(tt('lines.in_use'))) && o;
    }, 20000, '选项里的当前线路');
    out.first = [await page.inputValue(sel('device-line')), await page.$eval(sel('device-line-save'), (e) => e.disabled)];
    out.before = await host('client_http');
    await page.selectOption(sel('device-line'), 'c3');
    await shot(page, 'device-line');
    await click(page, 'device-line-save');
    out.saved = await msg();
    out.now = (await page.textContent(sel('device-line-now'))).trim();
    out.after = await host('client_http');
    await page.fill(sel('device-name'), 'My phone');
    await click(page, 'device-name-save');
    out.renamed = await msg(tt('devices.renamed'));
    out.model = await host('saved_devices');
    await click(page, 'device-back');
    out.row = (await (await until(phone, 20000, '列表里的手机')).textContent()).trim();
    await shot(page, 'devices-line');
    await click(page, 'check-start');
    await see(page, 'check-results', 20000);
    const rtc = await page.$(sel('check-webrtc'));
    out.check = { state: await rtc.getAttribute('data-state'), text: (await rtc.textContent()).replace(/\s+/g, ' ').trim() };
    await click(page, 'devices-back');

    await host('sim', 'stop-vps', 'b');
    await seeWhileUsed(page, 'device-line-down');
    out.down_state = (await host('status')).state;
    out.down_text = (await page.textContent(sel('device-line-down'))).trim();
    out.down_split = !!(await page.$(sel('split-down')));
    await shot(page, 'overview-device-line-down');
    await click(page, 'device-line-down-open');
    await (await until(phone, 20000, '列表里的手机')).click();
    await see(page, 'device-line-failed');
    out.failed = (await page.textContent(sel('device-line-failed'))).trim();
    out.down_http = await host('client_http');
    await host('sim', 'start-vps', 'b');
    await page.selectOption(sel('device-line'), '');
    await click(page, 'device-line-save');
    out.cleared = await msg(tt('devices.line_cleared'));
    out.end = await host('client_http');
  },

  /** 浏览器端的客户端自检（I2，D132）：总览"在线设备"进设备页，"检查这台设备"点开始检测，读出三项的状态和文字。
   *  CAP 给了时检测期间抓上联口（按那一种白名单）；LOCKDOWN=1 时紧急断网开着（总览上没有"受保护"） */
  async client_check() {
    const { page } = await open();
    await login(page);
    if (process.env.LOCKDOWN !== '1') await see(page, 'state-ok');
    await click(page, 'overview-devices');
    await see(page, 'client-check');
    out.before = await page.$(sel('check-results')) !== null;
    if (process.env.CAP) await host('cap', 'start', process.env.CAP);
    await click(page, 'check-start');
    await see(page, 'check-results', 20000);
    if (process.env.CAP) await host('cap', 'stop');
    for (const k of ['webrtc', 'ipv6', 'dns']) {
      const el = await page.$(sel(`check-${k}`));
      out[k] = { state: await el.getAttribute('data-state'), text: (await el.textContent()).replace(/\s+/g, ' ').trim() };
    }
    out.again = (await page.textContent(sel('check-start'))).trim();
    await shot(page, process.env.LOCKDOWN === '1' ? 'client-check-lockdown' : 'client-check');
  },

  /** 系统页的备份与恢复（S-2，D133）：密码错误时说密码错；下载的文件名带日期、开头是格式标记；
   *  不是备份的文件、做备份时的密码输错都说明白；读取以后先看摘要，再恢复 */
  async backup() {
    const { page } = await open();
    await login(page);
    await tab(page, 'system');
    await click(page, 'open-backup');
    await see(page, 'backup-export-form');
    await shot(page, 'backup');
    await page.fill(sel('backup-password'), 'wrong-password');
    await click(page, 'backup-download');
    await see(page, 'backup-export-msg');
    out.wrong = (await page.textContent(sel('backup-export-msg'))).trim();
    await page.fill(sel('backup-password'), PASSWORD);
    const [dl] = await Promise.all([page.waitForEvent('download'), click(page, 'backup-download')]);
    out.filename = dl.suggestedFilename();
    const dir = fs.mkdtempSync(path.join(require('os').tmpdir(), 'mask-backup-'));
    const file = path.join(dir, out.filename);
    try {
      await dl.saveAs(file);
      const bytes = fs.readFileSync(file);
      out.head = bytes.subarray(0, 8).toString('latin1');
      out.size = bytes.length;
      await text(page, tt('backup.downloaded'));
      out.downloaded = (await page.textContent(sel('backup-export-msg'))).trim();
      out.password_left = await page.inputValue(sel('backup-password'));

      await page.setInputFiles(sel('backup-file'), { name: 'notes.txt', mimeType: 'text/plain', buffer: Buffer.from('not a backup') });
      await page.fill(sel('backup-restore-password'), PASSWORD);
      await click(page, 'backup-read');
      await text(page, tt('code.backup_invalid'));
      out.invalid = (await page.textContent(sel('backup-msg'))).trim();
      await page.setInputFiles(sel('backup-file'), file);
      out.picked = (await page.textContent(sel('backup-file-name'))).trim();
      await page.fill(sel('backup-restore-password'), 'wrong-password');
      await click(page, 'backup-read');
      await text(page, tt('code.backup_auth_failed'));
      out.auth_failed = (await page.textContent(sel('backup-msg'))).trim();
      await page.fill(sel('backup-restore-password'), PASSWORD);
      await click(page, 'backup-read');
      await see(page, 'backup-summary');
      out.summary = (await page.textContent(sel('backup-summary'))).trim();
      out.replace = (await page.innerText('body')).includes(tt('backup.replace'));
      await shot(page, 'backup-summary');
      await click(page, 'backup-restore');
      await text(page, tt('backup.restored'), 120000);
      out.restored = (await page.textContent(sel('backup-msg'))).trim();
      await shot(page, 'backup-restored');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
    await storage(page, '备份和恢复以后');
  },

  /** 系统页的"自己的服务器"（T-2，D136）：说明回显服务的要求；样子不对、经线路拿不到出口 IP 的地址都说明白、不保存；
   *  清空以后改用公共的检测地址和对时主机，再设回去。地址本身不显示。时间那一行写出时间源 */
  async own_server() {
    const { page } = await open();
    await login(page);
    await tab(page, 'system');
    await see(page, 'open-echo');
    out.row = (await page.textContent(sel('open-echo'))).replace(/\s+/g, ' ').trim();
    await see(page, 'clock-source', 60000);
    out.source = (await page.textContent(sel('clock-source'))).trim();
    await click(page, 'open-echo');
    await see(page, 'echo-form');
    out.intro = (await page.textContent(sel('echo-intro'))).replace(/\s+/g, ' ').trim();
    out.field = await page.inputValue(sel('echo-url'));
    await shot(page, 'echo');
    await page.fill(sel('echo-url'), 'https://93.184.216.34/');
    await click(page, 'echo-save');
    await text(page, tt('code.echo_url_invalid'));
    out.invalid = (await page.textContent(sel('echo-msg'))).trim();
    await page.fill(sel('echo-url'), 'http://93.184.216.34:81/ip');
    await click(page, 'echo-save');
    await text(page, tt('code.echo_unreachable'), 120000);
    out.unreachable = (await page.textContent(sel('echo-msg'))).trim();
    out.unreachable_left = await page.inputValue(sel('echo-url'));
    await shot(page, 'echo-unreachable');
    await click(page, 'echo-clear');
    await text(page, tt('echo.cleared'), 120000);
    out.cleared = (await page.textContent(sel('echo-msg'))).trim();
    out.state_off = (await page.textContent(sel('echo-state'))).trim();
    out.clear_shown = !!(await page.$(sel('echo-clear')));
    out.view_off = (await host('view')).echo;
    await page.fill(sel('echo-url'), ECHO_URL);
    await click(page, 'echo-save');
    await text(page, tt('echo.saved'), 120000);
    out.saved = (await page.textContent(sel('echo-msg'))).trim();
    out.state_on = (await page.textContent(sel('echo-state'))).trim();
    out.saved_left = await page.inputValue(sel('echo-url'));
    await shot(page, 'echo-saved');
    out.body = await page.textContent('body');
    await page.click('.back');
    await until(async () => ((await page.textContent(sel('clock-source'))) ?? '').trim() === tt('time.via_echo'), 90000,
      'clock-source');
    out.source_after = (await page.textContent(sel('clock-source'))).trim();
    out.row_after = (await page.textContent(sel('open-echo'))).replace(/\s+/g, ' ').trim();
    await shot(page, 'echo-system');
  },

  /** 系统页的胁迫密码（S-1，D134）：说明清除什么、建议先备份；两次不一致、和管理员密码太像都说明白；保存、删除、
   *  再保存。之后在另一个浏览器的登录页输入胁迫密码：提示和密码错误一样，设备回到首次启动的向导 */
  async duress() {
    const { page } = await open();
    await login(page);
    await tab(page, 'system');
    await click(page, 'open-duress');
    await see(page, 'duress-set-form');
    out.intro = (await page.textContent(sel('duress-intro'))).replace(/\s+/g, ' ').trim();
    await shot(page, 'duress');
    await page.fill(sel('duress-admin'), PASSWORD);
    await page.fill(sel('duress-new'), DURESS);
    await page.fill(sel('duress-again'), DURESS + 'x');
    await click(page, 'duress-save');
    await see(page, 'duress-msg');
    out.mismatch = (await page.textContent(sel('duress-msg'))).trim();
    await page.fill(sel('duress-new'), PASSWORD + '1');
    await page.fill(sel('duress-again'), PASSWORD + '1');
    await click(page, 'duress-save');
    await text(page, tt('code.duress_same'));
    out.same = (await page.textContent(sel('duress-msg'))).trim();
    await shot(page, 'duress-same');
    await page.fill(sel('duress-admin'), 'wrong-password');
    await page.fill(sel('duress-new'), DURESS);
    await page.fill(sel('duress-again'), DURESS);
    await click(page, 'duress-save');
    await text(page, tt('auth.wrong'));
    out.wrong = (await page.textContent(sel('duress-msg'))).trim();
    await page.fill(sel('duress-admin'), PASSWORD);
    await page.fill(sel('duress-new'), DURESS);
    await page.fill(sel('duress-again'), DURESS);
    await click(page, 'duress-save');
    await text(page, tt('duress.set_ok'));
    out.saved = (await page.textContent(sel('duress-msg'))).trim();
    out.left = [await page.inputValue(sel('duress-admin')), await page.inputValue(sel('duress-new')),
      await page.inputValue(sel('duress-again'))];
    await shot(page, 'duress-saved');
    out.keystore_set = await host('keystore');
    await page.fill(sel('duress-clear-admin'), PASSWORD);
    await click(page, 'duress-clear');
    await text(page, tt('duress.clear_ok'));
    out.cleared = (await page.textContent(sel('duress-clear-msg'))).trim();
    out.keystore_clear = await host('keystore');
    await page.fill(sel('duress-admin'), PASSWORD);
    await page.fill(sel('duress-new'), DURESS);
    await page.fill(sel('duress-again'), DURESS);
    await click(page, 'duress-save');
    await text(page, tt('duress.set_ok'));
    await storage(page, '设置胁迫密码以后');
    // 另一个浏览器（没有会话）：登录页输入胁迫密码
    const other = (await open()).page;
    await other.goto(BASE + '/');
    await other.waitForSelector('input[type=password]');
    await other.click(`[data-lang="${LANG}"]`);
    await text(other, tt('auth.login_title'));
    await other.fill('input[type=password]', DURESS);
    await click(other, 'auth-submit');
    await see(other, 'auth-error');
    out.login = (await other.textContent(sel('auth-error'))).trim();
    await shot(other, 'duress-login');
    // 看得见的那一半在回复以后（延迟再加 2 秒）才做：重新打开页面，每次等页面画出来（最多 5 秒）再看
    await until(async () => {
      await other.goto(BASE + '/').catch(() => null);
      return text(other, tt('wizard.pw_title'), 5000).then(() => true, () => false);
    }, 60000, '回到首次启动的向导');
    await shot(other, 'duress-wizard');
  },

  /** 首次启动向导第 3 步从备份恢复（D133）：设好管理员密码、跳过 WiFi，"从备份恢复"，选文件、输入做备份时的密码，
   *  读取、恢复，进入自检，出口是备份里的线路 */
  async wizard_backup() {
    const { page } = await open();
    await wizardStart(page);
    await click(page, 'wifi-skip');
    await text(page, tt('wizard.import_title'));
    await click(page, 'wizard-backup');
    await see(page, 'backup-restore-form');
    out.first_text = (await page.innerText('body')).includes(tt('backup.restore_first'));
    await page.setInputFiles(sel('backup-file'), process.env.BACKUP_FILE);
    await page.fill(sel('backup-restore-password'), PASSWORD);
    await click(page, 'backup-read');
    await see(page, 'backup-summary');
    out.summary = (await page.textContent(sel('backup-summary'))).trim();
    out.replace = (await page.innerText('body')).includes(tt('backup.replace'));
    await shot(page, 'wizard-3-backup');
    await host('cap', 'start', 'entry');
    if (process.env.LINE_DOWN) {
      // 出口 VPS 停着：配置照样保存，第 4 步写明已保存、线路恢复后自动恢复，可以进入总览；VPS 回来以后总览变成已保护
      await host('sim', 'stop-vps', 'b');
      await click(page, 'backup-restore');
      await see(page, 'wizard-kept', 240000);
      out.kept = (await page.textContent(sel('wizard-kept'))).trim();
      await shot(page, 'wizard-4-kept');
      await click(page, 'wizard-overview');
      await see(page, 'state-down', 60000);
      await shot(page, 'overview-after-restore-down');
      await host('sim', 'start-vps', 'b');
      await seeWhileUsed(page, 'state-ok');
    } else {
      await click(page, 'backup-restore');
      await wizardCheck(page, process.env.EXIT_MULTI);
    }
    out.phone = await host('client_http');
    await host('cap', 'stop');
    await storage(page, '向导走完');
  },

  async uplink_family() {
    const { page } = await open();
    await login(page);
    await see(page, 'state-ok');
    out.labels = {};
    for (const fam of ['ipv6', 'ipv6_nat64']) {
      await page.route('**/api/status', async (route) => {
        const res = await route.fetch();
        const body = await res.json();
        if (body.status) body.status.uplink_family = fam;
        await route.fulfill({ response: res, json: body });
      });
      await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
      const want = tt('overview.uplink_up_' + fam);
      await until(async () => (await page.textContent(sel('uplink-state'))) === want, 15000, fam);
      out.labels[fam] = await page.textContent(sel('uplink-state'));
      await shot(page, 'overview-' + fam.replace('_', '-'));
      await page.unroute('**/api/status');
    }
  },

  async fast_path() {
    // 快速通道（D137）：状态里 fast_lines 有当前线路时，总览的"当前线路"旁边显示"快速通道"；没有时不显示。
    // 模拟环境的内核没有 WireGuard，状态的回复在浏览器里改写；fast_lines 由虚拟机的 test_vm_kwg.py 检查
    const { page } = await open();
    await login(page);
    await see(page, 'state-ok');
    out.before = await page.locator(sel('fast-path')).count();
    const v = await page.evaluate(async () => (await (await fetch('/api/view')).json()).view);
    await page.route('**/api/status', async (route) => {
      const res = await route.fetch();
      const body = await res.json();
      if (body.status) body.status.fast_lines = [v.active_chain];
      await route.fulfill({ response: res, json: body });
    });
    await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
    await see(page, 'fast-path', 15000);
    out.chip = await page.textContent(sel('fast-path'));
    out.tip = await page.getAttribute(sel('fast-path'), 'title');
    await shot(page, 'overview-fast-path');
    await page.unroute('**/api/status');
  },

  async wlup_system() {
    // WiFi 上联（§6.8）：系统页的上联方式里切到 WiFi，扫描列出附近的网络，选一个、填密码、连接；
    // 密码错时说明原因、照旧用网线；换回网线时记住的网络留着；忘记以后列表里没有它
    const { page } = await open();
    await login(page);
    await see(page, 'state-ok');
    await tab(page, 'system');
    await click(page, 'open-uplink');
    await click(page, 'uplink-kind-wifi');
    await see(page, 'wlup-nets', 30000);
    out.nets = await page.$$eval('[data-test^="wlup-net-"]', (els) => els.map((e) => e.getAttribute('data-test').slice(9)));
    await shot(page, 'system-wlup-scan');
    // 密码错：说明原因，上联照旧是网线
    await page.click(sel('wlup-net-' + process.env.WL_SECURE) + ' button');
    await page.fill(sel('wlup-key'), 'wrong-pass-1');
    await click(page, 'wlup-connect');
    await see(page, 'wlup-connecting', 10000);
    await shot(page, 'system-wlup-connecting');
    await see(page, 'wlup-error', 120000);
    out.wrong = await page.textContent(sel('wlup-error'));
    await shot(page, 'system-wlup-wrong-password');
    out.after_wrong = (await host('view')).wlup;
    // 密码对：连上，状态卡片写着网络的名称
    await page.click(sel('wlup-net-' + process.env.WL_SECURE) + ' button');
    await page.fill(sel('wlup-key'), process.env.WL_KEY);
    await click(page, 'wlup-connect');
    await see(page, 'wlup-current', 120000);
    out.current = await page.textContent(sel('wlup-current'));
    await see(page, 'wlup-known-' + process.env.WL_SECURE);
    await shot(page, 'system-wlup-connected');
    // 系统页的"上联方式"一行写着 WiFi 和网络的名称
    await page.click('button.back');
    await see(page, 'open-uplink');
    out.row = await page.textContent(sel('open-uplink'));
    // 换回网线：网线那边保存一次
    await click(page, 'open-uplink');
    await click(page, 'uplink-kind-wired');
    await see(page, 'uplink-wired-note');
    await click(page, 'uplink-save');
    await until(async () => !(await host('view')).wlup.in_use, 90000, '换回网线');
    // 换回网线的事务做完（已保护）再忘记：事务进行中点"忘记"会被告知稍后重试
    await until(async () => (await host('status')).state === 'protected', 90000, '换回网线以后已保护');
    out.wired = (await host('view')).wlup;
    // 忘记记住的网络
    await click(page, 'uplink-kind-wifi');
    await click(page, 'wlup-forget-' + process.env.WL_SECURE);
    await gone(page, 'wlup-known', 30000);
    out.forgot = (await host('view')).wlup.networks;
  },

  async clock_overview() {
    const { page } = await open();
    await login(page);
    await see(page, 'state-ok');
    await host('sim', 'stop-vps', 'b');
    await seeWhileUsed(page, 'state-down');
    await host('clock', 'skew', -45 * 60000);
    await see(page, 'clock-off', 20000);
    await text(page, tt('time.wrong_title'));
    await shot(page, 'overview-clock-off');
    await click(page, 'clock-set');
    await see(page, 'clock-msg');
    await text(page, tt('time.set_ok'));
    await gone(page, 'clock-off');
    out.after_set = (await host('status')).clock;
    // 又有一个钟快了 40 分钟的浏览器校准过（状态还是"按浏览器校准"，没经隧道校准）：这个浏览器看到的照样有提示，按一下改回来
    await host('clock', 'browser', 40 * 60000);
    await see(page, 'clock-off', 20000);
    await shot(page, 'overview-clock-off-browser');
    await click(page, 'clock-set');
    await gone(page, 'clock-off');
    out.after_second = (await host('status')).clock;
    await tab(page, 'system');
    await text(page, tt('time.browser'));
    await shot(page, 'system-clock-browser');
    await tab(page, 'overview');
    await host('clock', 'reset');
    await host('sim', 'start-vps', 'b');
    await seeWhileUsed(page, 'state-ok');
    // 线路通了：经隧道对上
    out.synced = await until(async () => {
      const c = (await host('status')).clock;
      return c.state === 'synced' && c;
    }, 60000, '经隧道对上');
    await tab(page, 'system');
    await text(page, tt('time.synced'));
    await storage(page, '对上以后');
  },
};

(async () => {
  if (!FLOWS[FLOW]) throw new Error(`没有这个流程：${FLOW}`);
  const launch = { args: ['--no-sandbox', '--disable-dev-shm-usage'] };
  if (process.env.CHROMIUM) launch.executablePath = process.env.CHROMIUM;
  // 网页登录（§6.9）的流程按真的浏览器默认的样子：点"打开登录页"时先试 https，不通再退回 http
  browser = FLOW === 'portal_login' || FLOW === 'wizard_portal' ? await withHttpsUpgrades(launch) : await chromium.launch(launch);
  await FLOWS[FLOW]();
  // 最后再看一遍每个还开着的页面的存储
  for (const c of contexts) for (const p of c.pages()) await storage(p, '结束时');
  await browser.close();
  process.stdout.write(`@@RESULT ${JSON.stringify(out)}\n`);
  process.exit(0);
})().catch(async (e) => {
  out.error = String((e && e.stack) || e);
  try {
    if (last && !last.isClosed()) await shot(last, 'failure');
  } catch {
    // 截不了图就算了
  }
  process.stdout.write(`@@RESULT ${JSON.stringify(out)}\n`);
  process.exit(1);
});
