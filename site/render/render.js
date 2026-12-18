// 用法：node render.js <输出前缀> <变体> [额外查询参数]
const http = require('http'), fs = require('fs'), path = require('path');
const { chromium } = require('playwright');
const ROOT = __dirname;
const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.json': 'application/json' };
const srv = http.createServer((req, res) => {
  const p = path.join(ROOT, decodeURIComponent(req.url.split('?')[0]));
  if (!p.startsWith(ROOT) || !fs.existsSync(p) || fs.statSync(p).isDirectory()) { res.writeHead(404); return res.end(); }
  res.writeHead(200, { 'Content-Type': TYPES[path.extname(p)] || 'application/octet-stream' });
  fs.createReadStream(p).pipe(res);
});
srv.listen(0, '127.0.0.1', async () => {
  const port = srv.address().port;
  const [out, variant, extra = ''] = process.argv.slice(2);
  const browser = await chromium.launch({ args: ['--use-angle=swiftshader', '--enable-unsafe-swiftshader', '--ignore-gpu-blocklist'] });
  const page = await browser.newPage({ viewport: { width: 1200, height: 800 } });
  page.on('console', m => console.log('console:', m.text()));
  page.on('pageerror', e => console.log('pageerror:', e.message));
  const t0 = Date.now();
  await page.goto(`http://127.0.0.1:${port}/scene.html?v=${variant}&${extra}`);
  await page.waitForFunction(() => window.__done === true, null, { timeout: 600000 });
  const { png, anchors } = await page.evaluate(() => ({ png: window.__png, anchors: window.__anchors }));
  fs.writeFileSync(out + '.png', Buffer.from(png.split(',')[1], 'base64'));
  fs.writeFileSync(out + '.json', JSON.stringify(anchors, null, 1));
  console.log('rendered', out, ((Date.now() - t0) / 1000).toFixed(1) + 's');
  await browser.close(); srv.close();
});
