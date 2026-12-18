// WebRTC 只出现出口 IP（DESIGN.md §15）：无头 Chromium 在手机的命名空间里建一个 RTCPeerConnection（带数据通道，
// 不要摄像头和麦克风），向模拟网站上的 STUN 服务器收集 ICE 候选，等收集完。
// 由 test_client_privacy.py 运行；STUN 服务器的地址从 STUN_URLS（逗号分隔）读。结果打印成一行 JSON。
'use strict';
const { chromium } = require('playwright');

(async () => {
  const launch = { args: ['--no-sandbox', '--disable-dev-shm-usage'] };
  if (process.env.CHROMIUM) launch.executablePath = process.env.CHROMIUM;
  const browser = await chromium.launch(launch);
  try {
    const page = await browser.newPage();
    await page.goto('about:blank');
    const urls = process.env.STUN_URLS.split(',');
    const out = await page.evaluate(async (urls) => {
      const pc = new RTCPeerConnection({ iceServers: [{ urls }] });
      pc.createDataChannel('probe');
      const candidates = [];
      const errors = [];
      pc.addEventListener('icecandidateerror', (e) => errors.push(`${e.url} ${e.errorCode} ${e.errorText}`));
      const done = new Promise((resolve) => {
        pc.addEventListener('icecandidate', (e) => {
          if (e.candidate && e.candidate.candidate) candidates.push(e.candidate.candidate);
          else if (!e.candidate) resolve('complete');
        });
        setTimeout(() => resolve('timeout'), 8000);
      });
      await pc.setLocalDescription(await pc.createOffer());
      const gathering = await done;
      const state = pc.iceGatheringState;
      const sdp = pc.localDescription.sdp;
      pc.close();
      return { gathering, state, candidates, errors, sdp };
    }, urls);
    console.log(JSON.stringify(out));
  } catch (e) {
    console.log(JSON.stringify({ error: String(e && e.stack || e) }));
  } finally {
    await browser.close();
  }
})();
