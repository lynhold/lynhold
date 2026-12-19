<script lang="ts">
  // 浏览器端的客户端自检（I2，D132，DESIGN.md §11.6"客户端自检的做法"）：设备页上的一张卡片。点"开始检测"才收集
  // WebRTC 的候选（经隧道访问 Cloudflare 的 STUN），和状态里的出口 IP 比对；结果只在这一页，不发给路由器。
  // DNS 在浏览器里查不了（D47），写明原因
  import { app } from '../lib/app.svelte';
  import { t } from '../lib/i18n.svelte';
  import { gather, judge, type ClientCheck } from '../lib/clientcheck';
  import { lineExit } from '../lib/devices';
  import Icon from './Icon.svelte';

  /** 打开管理界面的设备指定的线路（D148）；没有就是当前线路 */
  let { line = undefined }: { line?: string } = $props();

  let running = $state(false);
  let res = $state<ClientCheck | null>(null);
  let exit = $state<string | null>(null);

  async function run() {
    running = true;
    res = null;
    let g: { supported: boolean; candidates: string[] };
    try {
      g = await gather();
    } catch {
      // 浏览器有 WebRTC、建连接时出错：按没有收到回应算（无法确认），不算通过
      g = { supported: true, candidates: [] };
    }
    // 收集完再取出口 IP：比对用最新的。这台设备指定了别的线路时，和那条线路的出口比
    const own = line && line !== app.view?.active_chain;
    exit = own ? lineExit(app.view, line!) : (app.status?.exit_ip ?? null);
    res = judge(g.candidates, exit, g.supported);
    running = false;
  }

  const list = (xs: string[]) => xs.join(', ');
  const webrtcLevel = (r: ClientCheck) =>
    r.webrtc === 'pass' ? 'ok' : r.webrtc === 'exposed' ? 'bad' : r.webrtc === 'unsupported' ? 'ok' : 'warn';
  const v6Level = (r: ClientCheck) => (r.ipv6 === 'differs' ? 'warn' : r.ipv6 === 'unknown' ? 'warn' : 'ok');
</script>

<section class="card" data-test="client-check">
  <h3>{t('check.title')}</h3>
  <p class="sm sec2">{t('check.intro')}</p>
  {#if res}
    <ul class="checks" data-test="check-results">
      <li data-test="check-webrtc" data-state={res.webrtc}>
        <div class="head"><span class="strong">WebRTC</span><span class="chip {webrtcLevel(res)}">
          {#if res.webrtc === 'pass'}<Icon name="check" />{t('check.pass')}
          {:else if res.webrtc === 'exposed'}<Icon name="x" />{t('check.fail')}
          {:else if res.webrtc === 'differs'}<Icon name="warn" />{t('check.differs')}
          {:else if res.webrtc === 'unsupported'}<Icon name="check" />{t('check.pass')}
          {:else}<Icon name="warn" />{t('check.unknown')}{/if}</span></div>
        <p class="sm sec2">
          {#if res.webrtc === 'pass'}{t('check.webrtc_pass', { ip: list(res.seen) })}
          {:else if res.webrtc === 'differs'}{t('check.webrtc_differs', { seen: list(res.other), exit: exit ?? '' })}
          {:else if res.webrtc === 'exposed'}{t('check.webrtc_exposed', { ip: list(res.exposed) })}
          {:else if res.webrtc === 'no_exit'}{t('check.webrtc_no_exit', { seen: list(res.seen) })}
          {:else if res.webrtc === 'unsupported'}{t('check.webrtc_unsupported')}
          {:else}{t('check.webrtc_no_reply')}{/if}</p>
      </li>
      <li data-test="check-ipv6" data-state={res.ipv6}>
        <div class="head"><span class="strong">IPv6</span><span class="chip {v6Level(res)}">
          {#if res.ipv6 === 'pass'}<Icon name="check" />{t('check.pass')}
          {:else if res.ipv6 === 'differs'}<Icon name="warn" />{t('check.differs')}
          {:else if res.ipv6 === 'none'}<Icon name="info" />{t('check.none')}
          {:else}<Icon name="warn" />{t('check.unknown')}{/if}</span></div>
        <p class="sm sec2">
          {#if res.ipv6 === 'pass'}{t('check.ipv6_pass', { ip: list(res.seen6) })}
          {:else if res.ipv6 === 'differs'}{t('check.ipv6_differs', { ip: list(res.seen6) })}
          {:else if res.ipv6 === 'none'}{t('check.ipv6_none')}
          {:else}{t('check.ipv6_unknown')}{/if}</p>
      </li>
      <li data-test="check-dns" data-state="unavailable">
        <div class="head"><span class="strong">DNS</span><span class="chip out"><Icon name="info" />{t('check.na')}</span></div>
        <p class="sm sec2">{t('check.dns_text')}</p>
      </li>
    </ul>
  {/if}
  <button class="btn {res ? '' : 'pri'}" type="button" disabled={running} onclick={run} data-test="check-start">
    {#if running}<span class="spin"></span>{t('check.running')}{:else if res}{t('check.again')}{:else}{t('check.start')}{/if}</button>
  <p class="sm mut">{t('check.note')}</p>
</section>
