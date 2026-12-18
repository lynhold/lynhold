<script lang="ts">
  // 加入 WiFi 的二维码（W4，D125）："系统"页的 WiFi 设置里。点了才向设备要名称和密码（wifi_join；视图里没有密码），
  // 二维码在浏览器里生成（wifiqr.ts 和它用的 uqr 按需加载，不在主文件里）；密码默认遮住，可以点开看；关掉就丢掉
  import { post } from '../lib/api';
  import { codeText, t } from '../lib/i18n.svelte';
  import type { WifiJoin } from '../lib/types';

  let join = $state<WifiJoin | null>(null);
  let svg = $state<{ viewBox: string; d: string } | null>(null);
  let reveal = $state(false);
  let busy = $state(false);
  let error = $state('');

  async function open() {
    error = '';
    busy = true;
    try {
      const [r, q] = await Promise.all([post('wifi_join', {}), import('../lib/wifiqr')]);
      if (!r.ok || !r.wifi_join) return void (error = codeText(r.error));
      svg = q.qrSvg(q.qrModules(q.wifiUri(r.wifi_join.ssid, r.wifi_join.password)));
      join = r.wifi_join;
      reveal = false;
    } catch {
      error = codeText('offline');
    } finally {
      busy = false;
    }
  }

  function close() {
    join = null;
    svg = null;
    reveal = false;
  }
</script>

{#if join && svg}
  <section class="card" data-test="wifi-qr">
    <p class="sm">{t('wifi.qr_text')}</p>
    <svg class="qr" viewBox={svg.viewBox} role="img" aria-label={t('wifi.qr')} shape-rendering="crispEdges">
      <path d={svg.d} fill="#000" />
    </svg>
    <p class="center strong" data-test="wifi-qr-ssid">{join.ssid}</p>
    <p class="center mono" data-test="wifi-qr-password">{reveal ? join.password : '••••••••'}</p>
    <div class="btns">
      <button class="btn" type="button" onclick={() => (reveal = !reveal)} data-test="wifi-qr-reveal">
        {reveal ? t('wifi.qr_hide') : t('wifi.qr_show')}
      </button>
      <button class="btn" type="button" onclick={close} data-test="wifi-qr-close">{t('wifi.qr_close')}</button>
    </div>
  </section>
{:else}
  <div class="btns">
    <button class="btn" type="button" disabled={busy} onclick={open} data-test="wifi-qr-open">{t('wifi.qr')}</button>
  </div>
  {#if error}<p class="badc sm" role="alert">{error}</p>{/if}
{/if}
