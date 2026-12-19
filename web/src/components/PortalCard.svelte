<script lang="ts">
  // 需要网页登录的上联（D114，§6.9）：说明登录的代价，给发请求的这台设备开登录窗口，给登录页的链接。
  // 向导里（wizard）是导入时加密 DNS 连不上、检测出要登录：登录完成以后"继续导入"
  import { post } from '../lib/api';
  import { app, refresh } from '../lib/app.svelte';
  import { codeText, t } from '../lib/i18n.svelte';
  import Icon from './Icon.svelte';

  let { wizard = false, onretry }: { wizard?: boolean; onretry?: () => void } = $props();
  const p = $derived(app.status?.portal ?? null);
  const open = $derived(!!p?.window_secs);
  // 登录页：检测地址的明文 HTTP（登录网关拦下它、换成自己的登录页），写死在固件里
  const page = $derived(`http://${p?.host ?? 'captive.apple.com'}/`);
  let busy = $state(false);
  let error = $state('');

  async function start() {
    busy = true;
    error = '';
    const r = await post('portal_open', {});
    busy = false;
    if (!r.ok) error = codeText(r.error);
    await refresh();
  }

  async function done() {
    busy = true;
    await post('portal_done', {});
    busy = false;
    await refresh();
  }
</script>

{#if wizard && p?.state === 'none' && !open}
  <section class="card" data-test="portal-retry">
    <div class="row"><span class="chip ok"><Icon name="check" />{t('portal.retry_title')}</span></div>
    <button class="btn pri wide" type="button" onclick={() => onretry?.()} data-test="portal-retry-go">{t('portal.retry')}</button>
  </section>
{:else}
  <section class="card" data-test="portal">
    <h2 class="cap">{t('portal.title')}</h2>
    <p>{wizard ? t('portal.wizard_text') : t('portal.text')}</p>
    {#if open}
      <p class="strong" role="status" data-test="portal-window">{t('portal.window', { min: Math.ceil((p?.window_secs ?? 0) / 60) })}</p>
      {#if p?.window_ip}<p class="sm mut mono">{t('portal.window_device', { ip: p.window_ip })}</p>{/if}
      <p class="sm">{t('portal.window_text')}</p>
      <!-- Chrome 154 起默认先试 https，登录页只有 http 时询问用户（docs/sim-findings.md 发现 83） -->
      <p class="sm mut" data-test="portal-http-hint">{t('portal.http_hint')}</p>
      <a class="btn pri wide" href={page} target="_blank" rel="noopener noreferrer" data-test="portal-page">{t('portal.open_page')}</a>
      <button class="btn wide" type="button" disabled={busy} onclick={done} data-test="portal-done">{t('portal.done')}</button>
    {:else}
      <p class="sm mut">{t('portal.cost')}</p>
      <button class="btn pri wide" type="button" disabled={busy} onclick={start} data-test="portal-open">{t('portal.open')}</button>
    {/if}
    {#if error}<p class="badc sm" role="alert" data-test="portal-error">{error}</p>{/if}
  </section>
{/if}
