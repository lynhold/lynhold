<script lang="ts">
  // 系统页的"自己的服务器"（D136）：填自己服务器上回显服务的地址，或者清空。设了以后线路检测、出口 IP、
  // 对时都只问它。视图里只有"设了没有"（地址里可能带令牌，和订阅地址一样不回给页面）
  import { post } from '../lib/api';
  import { app, refresh } from '../lib/app.svelte';
  import { codeText, t } from '../lib/i18n.svelte';
  import Hint from './Hint.svelte';

  let url = $state('');
  let busy = $state(false);
  let msg = $state<{ level: 'ok' | 'fail'; text: string } | null>(null);
  const on = $derived(app.view?.echo ?? false);

  async function send(value: string | null, ok: string) {
    msg = null;
    busy = true;
    const r = await post('set_echo', value === null ? {} : { url: value });
    await refresh();
    busy = false;
    if (r.ok) url = '';
    msg = r.ok ? { level: 'ok', text: ok } : { level: 'fail', text: codeText(r.error) };
  }

  function save(e: SubmitEvent) {
    e.preventDefault();
    void send(url.trim(), t('echo.saved'));
  }
</script>

<section class="card" data-test="echo-intro">
  <p class="sm">{t('echo.intro')}</p>
  <p class="sm">{t('echo.service')}</p>
  <p class="sm mut">{t('echo.plain')}</p>
  <p class="sm strong" data-test="echo-state">{on ? t('echo.current_on') : t('echo.current_off')}</p>
</section>
<form class="card" onsubmit={save} data-test="echo-form">
  <label class="fld">{t('echo.url')}<input type="text" bind:value={url} name="echo-url" inputmode="url" autocomplete="off"
    spellcheck="false" placeholder="http://" maxlength="512" required data-test="echo-url" /></label>
  <p class="sm mut">{t('echo.check')}</p>
  {#if msg}<Hint level={msg.level}><p data-test="echo-msg">{msg.text}</p></Hint>{/if}
  <button class="btn pri wide" type="submit" disabled={busy || !url.trim()} data-test="echo-save">{busy ? t('echo.checking') : t('common.save')}</button>
  {#if on}
    <p class="sm mut">{t('echo.clear_text')}</p>
    <button class="btn wide" type="button" disabled={busy} onclick={() => void send(null, t('echo.cleared'))} data-test="echo-clear">{t('echo.clear')}</button>
  {/if}
</form>
