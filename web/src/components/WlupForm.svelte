<script lang="ts">
  // WiFi 上联（§6.8）：系统页的"上联方式"和向导里上联没拿到地址的那一步共用。
  // 附近的网络来自被动扫描（只听信标，不发探测请求）；点一个、填密码、连接。记住的网络直接点就连，不用再填密码。
  // "连接"先回复、在后台连（最多约一分钟）：按视图的 wlup.connecting、wlup.last 显示进度和结果。
  // 连接期间本设备同一频段的 WiFi 可能停几秒（§6.8），页面断开时照常重连，结果在视图里
  import { onDestroy, onMount } from 'svelte';
  import { post } from '../lib/api';
  import { app, refresh } from '../lib/app.svelte';
  import { codeText, issueText, t } from '../lib/i18n.svelte';
  import type { Reply, ScanNet } from '../lib/types';
  import Icon from './Icon.svelte';

  let { ondone }: { ondone?: () => void } = $props();
  const w = $derived(app.view?.wlup ?? null);
  const remembered = $derived(w?.networks ?? []);
  let nets = $state<ScanNet[] | null>(null);
  let scanning = $state(false);
  let scanError = $state('');
  /** 展开密码框的网络；'' 是"隐藏网络"的表单 */
  let open = $state<string | null>(null);
  let hiddenName = $state('');
  let key = $state('');
  let error = $state('');
  /** 点了"连接"、还在等结果的网络 */
  let waiting = $state<string | null>(null);
  let result = $state<{ ssid: string; error: string | null } | null>(null);
  let alive = true;

  onMount(() => void scan());
  onDestroy(() => {
    alive = false;
    key = '';
  });

  async function scan() {
    if (scanning) return;
    scanning = true;
    scanError = '';
    const r = await post('wlup_scan');
    scanning = false;
    if (r.ok) nets = r.wlup_scan ?? [];
    else scanError = codeText(r.error);
  }

  const isKnown = (ssid: string) => remembered.some((n) => n.ssid === ssid);

  function failText(r: Reply): string {
    const i = r.issues?.find((x) => x.level === 'error');
    return i ? issueText(i.code) : codeText(r.error);
  }

  function choose(n: ScanNet) {
    error = '';
    result = null;
    if (!n.supported) return;
    if (n.security === 'open' || isKnown(n.ssid)) return void connect(n.ssid, null, false);
    key = '';
    open = open === n.ssid ? null : n.ssid;
  }

  async function connect(ssid: string, k: string | null, hidden: boolean) {
    if (waiting) return;
    error = '';
    result = null;
    const r = await post('wlup_connect', { ssid, key: k, hidden });
    if (!r.ok) return void (error = failText(r));
    key = '';
    hiddenName = '';
    open = null;
    waiting = ssid;
    // 连接在后台：比平时问得勤一些，直到视图里有这一次的结果（WiFi 断开时 refresh 照常失败、重试）
    for (let i = 0; i < 90 && alive && waiting === ssid; i++) {
      await new Promise((res) => setTimeout(res, 2000));
      await refresh();
      const v = app.view?.wlup;
      if (v && !v.connecting && v.last?.ssid === ssid) {
        result = v.last;
        waiting = null;
        if (!v.last.error) ondone?.();
      }
    }
    if (waiting === ssid) waiting = null;
  }

  async function forget(ssid: string) {
    error = '';
    result = null;
    const r = await post('wlup_forget', { ssid });
    if (!r.ok) error = codeText(r.error);
    await refresh();
  }

  function submit(e: SubmitEvent, ssid: string, hidden: boolean) {
    e.preventDefault();
    void connect(ssid, key === '' ? null : key, hidden);
  }

  /** 信号强弱：按 dBm 分三档 */
  function strength(dbm: number | null | undefined): string {
    if (dbm === null || dbm === undefined) return '';
    return dbm >= -60 ? t('wlup.signal_strong') : dbm >= -72 ? t('wlup.signal_ok') : t('wlup.signal_weak');
  }
  const bandText = (b: string) => (b === '2g' ? t('wlup.band_2g') : b === '5g' ? t('wlup.band_5g') : b === '6g' ? t('wlup.band_6g') : b);
  const busy = $derived(!!waiting || !!w?.connecting);
</script>

{#if w && !w.available}
  <p class="mut sm" data-test="wlup-unavailable">{codeText('wifi_uplink_unavailable')}</p>
{:else if w}
  <!-- 现在的 WiFi 上联 -->
  {#if busy}
    <section class="card" role="status" data-test="wlup-connecting">
      <p><span class="spin"></span> {t('wlup.connecting', { ssid: waiting ?? w.connecting ?? '' })}</p>
      <p class="sm mut">{t('wlup.connecting_hint')}</p>
    </section>
  {:else if result?.error}
    <p class="badc sm" role="alert" data-test="wlup-error">{t('wlup.failed', { ssid: result.ssid })}{codeText(result.error)}</p>
  {:else if w.in_use}
    <section class="card" data-test="wlup-status">
      {#if w.connected && w.current}
        <div class="row"><span class="chip ok"><Icon name="check" />{t('wlup.connected')}</span>
          <span class="strong" data-test="wlup-current">{w.current}</span></div>
        <p class="sm mut">{[w.band ? bandText(w.band) : '', strength(w.signal)].filter(Boolean).join(t('ref.sep'))}</p>
      {:else if w.current}
        <div class="row"><span class="chip warn">{t('wlup.reconnecting')}</span><span class="strong">{w.current}</span></div>
        <p class="sm mut">{t('wlup.reconnecting_hint')}</p>
      {:else}
        <div class="row"><span class="chip warn">{t('wlup.none_in_range')}</span></div>
        <p class="sm mut">{t('wlup.none_in_range_hint')}</p>
      {/if}
    </section>
  {/if}
  {#if error}<p class="badc sm" role="alert" data-test="wlup-error">{error}</p>{/if}

  <!-- 附近的网络 -->
  <section class="grp" aria-labelledby="wlup-near">
    <div class="row"><h2 class="cap grow" id="wlup-near">{t('wlup.nearby')}</h2>
      <button class="btn" type="button" onclick={scan} disabled={scanning || busy} data-test="wlup-scan">
        {#if scanning}<span class="spin"></span>{:else}<Icon name="refresh" />{/if}{t('wlup.scan')}</button></div>
    {#if scanError}<p class="badc sm" role="alert">{scanError}</p>{/if}
    {#if nets === null && scanning}
      <p class="mut sm"><span class="spin"></span> {t('wlup.scanning')}</p>
    {:else if nets && nets.length === 0}
      <p class="mut sm" data-test="wlup-empty">{t('wlup.nothing')}</p>
    {:else if nets}
      <ul class="lst" data-test="wlup-nets">
        {#each nets as n (n.ssid + n.security)}
          <li class="lnk" data-test={'wlup-net-' + n.ssid}>
            <button class="lrow" type="button" onclick={() => choose(n)} disabled={!n.supported || busy} aria-expanded={open === n.ssid}>
              <Icon name={n.security === 'open' ? 'wifi' : 'lock'} />
              <span class="grow"><span class="li-t">{n.ssid}</span>
                <span class="li-s">{!n.supported ? t('wlup.unsupported') : [n.bands.map(bandText).join(' / '), strength(n.signal), isKnown(n.ssid) ? t('wlup.remembered') : n.security === 'open' ? t('wlup.open') : ''].filter(Boolean).join(t('ref.sep'))}</span></span>
              {#if w.in_use && w.current === n.ssid && w.connected}<span class="chip ok">{t('wlup.in_use')}</span>{/if}
            </button>
          </li>
          {#if open === n.ssid}
            <li class="form">
              <form onsubmit={(e) => submit(e, n.ssid, false)}>
                <label class="fld">{t('wlup.password', { ssid: n.ssid })}
                  <input type="password" bind:value={key} autocomplete="off" name="wlup-key" minlength="8" maxlength="63" required data-test="wlup-key" /></label>
                <div class="btns"><button class="btn" type="button" onclick={() => (open = null)}>{t('common.cancel')}</button>
                  <button class="btn pri" type="submit" disabled={busy} data-test="wlup-connect">{t('wlup.connect')}</button></div>
              </form>
            </li>
          {/if}
        {/each}
      </ul>
      <p class="sm mut">{t('wlup.passive_hint')}</p>
    {/if}
    {#if open === ''}
      <form class="card" onsubmit={(e) => submit(e, hiddenName, true)} data-test="wlup-hidden-form">
        <label class="fld">{t('wlup.hidden_name')}<input type="text" bind:value={hiddenName} autocomplete="off" name="wlup-ssid" required maxlength="32" data-test="wlup-hidden-ssid" /></label>
        <label class="fld">{t('wlup.hidden_password')}<input type="password" bind:value={key} autocomplete="off" name="wlup-key" maxlength="63" data-test="wlup-hidden-key" /></label>
        <p class="sm mut">{t('wlup.hidden_hint')}</p>
        <div class="btns"><button class="btn" type="button" onclick={() => (open = null)}>{t('common.cancel')}</button>
          <button class="btn pri" type="submit" disabled={busy}>{t('wlup.connect')}</button></div>
      </form>
    {:else}
      <button class="btn wide" type="button" onclick={() => { key = ''; error = ''; open = ''; }} disabled={busy} data-test="wlup-hidden">{t('wlup.hidden')}</button>
    {/if}
  </section>

  <!-- 记住的网络 -->
  {#if remembered.length}
    <section class="grp" aria-labelledby="wlup-known">
      <h2 class="cap" id="wlup-known">{t('wlup.known')}</h2>
      <ul class="lst" data-test="wlup-known">
        {#each remembered as n (n.ssid)}
          <li data-test={'wlup-known-' + n.ssid}><div class="grow"><div>{n.ssid}</div>
            <div class="li-s">{[n.open ? t('wlup.open') : '', n.hidden ? t('wlup.hidden_short') : ''].filter(Boolean).join(t('ref.sep'))}</div></div>
            {#if !(w.in_use && w.current === n.ssid)}
              <button class="btn" type="button" onclick={() => connect(n.ssid, null, n.hidden)} disabled={busy}>{t('wlup.connect')}</button>
            {/if}
            <button class="btn dng" type="button" onclick={() => forget(n.ssid)} disabled={busy} data-test={'wlup-forget-' + n.ssid}>{t('wlup.forget')}</button></li>
        {/each}
      </ul>
      <p class="sm mut">{t('wlup.known_hint')}</p>
    </section>
  {/if}
{/if}
