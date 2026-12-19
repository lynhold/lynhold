<script lang="ts">
  // 设备（D131，DESIGN.md §12.2）：总览上"在线设备"进来。在线设备是最近 5 分钟往路由器发过数据的（guard 的动态集合），
  // 每台写连接方式、IPv4、经路由器的速率；点进去是 MAC、这次在线以来的流量、改名、拉黑（先确认，不能拉黑这台设备）。
  // 拉黑了的单独一组（不在线也列出来），可以取消。每台可以指定线路（D148，默认跟随当前线路）；指定了线路、现在离线的
  // 也单独一组，可以改回去。在这一页时每 4 秒问一次 privd（devices），离开就停
  import { onDestroy, onMount } from 'svelte';
  import { post } from '../lib/api';
  import { app, POLL_MS, refresh } from '../lib/app.svelte';
  import { bytesText, codeText, t } from '../lib/i18n.svelte';
  import { rate } from '../lib/net';
  import { deviceRates, sortDevices, type DevSample } from '../lib/devices';
  import { explain } from '../lib/explain';
  import type { AssignedDevice, BlockedDevice, DevicesView, OnlineDevice } from '../lib/types';
  import Hint from '../components/Hint.svelte';
  import Icon from '../components/Icon.svelte';
  import ClientCheck from '../components/ClientCheck.svelte';

  let { onback }: { onback: () => void } = $props();

  let data = $state<DevicesView | null>(null);
  let failed = $state('');
  let rates = $state(new Map<string, { up: number; down: number }>());
  let samples = new Map<string, DevSample>();
  /** 点进去的那台（MAC）；离线了也留在这一页，只是没有了流量 */
  let open = $state<string | null>(null);
  let snap = $state<OnlineDevice | null>(null);
  let name = $state('');
  /** 选的线路；空的是跟随当前线路 */
  let line = $state('');
  let confirmBlock = $state(false);
  let busy = $state(false);
  let msg = $state<{ level: 'ok' | 'fail' | 'info'; text: string } | null>(null);

  const online = $derived(sortDevices(data?.online ?? []));
  const blocked = $derived(sortDevices(data?.blocked ?? []));
  const assigned = $derived(sortDevices(data?.assigned ?? []));
  const chains = $derived(app.view?.chains ?? []);
  const down = $derived(app.status?.split_down ?? []);
  const chainName = (id: string) => chains.find((c) => c.id === id)?.name ?? id;
  const live = $derived(open ? (online.find((d) => d.mac === open) ?? null) : null);
  const dev = $derived(live ?? snap);

  async function load() {
    const r = await post('devices', {});
    if (r.ok && r.devices) {
      const x = deviceRates(samples, r.devices.online, Date.now());
      samples = x.next;
      rates = x.rates;
      data = r.devices;
      failed = '';
    } else {
      failed = codeText(r.error);
    }
  }

  let timer: ReturnType<typeof setInterval> | null = null;
  onMount(() => {
    void load();
    timer = setInterval(() => {
      if (document.visibilityState === 'visible') void load();
    }, POLL_MS);
  });
  onDestroy(() => {
    if (timer) clearInterval(timer);
  });

  const title = (d: { mac: string; name?: string }) => d.name ?? d.mac;
  const linkText = (d: OnlineDevice) => (d.link === 'wired' ? t('devices.wired') : t('devices.wifi'));
  function rateText(mac: string): string {
    const r = rates.get(mac);
    // 不换行的空格：一行放不下时在"·"两边换，"↓ 1.2 Mbps"不拆开
    const v = (arrow: string, n: number) => `${arrow} ${rate(n)}`.replace(/ /g, '\u00a0');
    return r ? `${v('↓', r.down)} · ${v('↑', r.up)}` : '';
  }
  function rowText(d: OnlineDevice): string {
    const via = d.chain ? t('devices.via', { line: chainName(d.chain) }) : '';
    return [linkText(d), d.ipv4 ?? '', via, rateText(d.mac)].filter((x) => x).join(' · ');
  }

  function show(d: OnlineDevice) {
    msg = null;
    confirmBlock = false;
    open = d.mac;
    snap = d;
    name = d.name ?? '';
    line = d.chain ?? '';
  }

  function close() {
    open = null;
    snap = null;
    confirmBlock = false;
    msg = null;
  }

  async function set(mac: string, devName: string | undefined, block: boolean, done: string): Promise<boolean> {
    busy = true;
    msg = null;
    const body: Record<string, unknown> = { mac, blocked: block };
    if (devName) body.name = devName;
    const r = await post('device_set', body);
    busy = false;
    confirmBlock = false;
    msg = r.ok ? { level: 'ok', text: done } : { level: 'fail', text: codeText(r.error) };
    await load();
    return r.ok;
  }

  async function rename(e: SubmitEvent) {
    e.preventDefault();
    if (!dev) return;
    const n = name.trim();
    if (await set(dev.mac, n || undefined, false, n ? t('devices.renamed') : t('devices.name_cleared')) && snap) {
      snap = { ...snap, name: n || undefined };
    }
  }

  /** 指定线路，to 是空的就改回跟随当前线路（D148）。照常走配置事务，要几秒 */
  async function setLine(mac: string, to: string, done: string): Promise<boolean> {
    busy = true;
    confirmBlock = false;
    msg = { level: 'info', text: t('common.applying') };
    const r = await post('device_line', to ? { mac, chain: to } : { mac });
    busy = false;
    msg = r.ok
      ? { level: 'ok', text: done }
      : { level: 'fail', text: r.rolled_back ? t('lines.rolled_back', { why: codeText(r.error) }) : explain(r, app.view) };
    await Promise.all([load(), refresh()]);
    return r.ok;
  }

  async function saveLine(e: SubmitEvent) {
    e.preventDefault();
    if (!dev) return;
    const to = line;
    const done = to ? t('devices.line_saved', { line: chainName(to) }) : t('devices.line_cleared');
    if (await setLine(dev.mac, to, done)) {
      if (snap) snap = { ...snap, chain: to || undefined };
    } else line = dev?.chain ?? '';
  }

  function follow(d: AssignedDevice) {
    void setLine(d.mac, '', t('devices.line_cleared'));
  }

  async function block() {
    if (!dev) return;
    const d = dev;
    if (await set(d.mac, d.name, true, t('devices.blocked_ok', { name: title(d) }))) {
      open = null;
      snap = null;
    }
  }

  function unblock(d: BlockedDevice) {
    void set(d.mac, d.name, false, t('devices.unblocked_ok', { name: title(d) }));
  }
</script>

{#if dev}
  <header class="top col"><button class="back" type="button" onclick={close} data-test="device-back"><Icon name="chev-left" />{t('devices.title')}</button>
    <h1 class="ttl">{title(dev)}</h1></header>
{:else}
  <header class="top col"><button class="back" type="button" onclick={onback} data-test="devices-back"><Icon name="chev-left" />{t('tab.overview')}</button>
    <h1 class="ttl">{t('devices.title')}</h1></header>
{/if}
<main class="main" data-test="devices">
  {#if msg}<Hint level={msg.level}><p data-test="devices-msg">{msg.text}</p></Hint>{/if}
  {#if dev}
    <section class="card" data-test="device-detail">
      {#if !live}<p class="sm sec2" data-test="device-gone">{t('devices.gone')}</p>{/if}
      <dl class="facts">
        <div><dt>{t('devices.link')}</dt><dd>{linkText(dev)}{dev.this ? ` · ${t('devices.this')}` : ''}</dd></div>
        <div><dt>{t('devices.ipv4')}</dt><dd class="mono">{dev.ipv4 ?? '—'}</dd></div>
        <div><dt>{t('devices.mac')}</dt><dd class="mono" data-test="device-mac">{dev.mac}</dd></div>
        <div><dt>{t('devices.line')}</dt><dd data-test="device-line-now">{dev.chain ? chainName(dev.chain) : t('devices.follow')}</dd></div>
        {#if live}
          <div><dt>{t('devices.traffic')}</dt><dd data-test="device-traffic"><span class="nw">↓ {bytesText(live.down)}</span> · <span class="nw">↑ {bytesText(live.up)}</span></dd></div>
          {#if rateText(live.mac)}<div><dt>{t('devices.rate')}</dt><dd class="mono">{rateText(live.mac)}</dd></div>{/if}
        {/if}
      </dl>
    </section>
    {#if dev.chain && down.includes(dev.chain)}
      <Hint level="fail"><p data-test="device-line-failed">{t('devices.line_failed', { line: chainName(dev.chain) })}</p></Hint>
    {/if}
    <form class="card" onsubmit={saveLine} data-test="device-line-form">
      <label class="fld">{t('devices.line')}
        <select bind:value={line} name="device-line" data-test="device-line">
          <option value="">{t('devices.follow')}</option>
          {#each chains as c (c.id)}<option value={c.id}>{c.name}{c.id === app.view?.active_chain ? ' · ' + t('lines.in_use') : ''}</option>{/each}
        </select></label>
      <p class="sm sec2">{t('devices.line_hint')}</p>
      <p class="sm sec2">{t('devices.line_mac')}</p>
      <button class="btn pri" type="submit" disabled={busy || line === (dev.chain ?? '')} data-test="device-line-save">{t('common.save')}</button>
    </form>
    <form class="card" onsubmit={rename} data-test="device-rename">
      <label class="fld">{t('devices.name')}
        <input type="text" bind:value={name} autocomplete="off" maxlength="64" name="device-name" data-test="device-name" /></label>
      <p class="sm sec2">{t('devices.name_hint')}</p>
      <button class="btn pri" type="submit" disabled={busy} data-test="device-name-save">{t('common.save')}</button>
    </form>
    {#if dev.this}
      <p class="sm sec2 pad" data-test="device-self">{t('devices.self_hint')}</p>
    {:else if confirmBlock}
      <section class="card" data-test="device-block-confirm">
        <h3>{t('devices.block_q', { name: title(dev) })}</h3><p class="sm sec2">{t('devices.block_text')}</p>
        <div class="btns"><button class="btn" type="button" disabled={busy} onclick={() => (confirmBlock = false)}>{t('common.cancel')}</button>
          <button class="btn dng solid" type="button" disabled={busy} onclick={block} data-test="device-block-yes">{t('devices.block')}</button></div>
      </section>
    {:else}
      <button class="lrow dng" type="button" onclick={() => (confirmBlock = true)} data-test="device-block">
        <Icon name="power" /><span class="grow"><span class="strong">{t('devices.block')}</span><br /><span class="sm mut">{t('devices.block_hint')}</span></span></button>
    {/if}
  {:else}
    <p class="sub-ttl">{t('devices.intro')}</p>
    {#if failed}<Hint level="fail"><p data-test="devices-failed">{failed}</p></Hint>{/if}
    <section class="grp" aria-labelledby="devices-online-title">
      <h2 class="cap" id="devices-online-title">{t('devices.online', { n: online.length })}</h2>
      {#if online.length}
        <ul class="lst" data-test="devices-online">
          {#each online as d (d.mac)}
            <li class="lnk"><button class="lrow" type="button" onclick={() => show(d)} data-test="device-row" data-mac={d.mac}>
              <Icon name={d.link === 'wired' ? 'plug' : 'wifi'} />
              <span class="grow"><span class="li-t"><span>{title(d)}</span>{#if d.this}<span class="chip ok" data-test="device-this">{t('devices.this')}</span>{/if}</span>
                <span class="li-s">{rowText(d)}</span></span>
              <Icon name="chev" cls="ic go" /></button></li>
          {/each}
        </ul>
      {:else if data}
        <p class="sm mut pad" data-test="devices-none">{t('devices.none')}</p>
      {/if}
    </section>
    {#if assigned.length}
      <section class="grp" aria-labelledby="devices-assigned-title">
        <h2 class="cap" id="devices-assigned-title">{t('devices.assigned', { n: assigned.length })}</h2>
        <ul class="lst" data-test="devices-assigned">
          {#each assigned as d (d.mac)}
            <li data-mac={d.mac}><div class="grow"><div class="li-t">{d.name ?? d.mac}</div><div class="li-s">{t('devices.via', { line: chainName(d.chain) })}</div></div>
              <button class="btn" type="button" disabled={busy} onclick={() => follow(d)} data-test="device-follow">{t('devices.follow_btn')}</button></li>
          {/each}
        </ul>
      </section>
    {/if}
    {#if blocked.length}
      <section class="grp" aria-labelledby="devices-blocked-title">
        <h2 class="cap" id="devices-blocked-title">{t('devices.blocked', { n: blocked.length })}</h2>
        <ul class="lst" data-test="devices-blocked">
          {#each blocked as d (d.mac)}
            <li data-mac={d.mac}><div class="grow"><div class="li-t">{d.name ?? t('devices.unnamed')}</div><div class="li-s mono">{d.mac}</div></div>
              <button class="btn" type="button" disabled={busy} onclick={() => unblock(d)} data-test="device-unblock">{t('devices.unblock')}</button></li>
          {/each}
        </ul>
      </section>
    {/if}
    <p class="sm sec2 pad">{t('devices.note')}</p>
    <ClientCheck line={online.find((d) => d.this)?.chain} />
  {/if}
</main>
