<script lang="ts">
  // 系统（设计稿 System、Wizard2、WiFi、Wipe）：管理员密码和断电后怎么解锁、上联方式（网线或 WiFi，§6.8）、WiFi、
  // 证书指纹（D78：只在这里）、
  // 现在锁定、语言、隧道程序的版本和更新（§14.1）、固件的版本和升级（§14.2、D96）、检查到的新版本和安全更新自动安装
  // （§14.3、D97）、开源软件许可（D94）、
  // 加密的配置备份和恢复（S-2，D133）、胁迫密码（D37、D134）、紧急清除（按住 3 秒；已登录时不要密码）
  import { get, post } from '../lib/api';
  import { app, chooseLang, refresh } from '../lib/app.svelte';
  import { codeText, i18n, t } from '../lib/i18n.svelte';
  import type { Method, PortView } from '../lib/types';
  import Hint from '../components/Hint.svelte';
  import Icon from '../components/Icon.svelte';
  import LangPick from '../components/LangPick.svelte';
  import EngineForm from '../components/EngineForm.svelte';
  import FirmwareForm from '../components/FirmwareForm.svelte';
  import UplinkForm from '../components/UplinkForm.svelte';
  import BackupForm from '../components/BackupForm.svelte';
  import DuressForm from '../components/DuressForm.svelte';
  import EchoForm from '../components/EchoForm.svelte';
  import WifiForm from '../components/WifiForm.svelte';
  import WlupForm from '../components/WlupForm.svelte';

  let { sub = null }: { sub?: string | null } = $props();
  // svelte-ignore state_referenced_locally
  let page = $state<null | 'password' | 'uplink' | 'wifi' | 'engine' | 'firmware' | 'backup' | 'duress' | 'wipe' | 'echo'>(
    sub === 'uplink-wifi' ? 'uplink' : ((sub as 'uplink') ?? null),
  );
  let fingerprint = $state('');
  // 设备的时钟（§6.6、D85）：经隧道校准过、按浏览器校准过，还是开机以来未校准
  const clock = $derived(app.status?.clock);
  let msg = $state<{ level: 'ok' | 'fail' | 'info'; text: string } | null>(null);

  $effect(() => {
    void get('certificate').then((r) => (fingerprint = r.sha256 ?? ''));
  });

  // ---- 管理员密码、解锁方式 ----
  let current = $state('');
  let next = $state('');
  // 设备绑定要有能用的 TPM（D81）：不能用时这一项是灰的，写明原因
  const deviceOk = $derived(app.status?.device_unlock_available !== false);
  let method = $state<Method>(app.status?.unlock_method ?? (app.status?.device_unlock_available === false ? 'passphrase' : 'device'));
  let busy = $state(false);

  // ---- 上联方式：网线还是 WiFi（§6.8） ----
  const wlup = $derived(app.view?.wlup ?? null);
  // 总览"改用 WiFi 上联"进来（sub 是 uplink-wifi）时直接在 WiFi 一栏
  // svelte-ignore state_referenced_locally
  let uplinkKind = $state<'wired' | 'wifi'>(sub === 'uplink-wifi' || app.view?.wlup?.in_use ? 'wifi' : 'wired');

  function openPage(p: null | 'password' | 'uplink' | 'wifi' | 'engine' | 'firmware' | 'backup' | 'duress' | 'wipe' | 'echo') {
    if (p === page) return;
    if (p === 'uplink') uplinkKind = app.view?.wlup?.in_use ? 'wifi' : 'wired';
    current = '';
    next = '';
    if (p === 'password') {
      method = app.status?.unlock_method ?? (app.status?.device_unlock_available === false ? 'passphrase' : 'device');
    }
    // 换页时收起上一页的提示（列表页的"已开启安全更新自动安装"跟进子页面时已与该页无关）
    msg = null;
    page = p;
  }

  $effect(() => () => {
    current = '';
    next = '';
  });

  async function rekey(e: SubmitEvent) {
    e.preventDefault();
    if (next && next.length < 8) return void (msg = { level: 'fail', text: codeText('password_too_short') });
    busy = true;
    const r = await post('rekey', { password: current, new_password: next || current, method });
    busy = false;
    current = next = '';
    if (r.ok) {
      msg = { level: 'ok', text: t('system.rekey_ok') };
      page = null;
    } else msg = { level: 'fail', text: r.error === 'auth_failed' ? t('auth.wrong') : r.error === 'too_many_requests' ? t('auth.wait') : codeText(r.error) };
    await refresh();
  }

  // ---- 检查到的新版本、安全更新自动安装（§14.3、D97） ----
  const ups = $derived(app.status?.updates);
  const ports = $derived(app.view?.ports ?? []);
  const uplinkPorts = $derived(ports.filter((p) => p.state === 'uplink').map((p) => p.dev).join(t('ref.sep')));
  /** 上联口按有没有接通显示；客户端口按隔离检测的状态显示 */
  function portUp(p: PortView): boolean {
    return app.view?.uplinks?.find((u) => u.dev === p.dev)?.up ?? false;
  }
  function portText(p: PortView): string {
    if (p.state === 'uplink') return t(portUp(p) ? 'port.state.up' : 'port.state.down');
    return t('port.state.' + p.state);
  }
  function portChip(p: PortView): string {
    if (p.state === 'uplink') return portUp(p) ? 'ok' : '';
    return p.state === 'open' ? 'ok' : p.state === 'held' ? 'warn' : '';
  }
  const badge = (a: { security: boolean } | undefined) =>
    a ? { text: a.security ? t('system.update_security') : t('system.update_available'), warn: a.security } : null;
  let autoBusy = $state(false);

  async function setAuto(box: HTMLInputElement) {
    const on = box.checked;
    autoBusy = true;
    const r = await post('set_auto_update', { security: on });
    autoBusy = false;
    msg = r.ok
      ? { level: 'ok', text: on ? t('system.auto_update_on') : t('system.auto_update_off') }
      : { level: 'fail', text: codeText(r.error) };
    // 没保存上：开关回到原来的位置
    if (!r.ok) box.checked = !on;
    await refresh();
  }

  let confirmLock = $state(false);

  // ---- 上联 MAC 重新生成（D130）：上级网络看到的是一台新设备；上联断开一会儿，查不通就换回原来的 ----
  let confirmMac = $state(false);
  let macBusy = $state(false);

  async function renewMac() {
    macBusy = true;
    msg = { level: 'info', text: t('common.applying') };
    const r = await post('uplink_mac_renew', {});
    macBusy = false;
    confirmMac = false;
    msg = r.ok
      ? { level: 'ok', text: app.status?.unlock_method === 'device' ? t('system.mac_renew_ok_device') : t('system.mac_renew_ok_boot') }
      : { level: 'fail', text: codeText(r.error) };
    await refresh();
  }

  async function lockNow() {
    confirmLock = false;
    const r = await post('lock', {});
    if (!r.ok) msg = { level: 'fail', text: codeText(r.error) };
    await refresh();
  }

  // ---- 紧急清除：按住 3 秒，松手就取消 ----
  const HOLD_MS = 3000;
  let holding = $state(false);
  let wiping = $state(false);
  let progress = $state(0);
  let started = 0;
  let raf = 0;
  let wiped = $state(false);

  function holdStart(e: Event) {
    e.preventDefault();
    if (holding || wiping || wiped) return;
    holding = true;
    started = performance.now();
    const tick = () => {
      if (!holding) return;
      progress = Math.min(1, (performance.now() - started) / HOLD_MS);
      if (progress >= 1) {
        holding = false;
        void wipe();
        return;
      }
      raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
  }

  function holdEnd() {
    holding = false;
    progress = 0;
    cancelAnimationFrame(raf);
  }

  $effect(() => {
    if (page !== 'wipe') {
      holdEnd();
      return;
    }
    const stop = () => holdEnd();
    const onVis = () => {
      if (document.visibilityState !== 'visible') holdEnd();
    };
    window.addEventListener('blur', stop);
    document.addEventListener('visibilitychange', onVis);
    return () => {
      holdEnd();
      window.removeEventListener('blur', stop);
      document.removeEventListener('visibilitychange', onVis);
    };
  });

  async function wipe() {
    if (wiping || wiped) return;
    wiping = true;
    msg = { level: 'info', text: t('wipe.working') };
    try {
      const r = await post('wipe', {});
      if (r.ok) {
        wiped = true;
        // TPM 那一步失败时清除照样完成，但要如实说（D81）
        msg = r.status?.device_key_remaining ? { level: 'fail', text: t('wizard.key_remaining') } : null;
        app.wizard = null;
      } else msg = { level: 'fail', text: codeText(r.error) };
      progress = 0;
      await refresh();
    } finally {
      wiping = false;
    }
  }
</script>

{#if page}
  <header class="top col"><button class="back" type="button" onclick={() => openPage(null)}><Icon name="chev-left" />{t('tab.system')}</button>
    <h1 class="ttl">{t('system.' + page)}</h1></header>
{:else}
  <header class="top"><h1 class="ttl">{t('tab.system')}</h1></header>
{/if}
<main class="main">
  {#if msg}<Hint level={msg.level}><p data-test="system-msg">{msg.text}</p></Hint>{/if}
  {#if page === 'password'}
    <form class="card" onsubmit={rekey}>
      <label class="fld">{t('system.current_pw')}<input type="password" bind:value={current} autocomplete="current-password" name="current" required /></label>
      <label class="fld">{t('system.new_pw')}<input type="password" bind:value={next} autocomplete="new-password" name="next" /><span class="mut sm">{t('system.new_pw_hint')}</span></label>
      <div class="cap">{t('system.unlock_method')}</div>
      <p class="sm mut">{t('system.unlock_intro')}</p>
      <div class="radio"><input type="radio" id="m-device" bind:group={method} value="device" disabled={!deviceOk} aria-describedby={deviceOk ? undefined : 'device-off'} />
        <label for="m-device"><span class="strong">{t('system.device')}</span><br /><span class="sm">{t('system.device_text')}</span>
          <ul class="list sm mut"><li>{t('system.device_p1')}</li><li>{t('system.device_p2')}</li><li>{t('system.device_p3')}</li></ul>
          {#if !deviceOk}<span id="device-off" class="sm badc" data-test="device-off">{t('system.device_unavailable')}{codeText(app.status?.device_unlock_reason)}</span>{/if}</label></div>
      <div class="radio"><input type="radio" id="m-pass" bind:group={method} value="passphrase" />
        <label for="m-pass"><span class="strong">{t('system.passphrase')}</span><br /><span class="sm">{t('system.passphrase_text')}</span>
          <ul class="list sm mut"><li>{t('system.passphrase_p1')}</li><li>{t('system.passphrase_p2')}</li><li>{t('system.passphrase_p3')}</li></ul></label></div>
      <button class="btn pri wide" type="submit" disabled={busy} data-test="rekey-save">{t('common.save')}</button>
    </form>
  {:else if page === 'uplink'}
    {#if wlup?.available}
      <!-- 网线和 WiFi 同一时刻只用一种（§6.8）：网线这边保存就换回网线上联，WiFi 这边连上就换成 WiFi 上联 -->
      <div class="seg" role="group" aria-label={t('system.uplink')}>
        <button type="button" class:on={uplinkKind === 'wired'} aria-pressed={uplinkKind === 'wired'} onclick={() => (uplinkKind = 'wired')} data-test="uplink-kind-wired">{t('uplink.kind_wired')}</button>
        <button type="button" class:on={uplinkKind === 'wifi'} aria-pressed={uplinkKind === 'wifi'} onclick={() => (uplinkKind = 'wifi')} data-test="uplink-kind-wifi">{t('uplink.kind_wifi')}</button>
      </div>
    {/if}
    {#if uplinkKind === 'wifi' && wlup?.available}
      <WlupForm />
    {:else}
      {#if wlup?.in_use}<p class="sm mut" data-test="uplink-wired-note">{t('uplink.wired_note')}</p>{/if}
      <UplinkForm ondone={() => { msg = { level: 'ok', text: t('uplink.saved') }; }} />
    {/if}
  {:else if page === 'wifi'}
    <WifiForm />
  {:else if page === 'engine'}
    <EngineForm />
  {:else if page === 'firmware'}
    <FirmwareForm />
  {:else if page === 'backup'}
    <BackupForm />
  {:else if page === 'duress'}
    <DuressForm onbackup={() => openPage('backup')} />
  {:else if page === 'echo'}
    <EchoForm />
  {:else if page === 'wipe'}
    {#if wiped}
      <Hint level="ok"><p>{t('wipe.done')}</p></Hint>
    {:else}
      <section class="card">
        <h3>{t('wipe.title')}</h3>
        <ul class="list sm"><li>{t('wipe.item1')}</li><li>{t('wipe.item2')}</li><li>{t('wipe.item3')}</li><li>{t('wipe.item4')}</li></ul>
        <p class="sm mut">{t('wipe.how')}</p>
        <button class="btn dng solid wide hold" type="button" data-test="wipe-hold" disabled={wiping}
          onpointerdown={holdStart} onpointerup={holdEnd} onpointerleave={holdEnd} onpointercancel={holdEnd} onblur={holdEnd}
          onkeydown={(e) => { if (e.key === ' ' || e.key === 'Enter') { e.preventDefault(); if (!holding) holdStart(e); } }} onkeyup={holdEnd}
          oncontextmenu={(e) => e.preventDefault()}>
          <span class="fill" style:width={`${Math.round(progress * 100)}%`}></span>
          <span>{holding ? t('wipe.holding') : t('wipe.hold')}</span>
        </button>
        <p class="sm mut">{t('wipe.release')}</p>
      </section>
    {/if}
  {:else}
    {#snippet go(label: string, value: string, onclick: () => void, test?: string, mark?: { text: string; warn: boolean } | null)}
      <li class="lnk"><button class="lrow" type="button" {onclick} data-test={test}><span class="grow">{label}</span>
        {#if mark}<span class={'chip ' + (mark.warn ? 'warn' : 'ok')} data-test={test + '-update'}>{mark.text}</span>{/if}
        {#if value}<span class="val">{value}</span>{/if}<Icon name="chev" cls="ic go" /></button></li>
    {/snippet}
    <section class="grp" aria-labelledby="sec-title">
      <h2 class="cap" id="sec-title">{t('system.security')}</h2>
      <ul class="lst">
        {@render go(t('system.password'), '', () => openPage('password'), 'open-password')}
        {@render go(t('system.unlock_method'), app.status?.unlock_method === 'passphrase' ? t('system.passphrase_short') : t('system.device_short'), () => openPage('password'), 'open-unlock')}
        {@render go(t('system.backup'), '', () => openPage('backup'), 'open-backup')}
        {@render go(t('system.duress'), '', () => openPage('duress'), 'open-duress')}
        {#if app.status?.unlock_method === 'passphrase'}
          {#if confirmLock}
            <li class="form" data-test="lock-confirm"><p class="sm">{t('system.lock_q')}</p>
              <div class="btns"><button class="btn" type="button" onclick={() => (confirmLock = false)}>{t('common.cancel')}</button>
                <button class="btn dng solid" type="button" onclick={lockNow} data-test="lock-yes">{t('system.lock')}</button></div></li>
          {:else}
            <li class="lnk"><button class="lrow" type="button" onclick={() => (confirmLock = true)} data-test="lock-now"><Icon name="lock" /><span class="grow">{t('system.lock_now')}</span></button></li>
          {/if}
        {/if}
      </ul>
    </section>
    <section class="grp" aria-labelledby="net-title">
      <h2 class="cap" id="net-title">{t('system.network')}</h2>
      <ul class="lst">
        {@render go(t('system.uplink'), wlup?.in_use ? (wlup.current ? t('uplink.wifi_value', { ssid: wlup.current }) : t('uplink.kind_wifi'))
          : t('uplink.' + (app.view?.uplinks?.[0]?.mode ?? 'dhcp')), () => openPage('uplink'), 'open-uplink')}
        {@render go(t('system.wifi'), app.view?.wifi?.radio ? (app.view.wifi.ssid ?? '') : t('wifi.none'), () => openPage('wifi'), 'open-wifi')}
        {#if app.view?.mac_renew}
          {#if confirmMac}
            <li class="form" data-test="mac-confirm"><p class="sm">{t('system.mac_renew_q')}</p>
              <div class="btns"><button class="btn" type="button" disabled={macBusy} onclick={() => (confirmMac = false)}>{t('common.cancel')}</button>
                <button class="btn pri" type="button" disabled={macBusy} onclick={renewMac} data-test="mac-yes">{t('system.mac_renew_yes')}</button></div></li>
          {:else}
            <li class="lnk"><button class="lrow" type="button" onclick={() => (confirmMac = true)} data-test="mac-renew"><Icon name="refresh" />
              <span class="grow">{t('system.mac_renew')}<br /><span class="li-s">{t('system.mac_renew_hint')}</span></span></button></li>
          {/if}
        {/if}
        <!-- 网口（§6.7、§7.3）：v0.1 角色按平台固定，只显示角色和隔离检测的状态（D108） -->
        {#each ports as p (p.dev)}
          <li data-test={'port-' + p.dev}><div class="grow"><div class="mono">{p.dev}</div>
            <div class="li-s">{p.state === 'uplink' ? t('port.role.uplink') : t('port.role.client')}</div></div>
            <span class={'chip ' + portChip(p)} data-test={'port-state-' + p.dev}>{portText(p)}</span></li>
        {/each}
        {#if ports.length}<li class="form"><p class="li-s" data-test="port-hint">{t('port.fixed_hint', { uplink: uplinkPorts })}</p></li>{/if}
      </ul>
    </section>
    <section class="grp" aria-labelledby="dev-title">
      <h2 class="cap" id="dev-title">{t('system.device_section')}</h2>
      <ul class="lst">
        {@render go(t('system.engine'), app.status?.engine?.version ?? '', () => openPage('engine'), 'open-engine', badge(ups?.engine))}
        {#if app.status?.firmware}{@render go(t('system.firmware'), app.status.firmware.version, () => openPage('firmware'), 'open-firmware', badge(ups?.firmware))}{/if}
        <li class="form"><label class="switch"><span><span>{t('system.auto_update')}</span><br /><span class="li-s">{t('system.auto_update_hint')}</span></span>
          <input type="checkbox" role="switch" checked={app.view?.auto_update?.security ?? false} disabled={autoBusy}
            onchange={(e) => setAuto(e.target as HTMLInputElement)} name="auto-update" data-test="auto-update" /></label></li>
        <li><div class="grow"><div>{t('system.time')}</div>
          {#if clock?.last_sync}<div class="li-s">{t('time.last_sync', { time: new Date(clock.last_sync).toLocaleString(i18n.lang === 'en' ? 'en-US' : 'zh-CN') })}</div>{/if}
          {#if clock?.state === 'synced' && clock.source}<div class="li-s" data-test="clock-source">{clock.source === 'echo' ? t('time.via_echo') : t('time.via_hosts')}</div>{/if}
          {#if clock?.disagree}<div class="sm warnc" data-test="clock-disagree">{t('time.disagree')}</div>{/if}</div>
          <span class={'chip ' + (clock?.state === 'synced' ? 'ok' : '')} data-test="clock-state">{clock?.state === 'synced' ? t('time.synced') : clock?.state === 'browser' ? t('time.browser') : t('time.unsynced')}</span></li>
        <!-- 自己的服务器（D136）：设了回显地址时线路检测、出口 IP、对时都只问它 -->
        {@render go(t('system.echo'), app.view?.echo ? t('echo.on') : t('echo.off'), () => openPage('echo'), 'open-echo')}
      </ul>
    </section>
    <section class="grp" aria-labelledby="lang-title">
      <h2 class="cap" id="lang-title">{t('lang.label')}</h2>
      <LangPick value={i18n.lang} onpick={(l) => chooseLang(l)} plain />
    </section>
    <section class="grp" aria-labelledby="about-title">
      <h2 class="cap" id="about-title">{t('system.about')}</h2>
      <ul class="lst">
        <li class="form"><div>{t('system.fingerprint')}</div><div class="mono" data-test="fingerprint">{fingerprint}</div>
          <div class="li-s">{t('system.fingerprint_hint')}</div></li>
        <!-- 第三方软件的许可声明（§17 R6、D94）：privweb 的 /licenses.txt，镜像里的 /usr/share/mask/licenses/THIRD_PARTY_NOTICES.txt。
             纯文本，新标签页里打开（不离开管理页面） -->
        <li class="lnk"><a class="lrow" href="/licenses.txt" target="_blank" rel="noopener noreferrer" data-test="open-licenses">
          <span class="grow"><span class="li-t">{t('system.licenses')}</span><span class="li-s">{t('system.licenses_text')}</span></span>
          <span class="val">{t('system.licenses_open')}</span><Icon name="chev" cls="ic go" /></a></li>
      </ul>
    </section>
    <section class="grp" aria-labelledby="emg-title">
      <h2 class="cap" id="emg-title">{t('system.emergency')}</h2>
      <button class="lrow dng" type="button" onclick={() => openPage('wipe')} data-test="open-wipe">
        <Icon name="trash" /><span class="grow"><span class="strong">{t('system.wipe')}</span><br /><span class="sm mut">{t('system.wipe_text')}</span></span>
        <Icon name="chev" cls="ic go" /></button>
    </section>
  {/if}
</main>
