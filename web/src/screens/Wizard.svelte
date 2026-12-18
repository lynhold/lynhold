<script lang="ts">
  // 首次启动向导（§12.2，D76–D78，设计稿 Wizard1、Wizard3、WizardUplink、Wizard4、Wizard5）：
  // 语言和管理员密码 → WiFi → 导入第一个节点（上联口没拿到地址时先多一步：网线的方式，或者连一个 WiFi 网络）→ 自检。
  // 解锁方式不问（默认设备绑定，D77）；这台设备没有能用的 TPM 时改用口令解锁，并说明断电后的后果（D81）。
  // 证书指纹不要求核对（D78）。设备的时钟和浏览器相差超过 2 分钟、开机以来又未经隧道校准时，初始化以后按浏览器的
  // 时间校准一次（D85：导入时首次联网要验证证书，时间有误时会失败），说一句。
  // 设置用 WiFi 是公开的（D93）：第 2 步必须换掉 WiFi；改过以后没人从新 WiFi 连回来、设备改回了设置用 WiFi，回到这一步
  import { post } from '../lib/api';
  import { app, afterLogin, chooseLang, clockOff, refresh, setTimeFromBrowser } from '../lib/app.svelte';
  import { codeText, i18n, t } from '../lib/i18n.svelte';
  import { mustChange } from '../lib/setupwifi';
  import Hint from '../components/Hint.svelte';
  import ImportForm from '../components/ImportForm.svelte';
  import OpenConnectForm from '../components/OpenConnectForm.svelte';
  import RestoreForm from '../components/RestoreForm.svelte';
  import LangPick from '../components/LangPick.svelte';
  import UplinkForm from '../components/UplinkForm.svelte';
  import WifiForm from '../components/WifiForm.svelte';
  import WlupForm from '../components/WlupForm.svelte';
  import Icon from '../components/Icon.svelte';

  const step = $derived(app.wizard ?? (app.pub?.initialized ? 'wifi' : 'password'));
  const num = $derived({ password: 1, wifi: 2, uplink: 3, import: 3, check: 4 }[step]);

  // ---- 第 1 步 ----
  let pw1 = $state('');
  // 首次配置用 OpenConnect 服务器（D121）：导入框换成 OpenConnect 表单
  let viaOc = $state(false);
  // 第 3 步也可以从备份恢复（D133）：恢复成功就到自检
  let viaBackup = $state(false);
  let pw2 = $state('');
  let busy = $state(false);
  let error = $state('');

  // 密码的规则先说出来；不满足时按钮看起来是灰的，点了也说清楚还差什么（J8）
  const MIN = 8;
  const short = $derived(pw1.length > 0 && pw1.length < MIN);
  const mismatch = $derived(pw2.length > 0 && pw1 !== pw2);
  const ready = $derived(pw1.length >= MIN && pw1 === pw2);
  let tried = $state(false);
  /** 没有能用的 TPM：设备绑定不可用，初始化成口令解锁 */
  const noTpm = $derived(app.pub?.device_unlock_available === false);

  async function init(e: SubmitEvent) {
    e.preventDefault();
    error = '';
    tried = true;
    if (pw1.length < MIN) return void (error = t('wizard.pw_short', { n: MIN - pw1.length }));
    if (pw1 !== pw2) return void (error = pw2 ? t('wizard.pw_mismatch') : t('wizard.pw_again_empty'));
    busy = true;
    await post('set_language', { lang: i18n.lang });
    const r = await post('init', { method: noTpm ? 'passphrase' : 'device', password: pw1 });
    busy = false;
    if (!r.ok) return void (error = codeText(r.error));
    pw1 = pw2 = '';
    app.wizard = 'wifi';
    await afterLogin();
    if (clockOff()) calibrated = (await setTimeFromBrowser()).ok;
  }

  /** 初始化以后按浏览器的时间校准过设备的时钟 */
  let calibrated = $state(false);

  // ---- 上联口：导入之前看一眼，约 20 秒还没拿到地址才多出一步（D75） ----
  let waitingUplink = $state(false);
  /** 上联那一步：网线（自动获取、手动地址、拨号）还是 WiFi。已经在向导里连过 WiFi 时停在 WiFi */
  let uplinkKind = $state<'wired' | 'wifi'>(app.view?.wlup?.in_use ? 'wifi' : 'wired');

  async function toImport() {
    await refresh();
    if (!app.pub?.uplink_up) {
      waitingUplink = true;
      for (let i = 0; i < 20 && !app.pub?.uplink_up; i++) {
        await new Promise((r) => setTimeout(r, 1000));
        await refresh();
      }
      waitingUplink = false;
    }
    app.wizard = app.pub?.uplink_up ? 'import' : 'uplink';
  }

  // 停在"上游没有自动分配地址"这一步时，接通了就自己往下走（不用点任何东西）
  $effect(() => {
    if (step === 'uplink' && app.pub?.uplink_up) app.wizard = 'import';
  });

  // 设置用 WiFi 是公开的、设备又在用它（改过的 WiFi 5 分钟里没人连回来，设备改回了设置用 WiFi）：回到第 2 步。
  // 只看上一次修改以后才问到的视图（刚发出修改时缓存的视图还是旧的）
  $effect(() => {
    if ((step === 'uplink' || step === 'import') && mustChange(app.view?.wifi) && app.viewAskedAt > app.wifiSentAt) {
      app.wizard = 'wifi';
    }
  });

  async function retryDhcp() {
    await post('set_uplink', { addr: { mode: 'dhcp' } });
    await toImport();
  }

  // ---- 自检 ----
  const st = $derived(app.status);
  const ok = $derived(st?.state === 'protected');

  // ---- 紧急状态（guard 被改动）：紧急状态下清除过、重新设了口令，向导里也要能恢复，不然走不下去 ----
  const emergency = $derived(app.pub?.initialized === true && app.pub?.state === 'emergency');
  let recovering = $state(false);
  let recoverError = $state('');

  async function recover() {
    recovering = true;
    recoverError = '';
    const r = await post('recover', {});
    recovering = false;
    if (!r.ok) recoverError = r.error?.startsWith('guard_') || r.error?.startsWith('routing_') ? t('emergency.still') : codeText(r.error);
    await refresh();
  }
</script>

<div class="scr">
  <header class="top"><span class="steps">{t('wizard.step', { n: num, total: 4 })}</span></header>
  <main class="main solo">
    {#if emergency && step !== 'password'}
      <section class="hero bad" data-test="wizard-emergency"><div class="head"><span class="badge"><Icon name="shield-x" cls="ic lg" /></span>
        <div><h2>{t('emergency.title')}</h2><p>{t('emergency.text')}</p></div></div></section>
      {#if recoverError}<p class="badc sm" role="alert">{recoverError}</p>{/if}
      <button class="btn pri wide" type="button" disabled={recovering} onclick={recover} data-test="wizard-recover">{t('emergency.recover')}</button>
      <p class="mut sm">{t('emergency.note')}</p>
    {/if}
    {#if step === 'password'}
      <h2 class="ttl">{t('wizard.pw_title')}</h2>
      <LangPick value={i18n.lang} onpick={(l) => chooseLang(l)} />
      <form class="card" onsubmit={init} novalidate>
        <label class="fld">{t('wizard.pw')}<input type="password" bind:value={pw1} oninput={() => (error = '')} autocomplete="new-password" name="new-password" aria-describedby="pw-rule" />
          <span id="pw-rule" class="sm" class:mut={!short} class:badc={short && tried} data-test="pw-rule">{short ? t('wizard.pw_short', { n: MIN - pw1.length }) : t('wizard.pw_rule', { n: MIN })}</span></label>
        <label class="fld">{t('wizard.pw_again')}<input type="password" bind:value={pw2} oninput={() => (error = '')} autocomplete="new-password" name="new-password-2" />
          {#if mismatch && pw2.length >= Math.min(pw1.length, MIN)}<span class="sm badc" data-test="pw-mismatch">{t('wizard.pw_mismatch')}</span>{/if}</label>
        <p class="mut sm">{t('wizard.pw_note')}</p>
        {#if noTpm}
          <Hint level="info"><p class="strong" data-test="no-tpm">{t('wizard.no_tpm')}</p>
            <p class="sm">{t('wizard.no_tpm_text')}</p>
            {#if app.pub?.device_unlock_reason}<p class="sm mut">{codeText(app.pub.device_unlock_reason)}</p>{/if}</Hint>
        {/if}
        {#if app.pub?.device_key_remaining}
          <Hint level="fail"><p data-test="key-remaining">{t('wizard.key_remaining')}</p></Hint>
        {/if}
        <p class="mut sm">{t('wizard.cert_note')}</p>
        {#if error}<p class="badc sm" role="alert" data-test="init-error">{error}</p>{/if}
        <button class="btn pri wide" class:off={!ready} type="submit" disabled={busy} aria-describedby="pw-rule" data-test="init">{t('common.next')}</button>
      </form>
    {:else if step === 'wifi'}
      <h2 class="ttl">{waitingUplink ? t('wizard.uplink_wait_title') : t('wizard.wifi_title')}</h2>
      {#if calibrated}<p class="sm mut" data-test="clock-calibrated">{t('time.calibrated')}</p>{/if}
      {#if waitingUplink}
        <p class="mut"><span class="spin"></span> {t('wizard.uplink_waiting')}</p>
      {:else}
        <WifiForm ondone={toImport} onskip={toImport} />
      {/if}
    {:else if step === 'uplink'}
      <h2 class="ttl">{t('wizard.uplink_title')}</h2>
      {#if app.view?.wlup?.available}
        <!-- 只有 WiFi 的地方（酒店、机场）：连一个 WiFi 网络当上联（§6.8）；连上以后 uplink_up 为真，自己往下走 -->
        <div class="seg" role="group" aria-label={t('system.uplink')}>
          <button type="button" class:on={uplinkKind === 'wired'} aria-pressed={uplinkKind === 'wired'} onclick={() => (uplinkKind = 'wired')} data-test="uplink-kind-wired">{t('uplink.kind_wired')}</button>
          <button type="button" class:on={uplinkKind === 'wifi'} aria-pressed={uplinkKind === 'wifi'} onclick={() => (uplinkKind = 'wifi')} data-test="uplink-kind-wifi">{t('uplink.kind_wifi')}</button>
        </div>
      {/if}
      {#if uplinkKind === 'wifi' && app.view?.wlup?.available}
        <p>{t('wizard.uplink_wifi')}</p>
        <WlupForm />
      {:else}
        <p>{t('wizard.uplink_text')}</p>
        <ul class="list sm"><li>{t('nouplink.check1')}</li><li>{t('nouplink.check2')}</li></ul>
        <button class="btn wide" type="button" onclick={retryDhcp} data-test="uplink-retry">{t('wizard.uplink_retry')}</button>
        <p class="sm">{t('wizard.uplink_manual')}</p>
        <UplinkForm manual ondone={toImport} />
      {/if}
    {:else if step === 'import'}
      <h2 class="ttl">{t('wizard.import_title')}</h2>
      <p class="sm">{t('wizard.import_text')}</p>
      {#if viaOc}
        <OpenConnectForm first oncancel={() => (viaOc = false)} ondone={() => (app.wizard = 'check')} onuplink={() => (app.wizard = 'uplink')} />
      {:else if viaBackup}
        <RestoreForm first ondone={() => (app.wizard = 'check')} />
        <button class="btn link" type="button" onclick={() => (viaBackup = false)} data-test="wizard-import">{t('backup.wizard_back')}</button>
      {:else}
        <ImportForm first ondone={() => (app.wizard = 'check')} onuplink={() => (app.wizard = 'uplink')} />
        <button class="btn link" type="button" onclick={() => (viaOc = true)} data-test="wizard-oc">{t('oc.wizard_link')}</button>
        <button class="btn link" type="button" onclick={() => (viaBackup = true)} data-test="wizard-backup">{t('backup.wizard_link')}</button>
      {/if}
    {:else}
      <h2 class="ttl">{t('wizard.check_title')}</h2>
      {#if ok}
        <section class="hero ok"><div class="head"><span class="badge"><Icon name="shield-ok" cls="ic lg" /></span>
          <div><h2>{t('wizard.check_ok')}</h2><p>{t('wizard.check_ok_text')}</p></div></div></section>
        <section class="card">
          <div class="row"><span class="rl"><Icon name="check" cls="ic okc" />{t('safety.firewall')}</span><span class="sm mut">{t('safety.firewall_ok')}</span></div>
          <div class="row"><span class="rl"><Icon name="check" cls="ic okc" />{t('wizard.check_tunnel')}</span><span class="sm mut">{app.view?.chains.find((c) => c.id === st?.line)?.name ?? ''}</span></div>
          <div class="row"><span class="rl"><Icon name="check" cls="ic okc" />{t('overview.exit_ip')}</span><span class="mono" data-test="exit-ip">{st?.exit_ip ?? t('common.unknown')}</span></div>
          <div class="row"><span class="rl"><Icon name="check" cls="ic okc" />{t('safety.dns')}</span><span class="sm mut">{t('safety.dns_ok')}</span></div>
        </section>
        <button class="btn pri wide" type="button" onclick={() => { app.wizard = null; app.tab = 'overview'; }} data-test="wizard-done">{t('wizard.done')}</button>
      {:else if st && (st.state === 'fail_closed' || st.state === 'emergency')}
        <Hint level="fail"><p>{t('wizard.check_fail')}</p><p class="sm">{codeText(st.reason)}</p></Hint>
        {#if app.view?.configured}
          <!-- 配置已经保存（从备份恢复时线路不通也留下，D133）：线路通了自己恢复，到总览看原因和可执行的操作 -->
          <p class="sm" data-test="wizard-kept">{t('wizard.check_kept')}</p>
          <button class="btn pri wide" type="button" onclick={() => { app.wizard = null; app.tab = 'overview'; }} data-test="wizard-overview">{t('wizard.to_overview')}</button>
        {/if}
        <button class="btn wide" type="button" onclick={() => (app.wizard = 'import')} data-test="wizard-retry">{t('wizard.check_retry')}</button>
      {:else}
        <p class="mut"><span class="spin"></span> {t('wizard.checking')}</p>
      {/if}
    {/if}
  </main>
</div>
