<script lang="ts">
  // 解锁页（口令模式断电重启后）和登录页（设计稿 Lock、Login）。密码错误两处看起来一样；
  // 连续错误时 privd 回得越来越慢（或者 privweb 回 429）：只说"请稍等"，不说错了几次（§12.3）。
  // 设备绑定模式却停在锁定状态：读不到 TPM 里的设备密钥（D81）。管理员口令解不开配置，这一页说明原因；
  // 登录以后只剩一件能做的事：紧急清除、重新设置
  import { post } from '../lib/api';
  import { afterLogin, app, chooseLang, refresh, SLOW_MS } from '../lib/app.svelte';
  import { i18n, t, codeText } from '../lib/i18n.svelte';
  import LangPick from '../components/LangPick.svelte';

  let { mode, overlay = false }: { mode: 'unlock' | 'login'; overlay?: boolean } = $props();
  let password = $state('');
  let busy = $state(false);
  let slow = $state(false);
  let error = $state('');
  /** 设备绑定模式、读不到设备密钥 */
  const deviceFail = $derived(mode === 'unlock' && app.pub?.unlock_method === 'device');
  let confirmWipe = $state(false);

  async function wipe() {
    busy = true;
    const r = await post('wipe', {});
    busy = false;
    if (!r.ok) error = codeText(r.error);
    confirmWipe = false;
    await refresh();
  }

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    if (busy || !password) return;
    busy = true;
    error = '';
    const timer = setTimeout(() => (slow = true), SLOW_MS);
    let r = await post(mode, { password });
    // 设备绑定模式：解锁会再读一次 TPM（TPM 刚才只是暂时出错时这样就恢复了）；还是读不到设备密钥时
    // 口令本身是对的，改为登录，好让管理员做紧急清除
    if (deviceFail && !r.ok && /^(device_key_|tpm_)/.test(r.error ?? '')) r = await post('login', { password });
    clearTimeout(timer);
    slow = false;
    busy = false;
    if (r.ok) {
      password = '';
      // 设备绑定模式下改为登录的：仍是锁定状态，这一页换成紧急清除
      await afterLogin();
      return;
    }
    if (r.error === 'auth_failed') error = t('auth.wrong');
    else if (r.error === 'too_many_requests') error = t('auth.wait');
    else error = codeText(r.error);
  }
</script>

<div class={overlay ? 'overlay' : ''}>
  <div class={overlay ? 'card' : 'solo-page'}>
    {#if !overlay}<div class="brand">{t('app.title')}</div>{/if}
    {#if deviceFail}
      <h2 class="ttl" data-test="device-key-fail">{t('auth.device_key_title')}</h2>
      <p class="strong">{codeText(app.pub?.reason)}</p>
      <p class="mut">{t('auth.device_key_text')}</p>
      <p class="mut">{t('auth.device_key_action')}</p>
    {:else}
      <h2 class="ttl">{mode === 'unlock' ? t('auth.locked_title') : t('auth.login_title')}</h2>
      <p class="mut">{mode === 'unlock' ? t('auth.locked_text') : overlay ? t('auth.again_text') : t('auth.login_text')}</p>
    {/if}
    {#if deviceFail && app.authed}
      <section class="card">
        {#if confirmWipe}
          <p class="sm" data-test="device-wipe-q">{t('auth.device_key_wipe_q')}</p>
          <div class="btns"><button class="btn" type="button" onclick={() => (confirmWipe = false)}>{t('common.cancel')}</button>
            <button class="btn dng solid" type="button" disabled={busy} onclick={wipe} data-test="device-wipe-yes">{t('system.wipe')}</button></div>
        {:else}
          <button class="btn dng wide" type="button" onclick={() => (confirmWipe = true)} data-test="device-wipe">{t('auth.device_key_wipe')}</button>
        {/if}
        {#if error}<p class="badc sm" role="alert" data-test="auth-error">{error}</p>{/if}
      </section>
    {:else}
    <form class="card" onsubmit={submit}>
      <label class="fld">{t('auth.password')}
        <input type="password" autocomplete="current-password" bind:value={password} name="password" required />
      </label>
      {#if error}<p class="badc sm" role="alert" data-test="auth-error">{error}</p>{/if}
      {#if slow}<p class="mut sm" role="status"><span class="spin"></span> {t('auth.wait')}</p>{/if}
      <button class="btn pri wide" type="submit" disabled={busy} data-test="auth-submit">
        {mode === 'unlock' && !deviceFail ? t('auth.unlock') : t('auth.login')}
      </button>
    </form>
    {/if}
    {#if !overlay}
      <LangPick value={i18n.lang} onpick={(l) => chooseLang(l)} />
      <p class="mut sm">{t('auth.private_hint')}</p>
    {/if}
  </div>
</div>
