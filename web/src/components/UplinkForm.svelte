<script lang="ts">
  // 上联口拿地址的方式（D75，设计稿 WizardUplink、Overview-NoUplink）：自动获取（默认）、手动填写、拨号上网
  import { post } from '../lib/api';
  import { app, refresh } from '../lib/app.svelte';
  import { codeText, t } from '../lib/i18n.svelte';
  import { maskOf, prefixOf } from '../lib/net';

  // manual：向导里"网线连接正常，宽带需要手动设置"——自动获取另有"重新自动获取"按钮，这里只给手动地址和拨号上网
  let { ondone, oncancel, manual = false }: { ondone?: () => void; oncancel?: () => void; manual?: boolean } = $props();
  const pick = (m: 'dhcp' | 'static' | 'pppoe') => (manual && m === 'dhcp' ? 'static' : m);
  const cur = $derived(app.view?.uplinks?.[0] ?? null);
  const [initIp, initPfx] = (app.view?.uplinks?.[0]?.address ?? '').split('/');
  const initMask = initPfx && /^\d+$/.test(initPfx) ? maskOf(Number(initPfx)) : null;
  let mode = $state<'dhcp' | 'static' | 'pppoe'>(pick(app.view?.uplinks?.[0]?.mode ?? 'dhcp'));
  let address = $state(initIp ?? '');
  let mask = $state(initMask ?? '255.255.255.0');
  let gateway = $state(app.view?.uplinks?.[0]?.gateway ?? '');
  let username = $state(app.view?.uplinks?.[0]?.username ?? '');
  let password = $state('');
  let seeded = !!app.view?.uplinks?.[0];

  $effect.pre(() => {
    if (!seeded && cur) {
      seeded = true;
      mode = pick(cur.mode);
      const [ip, pfx] = (cur.address ?? '').split('/');
      address = ip ?? '';
      mask = (pfx && /^\d+$/.test(pfx) ? maskOf(Number(pfx)) : null) ?? '255.255.255.0';
      gateway = cur.gateway ?? '';
      username = cur.username ?? '';
    }
  });
  let busy = $state(false);
  let error = $state('');
  let done = $state(false);

  async function save(e: SubmitEvent) {
    e.preventDefault();
    error = '';
    let addr: Record<string, string>;
    if (mode === 'static') {
      const p = prefixOf(mask);
      if (p === null) return void (error = t('uplink.bad_mask'));
      addr = { mode: 'static', address: `${address.trim()}/${p}`, gateway: gateway.trim() };
    } else if (mode === 'pppoe') {
      addr = { mode: 'pppoe', username, password };
    } else {
      addr = { mode: 'dhcp' };
    }
    busy = true;
    const r = await post('set_uplink', cur ? { dev: cur.dev, addr } : { addr });
    busy = false;
    if (!r.ok) return void (error = codeText(r.error));
    password = '';
    done = true;
    void refresh();
    ondone?.();
  }
</script>

<form class="card" onsubmit={save}>
  {#if !manual}
    <div class="radio"><input type="radio" id="up-dhcp" bind:group={mode} value="dhcp" /><label for="up-dhcp"><span class="strong">{t('uplink.dhcp')}</span><br /><span class="mut sm">{t('uplink.dhcp_hint')}</span></label></div>
  {/if}
  <div class="radio"><input type="radio" id="up-static" bind:group={mode} value="static" /><label for="up-static"><span class="strong">{t('uplink.static')}</span></label></div>
  {#if mode === 'static'}
    <label class="fld">{t('uplink.address')}<input type="text" bind:value={address} inputmode="decimal" name="address" placeholder="192.168.1.50" /></label>
    <label class="fld">{t('uplink.mask')}<input type="text" bind:value={mask} inputmode="decimal" name="mask" /></label>
    <label class="fld">{t('uplink.gateway')}<input type="text" bind:value={gateway} inputmode="decimal" name="gateway" placeholder="192.168.1.1" /></label>
    <p class="mut sm">{t('uplink.static_hint')}</p>
  {/if}
  <div class="radio"><input type="radio" id="up-pppoe" bind:group={mode} value="pppoe" /><label for="up-pppoe"><span class="strong">{t('uplink.pppoe')}</span></label></div>
  {#if mode === 'pppoe'}
    <label class="fld">{t('uplink.username')}<input type="text" bind:value={username} autocomplete="off" name="ppp-user" /></label>
    <label class="fld">{t('uplink.ppp_password')}<input type="password" bind:value={password} autocomplete="off" name="ppp-password" /></label>
    <p class="mut sm">{t('uplink.pppoe_hint')}</p>
  {/if}
  {#if error}<p class="badc sm" role="alert">{error}</p>{/if}
  {#if done && !error}<p class="okc sm" role="status">{t('uplink.saved')}</p>{/if}
  <div class="btns">
    {#if oncancel}<button class="btn" type="button" onclick={oncancel}>{t('common.back')}</button>{/if}
    <button class="btn pri" type="submit" disabled={busy} data-test="uplink-save">{busy ? t('common.applying') : t('common.save')}</button>
  </div>
</form>
