<script lang="ts">
  // 改 WiFi（向导第 2 步和"系统"页共用，设计稿 Wizard3、WiFi）。先回复、2 秒后生效；
  // 生效以后几分钟里要从新 WiFi 连回来，否则设备自己改回原来的（§6.5）。
  // "防止定位服务收录"开关（D92）：打开时名称末尾加 _nomap。开关按现在的名称定（ssid.ts 的 deriveName），
  // 只改密码时名称不变；输入框下面和"正在切换"里写的都是最终的名称，用户要在手机上找的就是它。
  // 设置用 WiFi 是公开的（D93，setupwifi.ts）：还在用它时没有"保留当前设置"，写明原因。发出的修改没有留下（5 分钟里
  // 没人从新 WiFi 连回来、设备改回了原来的；或者没能生效）：按发出以后才问到的视图判断，表单回来，带着设备的提示
  // 国家或地区（W1，D125）：向导里默认值按浏览器的时区推（country.ts），"系统"页是设备现在的。频段和信道（W2）只在
  // "系统"页；换了国家时信道一律自动。"系统"页的密码可以留空（沿用现在的），也有"扫码加入"（W4，WifiQr）
  import { post } from '../lib/api';
  import { app } from '../lib/app.svelte';
  import { guessCountry, sortedCountries } from '../lib/country';
  import { codeText, i18n, t } from '../lib/i18n.svelte';
  import { changeUndone, mustChange, onPublicSetup } from '../lib/setupwifi';
  import { BASE_MAX, deriveName, finalName, nameProblem } from '../lib/ssid';
  import type { WifiRadio, WifiView } from '../lib/types';
  import Hint from './Hint.svelte';
  import WifiQr from './WifiQr.svelte';

  let { ondone, onskip }: { ondone?: () => void; onskip?: () => void } = $props();
  /** 向导第 2 步（有 ondone）；否则是"系统"页 */
  const wizard = $derived(!!ondone);
  const wifi = $derived(app.view?.wifi ?? null);
  const publicSetup = $derived(onPublicSetup(wifi));
  let ssid = $state('');
  let nomap = $state(true);
  let password = $state('');
  let compat = $state(false);
  let country = $state('');
  let radios = $state<WifiRadio[]>([]);
  // 按设备上现在的 WiFi 填一次：名称、开关（deriveName）、兼容模式、国家、射频。向导刚初始化时视图还没到，等它到了
  // 再填；之后视图每次刷新都不再动用户正在填的内容
  let filled = false;
  function fill(w: WifiView) {
    filled = true;
    const d = deriveName(w.ssid);
    ssid = d.base;
    nomap = d.nomap;
    compat = w.compat;
    const list = w.countries ?? [];
    country = (wizard ? guessCountry(list, w.country) : w.country) ?? '';
    // 现在的信道不在可选的里面（手改过 UCI 一类）：当成自动，免得发回去被拒绝（wifi_channel_invalid）
    radios = (w.radios ?? []).map((r) => ({ ...r, channel: r.channel !== null && r.channels.includes(r.channel) ? r.channel : null }));
  }
  $effect.pre(() => {
    const w = wifi;
    if (filled || !w) return;
    fill(w);
  });
  let busy = $state(false);
  let error = $state('');
  let sent = $state<null | { ssid: string; secs: number; at: number }>(null);
  // 发出的修改没有留下，或者设备又回到了公开的设置用 WiFi：表单回来，按设备上现在的 WiFi 重新填
  $effect(() => {
    const w = wifi;
    if (!sent || !w || app.viewAskedAt <= sent.at) return;
    if (changeUndone(w) || mustChange(w)) {
      sent = null;
      fill(w);
    }
  });

  const bandText = (b: string) =>
    b === '2g' ? t('wifi.band_2g') : b === '5g' ? t('wifi.band_5g') : b === '6g' ? t('wifi.band_6g') : b;
  const countryOpts = $derived(sortedCountries(wifi?.countries ?? [], i18n.lang));
  /** 国家改了：信道一律自动（新国家的信道清单要等生效以后才知道） */
  const countryChanged = $derived(!!country && country !== (wifi?.country ?? ''));
  const name = $derived(finalName(ssid, nomap));
  const tooLong = $derived(nameProblem(ssid, nomap) === 'too_long_nomap');
  /** 加上 _nomap 以后超长时的说明：上限按字节，约合几个汉字（3 个字节一个） */
  const tooLongText = $derived(t('wifi.ssid_too_long_nomap', { max: BASE_MAX, cjk: Math.floor(BASE_MAX / 3) }));

  /** 交给 wifi_set：名称、密码只在要改时给（"系统"页密码留空就是沿用现在的），国家和射频照表单 */
  async function send(body: Record<string, unknown>, shown: string) {
    if (country) body.country = country;
    if (!wizard && radios.length) {
      body.radios = radios.map((r) => ({ name: r.name, on: r.on, channel: countryChanged ? null : r.channel, width: r.width }));
    }
    busy = true;
    const r = await post('wifi_set', body);
    busy = false;
    if (!r.ok) return void (error = codeText(r.error));
    const at = Date.now();
    app.wifiSentAt = at;
    sent = { ssid: shown, secs: Math.max(1, Math.round((r.wifi?.confirm_within_secs ?? 300) / 60)), at };
    password = '';
  }

  async function save(e: SubmitEvent) {
    e.preventDefault();
    error = '';
    const problem = nameProblem(ssid, nomap);
    if (problem === 'too_long_nomap') return void (error = tooLongText);
    if (problem) return void (error = codeText('wifi_ssid_invalid'));
    const keepPassword = !wizard && password === '';
    if (!keepPassword && (password.length < 8 || password.length > 63)) return void (error = codeText('wifi_password_invalid'));
    const final = name;
    const body: Record<string, unknown> = { ssid: final, compat };
    if (!keepPassword) body.password = password;
    await send(body, final);
  }

  /** 向导的"保留当前设置"：名称和密码不动；国家和设备现在的不一样时只改国家（照样要从 WiFi 连回来确认） */
  async function keep() {
    error = '';
    if (!countryChanged) return void onskip?.();
    await send({}, wifi?.ssid ?? '');
  }
</script>

{#if !app.view}
  <!-- 向导刚初始化时视图还没到：先等它，免得把"没有射频"的说明和"下一步"给了有射频的设备 -->
  <p class="mut"><span class="spin"></span> {t('app.loading')}</p>
{:else if !wifi || !wifi.radio}
  <Hint level="info"><p>{t('wifi.no_radio')}</p></Hint>
  {#if onskip}<button class="btn pri wide" type="button" onclick={onskip} data-test="wifi-skip">{t('common.next')}</button>{/if}
{:else if sent}
  <Hint level="ok">
    <p class="strong">{t('wifi.sent_title')}</p>
    <p data-test="wifi-sent">{t('wifi.sent_text', { ssid: sent.ssid, min: sent.secs })}</p>
  </Hint>
  {#if app.offline}<p class="mut sm"><span class="spin"></span> {t('wifi.waiting')}</p>{/if}
  {#if ondone}
    <button class="btn pri wide" type="button" disabled={app.offline} onclick={ondone} data-test="wifi-next">
      {t('common.next')}
    </button>
  {/if}
{:else}
  {#if wifi.notice}<Hint level="notice"><p data-test="wifi-notice">{codeText(wifi.notice)}</p></Hint>{/if}
  {#if publicSetup}<Hint level="notice"><p data-test="wifi-public">{t('wifi.public_setup')}</p></Hint>{/if}
  {#if wifi.awaiting_confirm}<Hint level="info"><p>{t('wifi.awaiting')}</p></Hint>{/if}
  {#if !wizard}<WifiQr />{/if}
  <form class="card" onsubmit={save}>
    <label class="fld">{t('wifi.ssid')}
      <input type="text" bind:value={ssid} autocomplete="off" maxlength="32" name="ssid" aria-describedby="wifi-final" />
      <span id="wifi-final" class="mut sm" data-test="wifi-final" data-ssid={name}>{t('wifi.final_name', { ssid: name })}</span>
      {#if tooLong && error !== tooLongText}<span class="badc sm" data-test="wifi-too-long">{tooLongText}</span>{/if}
    </label>
    <label class="switch">
      <span><span class="strong">{t('wifi.nomap')}</span><br /><span class="mut sm">{t('wifi.nomap_hint')}</span></span>
      <input type="checkbox" role="switch" bind:checked={nomap} name="nomap" />
    </label>
    <label class="fld">{t('wifi.password')}
      <input type="password" bind:value={password} autocomplete="new-password" minlength="8" maxlength="63" name="wifi-password"
        placeholder={wizard ? '' : t('wifi.password_keep')} />
      <span class="mut sm">{compat ? t('wifi.password_hint_compat') : t('wifi.password_hint')}</span>
    </label>
    <label class="switch">
      <span><span class="strong">{t('wifi.compat')}</span><br /><span class="mut sm">{t('wifi.compat_hint')}</span></span>
      <input type="checkbox" role="switch" bind:checked={compat} name="compat" />
    </label>
    {#if countryOpts.length}
      <label class="fld">{t('wifi.country')}
        <select bind:value={country} name="country" data-test="wifi-country">
          {#each countryOpts as c (c.code)}<option value={c.code}>{c.name}</option>{/each}
        </select>
        <span class="mut sm">{t('wifi.country_hint')}</span>
      </label>
    {/if}
    {#if !wizard && radios.length}
      <fieldset class="grp sep-top" data-test="wifi-bands">
        <legend class="strong">{t('wifi.bands')}</legend>
        {#each radios as r (r.name)}
          <div class="grp" data-test="wifi-band" data-band={r.band}>
            <label class="switch">
              <span class="strong">{bandText(r.band)}</span>
              <input type="checkbox" role="switch" bind:checked={r.on} name={'on-' + r.name} aria-label={t('wifi.band_on')} />
            </label>
            {#if r.on}
              <div class="cols2">
                <label class="fld">{t('wifi.channel')}
                  {#if countryChanged}
                    <select disabled data-test="wifi-channel"><option>{t('wifi.channel_auto')}</option></select>
                  {:else}
                    <select bind:value={r.channel} name={'channel-' + r.name} data-test="wifi-channel">
                      <option value={null}>{t('wifi.channel_auto')}</option>
                      {#each r.channels as c (c)}
                        <option value={c}>{r.dfs.includes(c) ? t('wifi.channel_dfs', { ch: c }) : String(c)}</option>
                      {/each}
                    </select>
                  {/if}
                </label>
                <label class="fld">{t('wifi.width')}
                  <select bind:value={r.width} name={'width-' + r.name} data-test="wifi-width">
                    {#each r.widths as w (w)}<option value={w}>{t('wifi.width_mhz', { mhz: w })}</option>{/each}
                  </select>
                </label>
              </div>
            {/if}
          </div>
        {/each}
        {#if countryChanged}<p class="mut sm" data-test="wifi-country-changed">{t('wifi.country_changed')}</p>{/if}
        <p class="mut sm">{t('wifi.bands_hint')}</p>
      </fieldset>
    {/if}
    <p class="mut sm">{t('wifi.note')}</p>
    {#if error}<p class="badc sm" role="alert">{error}</p>{/if}
    <div class="btns">
      {#if onskip && !publicSetup}<button class="btn" type="button" disabled={busy} onclick={keep} data-test="wifi-skip">{t('wifi.keep')}</button>{/if}
      <button class="btn pri" type="submit" disabled={busy} data-test="wifi-save">{t('wifi.save')}</button>
    </div>
  </form>
{/if}

