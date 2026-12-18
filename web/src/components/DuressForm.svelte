<script lang="ts">
  // 系统页的"胁迫密码"（D37、D134）：在要管理员密码的地方输入它，设备立即紧急清除，页面和密码错误时一样。
  // 设没设不显示（privd 也不说），只给"设置或更换"和"删除"。建议先下载加密备份
  import { post } from '../lib/api';
  import { codeText, t } from '../lib/i18n.svelte';
  import Hint from './Hint.svelte';

  let { onbackup }: { onbackup: () => void } = $props();

  let password = $state('');
  let duress = $state('');
  let again = $state('');
  let clearPassword = $state('');
  let busy = $state(false);
  let msg = $state<{ level: 'ok' | 'fail'; text: string } | null>(null);
  let clearMsg = $state<{ level: 'ok' | 'fail'; text: string } | null>(null);

  function failText(code: string | undefined): string {
    if (code === 'auth_failed') return t('auth.wrong');
    if (code === 'too_many_requests') return t('auth.wait');
    return codeText(code);
  }

  async function save(e: SubmitEvent) {
    e.preventDefault();
    msg = clearMsg = null;
    if (duress.length < 8) return void (msg = { level: 'fail', text: codeText('password_too_short') });
    if (duress !== again) return void (msg = { level: 'fail', text: t('duress.mismatch') });
    busy = true;
    const r = await post('duress_set', { password, duress });
    busy = false;
    password = duress = again = '';
    msg = r.ok ? { level: 'ok', text: t('duress.set_ok') } : { level: 'fail', text: failText(r.error) };
  }

  async function clear(e: SubmitEvent) {
    e.preventDefault();
    msg = clearMsg = null;
    busy = true;
    const r = await post('duress_clear', { password: clearPassword });
    busy = false;
    clearPassword = '';
    clearMsg = r.ok ? { level: 'ok', text: t('duress.clear_ok') } : { level: 'fail', text: failText(r.error) };
  }

  $effect(() => () => {
    password = duress = again = clearPassword = '';
  });
</script>

<section class="card" data-test="duress-intro">
  <p class="sm">{t('duress.intro')}</p>
  <ul class="list sm"><li>{t('wipe.item1')}</li><li>{t('wipe.item2')}</li><li>{t('wipe.item3')}</li><li>{t('wipe.item4')}</li></ul>
  <p class="sm">{t('duress.after')}</p>
  <p class="sm mut">{t('duress.hidden')}</p>
  <Hint level="info"><p>{t('duress.backup')}</p></Hint>
  <button class="btn wide" type="button" onclick={onbackup} data-test="duress-to-backup">{t('system.backup')}</button>
</section>
<form class="card" onsubmit={save} data-test="duress-set-form">
  <h3>{t('duress.set_title')}</h3>
  <p class="sm mut">{t('duress.rule')}</p>
  <label class="fld">{t('auth.password')}<input type="password" bind:value={password} autocomplete="current-password"
    name="password" required data-test="duress-admin" /></label>
  <label class="fld">{t('duress.new')}<input type="password" bind:value={duress} autocomplete="new-password"
    name="duress" required data-test="duress-new" /></label>
  <label class="fld">{t('duress.again')}<input type="password" bind:value={again} autocomplete="new-password"
    name="duress-again" required data-test="duress-again" /></label>
  {#if msg}<Hint level={msg.level}><p data-test="duress-msg">{msg.text}</p></Hint>{/if}
  <button class="btn pri wide" type="submit" disabled={busy || !password || !duress || !again} data-test="duress-save">{t('duress.save')}</button>
</form>
<form class="card" onsubmit={clear} data-test="duress-clear-form">
  <h3>{t('duress.clear_title')}</h3>
  <p class="sm mut">{t('duress.clear_text')}</p>
  <label class="fld">{t('auth.password')}<input type="password" bind:value={clearPassword} autocomplete="current-password"
    name="clear-password" required data-test="duress-clear-admin" /></label>
  {#if clearMsg}<Hint level={clearMsg.level}><p data-test="duress-clear-msg">{clearMsg.text}</p></Hint>{/if}
  <button class="btn wide" type="submit" disabled={busy || !clearPassword} data-test="duress-clear">{t('duress.clear')}</button>
</form>
