<script lang="ts">
  // 系统页的"备份与恢复"（S-2，D133）：下载备份（输入管理员密码，路由器用它加密）、从备份恢复
  import { post } from '../lib/api';
  import { saveBackup } from '../lib/backup';
  import { codeText, t } from '../lib/i18n.svelte';
  import Hint from './Hint.svelte';
  import RestoreForm from './RestoreForm.svelte';

  let password = $state('');
  let busy = $state(false);
  let msg = $state<{ level: 'ok' | 'fail'; text: string } | null>(null);

  async function download(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    msg = null;
    const r = await post('backup_export', { password });
    busy = false;
    password = '';
    if (r.ok && r.backup) {
      saveBackup(r.backup);
      msg = { level: 'ok', text: t('backup.downloaded') };
    } else {
      msg = { level: 'fail', text: r.error === 'auth_failed' ? t('auth.wrong') : r.error === 'too_many_requests' ? t('auth.wait') : codeText(r.error) };
    }
  }

  $effect(() => () => {
    password = '';
  });
</script>

<form class="card" onsubmit={download} data-test="backup-export-form">
  <h3>{t('backup.export_title')}</h3>
  <p class="sm">{t('backup.intro')}</p>
  <label class="fld">{t('backup.password')}<input type="password" bind:value={password} autocomplete="current-password"
    name="password" required data-test="backup-password" /></label>
  {#if msg}<Hint level={msg.level}><p data-test="backup-export-msg">{msg.text}</p></Hint>{/if}
  <button class="btn pri wide" type="submit" disabled={busy || !password} data-test="backup-download">{t('backup.download')}</button>
</form>
<RestoreForm />
