<script lang="ts">
  // 从备份恢复（S-2，D133，DESIGN.md §12.2"配置备份的做法"）：系统页和首次启动向导第 3 步共用。
  // 先读取（路由器解开、检查，只回数量），用户看过摘要再恢复。文件和密码只发给路由器，浏览器里什么都不存
  import { post } from '../lib/api';
  import { refresh } from '../lib/app.svelte';
  import { MAX_BACKUP, toBase64 } from '../lib/backup';
  import { codeText, t } from '../lib/i18n.svelte';
  import type { BackupSummary } from '../lib/types';
  import Hint from './Hint.svelte';

  let { first = false, ondone }: { first?: boolean; ondone?: () => void } = $props();

  let file = $state<File | null>(null);
  let password = $state('');
  let data = '';
  let summary = $state<BackupSummary | null>(null);
  let busy = $state(false);
  let msg = $state<{ level: 'ok' | 'fail' | 'info'; text: string } | null>(null);

  function pick(e: Event) {
    file = (e.target as HTMLInputElement).files?.[0] ?? null;
    summary = null;
    msg = null;
  }

  function errText(code: string | undefined): string {
    return code === 'too_many_requests' ? t('auth.wait') : codeText(code);
  }

  async function read(e: SubmitEvent) {
    e.preventDefault();
    if (!file) return;
    msg = null;
    summary = null;
    if (file.size > MAX_BACKUP) return void (msg = { level: 'fail', text: codeText('backup_too_large') });
    busy = true;
    data = toBase64(new Uint8Array(await file.arrayBuffer()));
    const r = await post('backup_restore', { data, password, apply: false });
    busy = false;
    if (r.ok && r.backup_summary) summary = r.backup_summary;
    else msg = { level: 'fail', text: errText(r.error) };
  }

  async function restore() {
    busy = true;
    msg = { level: 'info', text: t('common.applying') };
    const r = await post('backup_restore', { data, password, apply: true });
    busy = false;
    if (r.ok) {
      password = '';
      data = '';
      summary = null;
      msg = { level: 'ok', text: t('backup.restored') };
      await refresh();
      ondone?.();
    } else msg = { level: 'fail', text: errText(r.error) };
  }

  $effect(() => () => {
    password = '';
    data = '';
  });
</script>

<form class="card" onsubmit={read} data-test="backup-restore-form">
  <h3>{t('backup.restore_title')}</h3>
  <p class="sm">{first ? t('backup.restore_first') : t('backup.restore_text')}</p>
  <div class="fld">{t('backup.file')}
    <div class="pick"><label class="btn">{t('import.file')}<input type="file" class="sr" onchange={pick} data-test="backup-file" /></label>
      {#if file}<span class="sm sec2" data-test="backup-file-name">{file.name}</span>{/if}</div></div>
  <label class="fld">{t('backup.restore_password')}<input type="password" bind:value={password} autocomplete="current-password"
    name="backup-password" required data-test="backup-restore-password" /></label>
  {#if msg}<Hint level={msg.level}><p data-test="backup-msg">{msg.text}</p></Hint>{/if}
  {#if summary}
    <p class="sm" data-test="backup-summary">{t('backup.summary', { nodes: summary.nodes, chains: summary.chains,
      subscriptions: summary.subscriptions, split_rules: summary.split_rules, devices: summary.devices })}</p>
    {#if !first}<p class="sm warnc">{t('backup.replace')}</p>{/if}
    <button class="btn pri wide" type="button" disabled={busy} onclick={restore} data-test="backup-restore">{t('backup.restore')}</button>
  {:else}
    <button class="btn wide" type="submit" disabled={busy || !file || !password} data-test="backup-read">{t('backup.read')}</button>
  {/if}
</form>
