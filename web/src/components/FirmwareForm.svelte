<script lang="ts">
  // 固件升级（§14.2、D96）：当前版本；用户点"检查更新"才经隧道问发布服务器；可用版本、大小、安全更新的标记（D97）；
  // 点"安装"先弹出确认（设备重启、所有设备断网约 3 分钟、请勿断电、保留和恢复默认的数据），确认以后才下载、检查、
  // 写入。进度只显示 privd 在状态里报的那几步；写入开始以后设备重启，页面显示重启的说明，等设备重新上线。
  // 可用的新版本来自状态的 updates（每天的检查和"检查更新"写同一份，D97）。固件更新只手动安装（D97）。
  // 没有备用分区的型号（fw.manual，D153）不能在这里安装：说明怎么备份、手动刷写、恢复
  import { post } from '../lib/api';
  import { app, refresh } from '../lib/app.svelte';
  import { agoText, codeText, t } from '../lib/i18n.svelte';
  import { modelName } from '../lib/models';
  import Hint from './Hint.svelte';

  const STEPS = ['downloading', 'verifying', 'checking', 'installing'];
  const stepText = $derived<Record<string, string>>({
    downloading: t('firmware.state_downloading'),
    verifying: t('firmware.state_verifying'),
    checking: t('firmware.state_checking'),
    installing: t('firmware.state_installing'),
  });

  const fw = $derived(app.status?.firmware ?? null);
  const up = $derived(app.status?.firmware_upgrade ?? null);
  const running = $derived(!!up && STEPS.includes(up.state));
  let checking = $state(false);
  let checked = $state(false);
  const available = $derived(app.status?.updates?.firmware ?? null);
  // 最近一次检查（每天的或者手动的）：多久以前、没成功时的原因
  const last = $derived(app.status?.updates?.checks?.firmware ?? null);
  let confirming = $state(false);
  let error = $state('');
  // 这一页上点过"安装"的那个版本：只显示它的结果
  let installing = $state<{ version: string; counter: number } | null>(null);
  const mine = $derived(!!up && !!installing && up.version === installing.version && up.counter === installing.counter);
  // 重启以后新固件没有确认、回到了原来的系统（§14.5）：结果里没有版本（原来的系统不知道试的是哪一个）
  const back = $derived(up?.state === 'failed' && up.error === 'firmware_rolled_back');
  // 写入开始（installing）以后设备会重启：之后连不上是预期的，页面一直显示重启的说明
  let rebooting = $state(false);
  $effect(() => {
    if (mine && up?.state === 'installing') rebooting = true;
    else if (up?.state === 'done' || (mine && up?.state === 'failed') || back) rebooting = false;
  });

  // 安装进行中、设备重启中：每 2 秒问一次状态（连不上时 app.offline，接着问）
  $effect(() => {
    if (!running && !rebooting) return;
    const timer = setInterval(() => void refresh(), 2000);
    return () => clearInterval(timer);
  });

  async function check() {
    checking = true;
    error = '';
    confirming = false;
    const r = await post('firmware_check', {});
    // 结果 privd 也写进了状态的 updates：从状态里读
    await refresh();
    checking = false;
    if (!r.ok) return void (error = codeText(r.error));
    checked = true;
  }

  async function install() {
    if (!available) return;
    error = '';
    confirming = false;
    const target = { version: available.version, counter: available.counter };
    installing = null;
    const r = await post('firmware_install', target);
    checked = false;
    await refresh();
    if (r.ok) installing = target;
    else error = codeText(r.error);
  }

  function mb(n: number): string {
    return (n / 1048576).toFixed(1) + ' MB';
  }
</script>

<section class="card">
  <div class="row"><span>{t('firmware.current')}</span><span class="mono" data-test="firmware-version">{fw?.version ?? ''}</span></div>
  {#if rebooting}
    <div data-test="firmware-rebooting">
      <Hint level="info"><p class="strong">{t('firmware.rebooting')}</p>
        <p class="sm">{t('firmware.rebooting_wifi')}</p>
        <p class="sm"><span class="spin"></span> {t('firmware.reconnecting')}</p></Hint>
    </div>
  {:else if running && up}
    <div data-test="firmware-progress" data-state={up.state}>
      <p class="strong">{up.version}</p>
      <ol class="list sm steps">
        {#each STEPS as s (s)}
          <li class={s === up.state ? 'strong' : STEPS.indexOf(s) < STEPS.indexOf(up.state) ? 'mut' : ''}>
            <span class="step">{#if s === up.state}<span class="spin"></span>{/if}{stepText[s]}</span>
          </li>
        {/each}
      </ol>
    </div>
  {:else if up && up.state === 'done'}
    <Hint level="ok"><p data-test="firmware-result" data-state="done">{t('firmware.done', { version: up.version })}</p></Hint>
  {:else if back}
    <Hint level="fail"><p data-test="firmware-result" data-state="rolled_back">{t('firmware.rolled_back')}</p>
      <p class="sm">{t('firmware.rolled_back_text')}</p></Hint>
  {:else if up && mine && up.state === 'failed'}
    <Hint level="fail"><p data-test="firmware-result" data-state="failed">{t('firmware.failed', { version: fw?.version ?? '' })}</p>
      <p class="sm">{t('firmware.reason')}{codeText(up.error)}</p></Hint>
  {/if}
  {#if !running && !rebooting}
    <p class="sm mut" data-test="firmware-check-note">{fw?.manual ? t('firmware.check_note_manual') : t('firmware.check_note')}</p>
    <button class="btn wide" type="button" onclick={check} disabled={checking} data-test="firmware-check">
      {#if checking}<span class="spin"></span> {t('firmware.checking')}{:else}{t('firmware.check')}{/if}
    </button>
    {#if checked && !available}<p class="sm" data-test="firmware-latest">{t('firmware.latest')}</p>{/if}
    {#if last && !checking}<p class="sm mut" data-test="firmware-last-check">{last.error ? t('update.last_failed', { ago: agoText(last.ago_secs), why: codeText(last.error) }) : t('update.last_ok', { ago: agoText(last.ago_secs) })}</p>{/if}
    {#if available}
      <div class="fwnew" data-test="firmware-available">
        <div class="row"><span>{t('firmware.available')}</span>
          <span class="rl">{#if available.security}<span class="chip warn" data-test="firmware-security">{t('firmware.security')}</span>{/if}
            <span class="mono" data-test="firmware-new-version">{available.version}</span></span></div>
        <div class="row"><span>{t('firmware.size')}</span><span>{mb(available.size)}</span></div>
        {#if available.security}<p class="sm">{t('firmware.security_note')}</p>{/if}
        {#if fw?.manual}
          <div data-test="firmware-manual">
            <Hint level="info"><p class="strong">{t('firmware.manual_title', { version: available.version })}</p>
              <ol class="list sm">
                <li>{t('firmware.manual_backup', { system: t('tab.system'), backup: t('system.backup') })}</li>
                <li>{t('firmware.manual_download', { model: modelName(fw.platform) })}</li>
                <li>{t('firmware.manual_restore', { restore: t('backup.wizard_link') })}</li>
              </ol></Hint>
          </div>
        {:else if confirming}
          <div data-test="firmware-confirm">
            <Hint level="info"><p class="strong">{t('firmware.confirm_title', { version: available.version })}</p>
              <ul class="list sm">
                <li>{t('firmware.confirm_restart')}</li>
                <li>{t('firmware.confirm_offline')}</li>
                <li class="strong">{t('firmware.confirm_power')}</li>
                <li>{t('firmware.confirm_kept')}</li>
                <li>{t('firmware.confirm_reset')}</li>
                {#if app.status?.unlock_method === 'passphrase'}<li>{t('firmware.confirm_unlock')}</li>{/if}
              </ul></Hint>
            <div class="btns">
              <button class="btn" type="button" onclick={() => (confirming = false)} data-test="firmware-confirm-no">{t('common.cancel')}</button>
              <button class="btn pri" type="button" onclick={install} data-test="firmware-confirm-yes">{t('firmware.confirm')}</button>
            </div>
          </div>
        {:else}
          <button class="btn pri wide" type="button" onclick={() => (confirming = true)} data-test="firmware-install">{t('firmware.install', { version: available.version })}</button>
        {/if}
      </div>
    {/if}
  {/if}
  {#if error}<p class="badc sm" role="alert" data-test="firmware-error">{error}</p>{/if}
</section>
