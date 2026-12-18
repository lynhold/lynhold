<script lang="ts">
  // 隧道程序的更新（§14.1、D84）：当前版本；可用的新版本来自状态的 updates（每天的检查和"检查更新"写同一份，D97），
  // 点"安装"才下载和切换。进度只显示 privd 在状态里报的那几步（下载、校验、安装、切换），结果是已更新、已恢复原版本
  // 或未完成。按"安全更新自动安装"的设置自动进行的那次（auto）也显示结果
  import { post } from '../lib/api';
  import { app, refresh } from '../lib/app.svelte';
  import { agoText, codeText, t } from '../lib/i18n.svelte';
  import Hint from './Hint.svelte';

  const STEPS = ['downloading', 'verifying', 'installing', 'switching'];
  const stepText = $derived<Record<string, string>>({
    downloading: t('engine.state_downloading'),
    verifying: t('engine.state_verifying'),
    installing: t('engine.state_installing'),
    switching: t('engine.state_switching'),
  });

  const eng = $derived(app.status?.engine ?? null);
  const up = $derived(app.status?.engine_upgrade ?? null);
  const running = $derived(!!up && STEPS.includes(up.state));
  let checking = $state(false);
  let checked = $state(false);
  const available = $derived(app.status?.updates?.engine ?? null);
  // 最近一次检查（每天的或者手动的）：多久以前、没成功时的原因
  const last = $derived(app.status?.updates?.checks?.engine ?? null);
  let error = $state('');
  // 这一页上点过"安装"的那个版本：只显示它的结果（上一次安装留在状态里的结果不算）
  let installing = $state<{ version: string; counter: number } | null>(null);
  const mine = $derived(
    !!up && (up.auto || (!!installing && up.version === installing.version && up.counter === installing.counter)),
  );

  // 安装进行中：每秒问一次状态，显示真实的进度
  $effect(() => {
    if (!running) return;
    const timer = setInterval(() => void refresh(), 1000);
    return () => clearInterval(timer);
  });

  async function check() {
    checking = true;
    error = '';
    const r = await post('engine_check', {});
    // 结果 privd 也写进了状态的 updates：从状态里读
    await refresh();
    checking = false;
    if (!r.ok) return void (error = codeText(r.error));
    checked = true;
  }

  async function install() {
    if (!available) return;
    error = '';
    const target = { version: available.version, counter: available.counter };
    installing = null;
    const r = await post('engine_install', target);
    checked = false;
    // 先拿到这次安装的状态（下载中），再显示进度和结果
    await refresh();
    if (r.ok) installing = target;
    else error = codeText(r.error);
  }

  function mb(n: number): string {
    return (n / 1048576).toFixed(1) + ' MB';
  }
</script>

<section class="card">
  <div class="row"><span>{t('engine.current')}</span><span class="mono" data-test="engine-version">{eng?.version ?? ''}</span></div>
  <p class="sm mut" data-test="engine-source">{eng?.bundled ? t('engine.bundled') : t('engine.upgraded')}</p>
  {#if running && up}
    <div data-test="engine-progress" data-state={up.state}>
      <p class="strong">{up.version}</p>
      <ol class="list sm steps">
        {#each STEPS as s (s)}
          <li class={s === up.state ? 'strong' : STEPS.indexOf(s) < STEPS.indexOf(up.state) ? 'mut' : ''}>
            <span class="step">{#if s === up.state}<span class="spin"></span>{/if}{stepText[s]}</span>
          </li>
        {/each}
      </ol>
    </div>
  {:else if up && mine}
    {#if up.state === 'done'}
      <Hint level="ok"><p data-test="engine-result" data-state="done">{t('engine.done', { version: up.version })}</p></Hint>
    {:else if up.state === 'rolled_back'}
      <Hint level="fail"><p data-test="engine-result" data-state="rolled_back">{t('engine.rolled_back', { version: eng?.version ?? '' })}</p>
        <p class="sm">{t('engine.reason')}{codeText(up.error)}</p></Hint>
    {:else if up.state === 'failed'}
      <Hint level="fail"><p data-test="engine-result" data-state="failed">{t('engine.failed', { version: eng?.version ?? '' })}</p>
        <p class="sm">{t('engine.reason')}{codeText(up.error)}</p></Hint>
    {/if}
    {#if up.auto}<p class="sm mut" data-test="engine-auto">{t('engine.auto_note')}</p>{/if}
  {/if}
  {#if !running}
    <p class="sm mut">{t('engine.check_note')}</p>
    <button class="btn wide" type="button" onclick={check} disabled={checking} data-test="engine-check">
      {#if checking}<span class="spin"></span> {t('engine.checking')}{:else}{t('engine.check')}{/if}
    </button>
    {#if checked && !available}<p class="sm" data-test="engine-latest">{t('engine.latest')}</p>{/if}
    {#if last && !checking}<p class="sm mut" data-test="engine-last-check">{last.error ? t('update.last_failed', { ago: agoText(last.ago_secs), why: codeText(last.error) }) : t('update.last_ok', { ago: agoText(last.ago_secs) })}</p>{/if}
    {#if available}
      <div data-test="engine-available">
        <div class="row"><span>{t('engine.available')}</span>
          <span class="rl">{#if available.security}<span class="chip warn" data-test="engine-security">{t('engine.security')}</span>{/if}
            <span class="mono" data-test="engine-new-version">{available.version}</span></span></div>
        <div class="row"><span>{t('engine.size')}</span><span>{mb(available.size)}</span></div>
        {#if available.security}<p class="sm">{t('engine.security_note')}</p>{/if}
        <Hint level="info"><p class="sm">{t('engine.install_note')}</p></Hint>
        <button class="btn pri wide" type="button" onclick={install} data-test="engine-install">{t('engine.install', { version: available.version })}</button>
      </div>
    {/if}
  {/if}
  {#if error}<p class="badc sm" role="alert" data-test="engine-error">{error}</p>{/if}
</section>
