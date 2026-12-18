<script lang="ts">
  // 加一个 OpenConnect（AnyConnect）节点（DESIGN.md §9、D121、D122）：服务器地址、用户名、密码，可选的登录群组、
  // 证书指纹和名字。节点页先检查（预览），确认后才加；首次配置（向导）直接加。服务器是域名、还没有配置时，
  // 先拿到"要联系谁"，用户同意了才做这一次引导解析（D76）。
  // 账号只在请求里发给 privd；加好、取消时表单里清掉，界面上任何地方都不再显示它
  import { post } from '../lib/api';
  import { app, refresh } from '../lib/app.svelte';
  import { issueText, t } from '../lib/i18n.svelte';
  import { explain } from '../lib/explain';
  import type { BootstrapPlan, ImportPreview, Issue, Reply } from '../lib/types';
  import ConsentCard from './ConsentCard.svelte';
  import Hint from './Hint.svelte';
  import PortalCard from './PortalCard.svelte';

  let { first = false, ondone, oncancel, onuplink }: {
    first?: boolean;
    ondone?: (p: ImportPreview) => void;
    oncancel?: () => void;
    onuplink?: () => void;
  } = $props();

  let server = $state('');
  let username = $state('');
  let password = $state('');
  let group = $state('');
  let pin = $state('');
  let name = $state('');
  let busy = $state(false);
  let error = $state('');
  let issues = $state<Issue[]>([]);
  let preview = $state<ImportPreview | null>(null);
  let plan = $state<BootstrapPlan | null>(null);
  let portal = $state(false);

  const ready = $derived(!!server.trim() && !!username.trim() && !!password);

  function body(apply: boolean, bootstrap = false) {
    const node: Record<string, unknown> = { server: server.trim(), username: username.trim(), password };
    if (group.trim()) node.group = group.trim();
    if (pin.trim()) node.pin = pin.trim();
    if (name.trim()) node.name = name.trim();
    return { node, apply, bootstrap };
  }

  /** 提示按种类合起来 */
  function uniq(list: Issue[]): Issue[] {
    const seen = new Set<string>();
    return list.filter((i) => !seen.has(i.code) && (seen.add(i.code), true));
  }

  function failed(r: Reply) {
    if (r.error === 'bootstrap_required' && r.bootstrap) {
      plan = r.bootstrap;
      return;
    }
    if (r.error === 'portal_login_required') {
      portal = true;
      return;
    }
    if (r.error === 'uplink_down' && onuplink) {
      onuplink();
      return;
    }
    issues = r.issues ?? [];
    error = explain(r, app.view);
  }

  function cancel() {
    password = '';
    oncancel?.();
  }

  async function done(r: Reply) {
    password = '';
    preview = null;
    plan = null;
    await refresh();
    if (r.import) ondone?.(r.import);
  }

  async function check(e?: SubmitEvent) {
    e?.preventDefault();
    if (busy || !ready) return;
    error = '';
    issues = [];
    busy = true;
    // 首次配置直接加（和导入框相同）；平时先预览
    const r = await post('openconnect_add', body(first));
    busy = false;
    if (!r.ok) return failed(r);
    if (first) return done(r);
    preview = r.import ?? null;
  }

  async function consent() {
    busy = true;
    error = '';
    const r = await post('openconnect_add', body(true, true));
    busy = false;
    plan = null;
    if (!r.ok) return failed(r);
    await done(r);
  }

  async function apply() {
    busy = true;
    error = '';
    const r = await post('openconnect_add', body(true));
    busy = false;
    if (!r.ok) {
      preview = null;
      return failed(r);
    }
    await done(r);
  }
</script>

{#if portal}
  <PortalCard wizard onretry={() => { portal = false; consent(); }} />
  {#if busy}<p class="mut sm"><span class="spin"></span> {t('import.working')}</p>{/if}
{:else if plan}
  <ConsentCard {plan} {busy} onyes={consent} onno={() => (plan = null)} />
{:else if preview}
  <section class="card" data-test="oc-preview">
    <h3>{t('oc.preview_title')}</h3>
    <p class="sm">{t('oc.preview')}</p>
    {#each uniq(preview.issues) as i (i.code)}<Hint level={i.level}><p>{issueText(i.code)}</p></Hint>{/each}
    {#if error}<p class="badc sm" role="alert">{error}</p>{/if}
    <div class="btns">
      <button class="btn" type="button" onclick={() => (preview = null)}>{t('common.cancel')}</button>
      <button class="btn pri" type="button" disabled={busy} onclick={apply} data-test="oc-apply">{busy ? t('common.applying') : t('oc.apply')}</button>
    </div>
  </section>
{:else}
  <form class="card" onsubmit={check} data-test="oc-form">
    <p class="sm">{t('oc.intro')}</p>
    <label class="fld">{t('oc.server')}
      <input type="text" bind:value={server} name="oc-server" autocomplete="off" spellcheck="false" placeholder="vpn.example.com" maxlength="512" />
      <span class="mut sm">{t('oc.server_hint')}</span>
    </label>
    <label class="fld">{t('oc.username')}<input type="text" bind:value={username} name="oc-user" autocomplete="off" spellcheck="false" maxlength="256" /></label>
    <label class="fld">{t('oc.password')}
      <input type="password" bind:value={password} name="oc-pass" autocomplete="off" maxlength="256" />
      <span class="mut sm">{t('oc.password_hint')}</span>
    </label>
    <label class="fld">{t('oc.group')}
      <input type="text" bind:value={group} name="oc-group" autocomplete="off" spellcheck="false" maxlength="256" />
      <span class="mut sm">{t('oc.group_hint')}</span>
    </label>
    <label class="fld">{t('oc.pin')}
      <input type="text" bind:value={pin} name="oc-pin" autocomplete="off" spellcheck="false" placeholder="pin-sha256:…" maxlength="128" />
      <span class="mut sm">{t('oc.pin_hint')}</span>
    </label>
    {#if !first}<label class="fld">{t('import.group_name')}<input type="text" bind:value={name} name="oc-name" maxlength="64" /></label>{/if}
    {#each uniq(issues) as i (i.code)}<Hint level={i.level}><p>{issueText(i.code)}</p></Hint>{/each}
    {#if error}<p class="badc sm" role="alert" data-test="oc-error">{error}</p>{/if}
    <div class="btns">
      {#if oncancel}<button class="btn" type="button" onclick={cancel}>{t('common.cancel')}</button>{/if}
      <button class="btn pri" type="submit" disabled={busy || !ready} data-test="oc-check">
        {busy ? t('import.working') : first ? t('import.connect') : t('import.check')}
      </button>
    </div>
  </form>
{/if}
