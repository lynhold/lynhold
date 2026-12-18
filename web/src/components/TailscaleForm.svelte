<script lang="ts">
  // 加一个 Tailscale / Headscale 节点（DESIGN.md §9、D86）。先检查（预览：提示、会建什么），确认后才加。
  // 默认的用法：放在别的第一跳后面，协调服务器、DERP 的连接都经前一跳出去；流量从 tailnet 的出口节点离开。
  // 做第一跳要在"高级"里声明协调服务器和 DERP 的固定地址，白名单只放行这些地址。
  // 预授权密钥只在请求里发给 privd；加好以后表单里清掉，界面上任何地方都不再显示它
  import { post } from '../lib/api';
  import { app, refresh } from '../lib/app.svelte';
  import { issueText, t } from '../lib/i18n.svelte';
  import { explain } from '../lib/explain';
  import type { ImportPreview, Issue, Reply } from '../lib/types';
  import Hint from './Hint.svelte';

  let { ondone, oncancel }: { ondone?: (p: ImportPreview) => void; oncancel?: () => void } = $props();

  interface Server { host: string; address: string; tcp: string; stun: string }

  let controlUrl = $state('');
  let authKey = $state('');
  let exitNode = $state('');
  let hostname = $state('');
  let name = $state('');
  let firstHop = $state(false);
  let servers = $state<Server[]>([{ host: '', address: '', tcp: '443', stun: '' }]);
  let busy = $state(false);
  let error = $state('');
  let issues = $state<Issue[]>([]);
  let preview = $state<ImportPreview | null>(null);

  const official = $derived(/^https:\/\/([^/]*\.)?tailscale\.com(:\d+)?\/?$/i.test(controlUrl.trim()));

  function body(apply: boolean) {
    const node: Record<string, unknown> = { control_url: controlUrl.trim(), auth_key: authKey.trim() };
    if (exitNode.trim()) node.exit_node = exitNode.trim();
    if (hostname.trim()) node.hostname = hostname.trim();
    if (name.trim()) node.name = name.trim();
    if (firstHop) {
      node.servers = servers
        .filter((s) => s.host.trim() || s.address.trim())
        .map((s) => {
          const v: Record<string, unknown> = { host: s.host.trim(), address: s.address.trim(), tcp_port: Number(s.tcp) || 0 };
          if (s.stun.trim()) v.stun_port = Number(s.stun) || 0;
          return v;
        });
    }
    return { node, apply };
  }

  /** 提示按种类合起来 */
  function uniq(list: Issue[]): Issue[] {
    const seen = new Set<string>();
    return list.filter((i) => !seen.has(i.code) && (seen.add(i.code), true));
  }

  function failed(r: Reply) {
    issues = r.issues ?? [];
    error = r.error === 'bad_request' && firstHop ? issueText('ts_servers_invalid') : explain(r, app.view);
  }

  async function check(e?: SubmitEvent) {
    e?.preventDefault();
    if (busy || !controlUrl.trim() || !authKey.trim()) return;
    error = '';
    issues = [];
    busy = true;
    const r = await post('tailscale_add', body(false));
    busy = false;
    if (!r.ok) return failed(r);
    preview = r.import ?? null;
  }

  async function apply() {
    busy = true;
    error = '';
    const r = await post('tailscale_add', body(true));
    busy = false;
    if (!r.ok) {
      preview = null;
      return failed(r);
    }
    authKey = '';
    preview = null;
    await refresh();
    if (r.import) ondone?.(r.import);
  }
</script>

{#if preview}
  <section class="card" data-test="ts-preview">
    <h3>{t('ts.preview_title')}</h3>
    <p class="sm">{preview.chain ? t('ts.preview_first') : t('ts.preview_inner')}</p>
    <p class="mut sm">{t('ts.switch_note')}</p>
    {#each uniq(preview.issues) as i (i.code)}<Hint level={i.level}><p>{issueText(i.code)}</p></Hint>{/each}
    {#if error}<p class="badc sm" role="alert">{error}</p>{/if}
    <div class="btns">
      <button class="btn" type="button" onclick={() => (preview = null)}>{t('common.cancel')}</button>
      <button class="btn pri" type="button" disabled={busy} onclick={apply} data-test="ts-apply">{busy ? t('common.applying') : t('ts.apply')}</button>
    </div>
  </section>
{:else}
  <form class="card" onsubmit={check} data-test="ts-form">
    <p class="sm">{t('ts.intro')}</p>
    <label class="fld">{t('ts.control_url')}
      <input type="url" bind:value={controlUrl} name="ts-control" autocomplete="off" spellcheck="false" placeholder="https://…" maxlength="512" />
      <span class="mut sm">{t('ts.control_hint')}</span>
    </label>
    {#if official}<Hint level="notice"><p>{issueText('ts_official_control')}</p></Hint>{/if}
    <label class="fld">{t('ts.auth_key')}
      <input type="password" bind:value={authKey} name="ts-key" autocomplete="off" spellcheck="false" maxlength="512" />
      <span class="mut sm">{t('ts.auth_key_hint')}</span>
    </label>
    <label class="fld">{t('ts.exit_node')}
      <input type="text" bind:value={exitNode} name="ts-exit" autocomplete="off" spellcheck="false" maxlength="253" />
      <span class="mut sm">{t('ts.exit_node_hint')}</span>
    </label>
    <label class="fld">{t('ts.hostname')}
      <input type="text" bind:value={hostname} name="ts-hostname" autocomplete="off" spellcheck="false" maxlength="63" placeholder="router" />
    </label>
    <label class="fld">{t('import.group_name')}<input type="text" bind:value={name} name="ts-name" maxlength="64" /></label>
    <label class="switch"><span><span class="strong">{t('ts.first_hop')}</span><br /><span class="mut sm">{t('ts.first_hop_hint')}</span></span>
      <input type="checkbox" role="switch" bind:checked={firstHop} name="ts-first" data-test="ts-first" /></label>
    {#if firstHop}
      <p class="sm">{t('ts.recommended')}</p>
      {#each servers as s, i (i)}
        <div class="card" data-test={'ts-server-' + i}>
          <label class="fld">{t('ts.server_host')}<input type="text" bind:value={s.host} name={'ts-host-' + i} autocomplete="off" spellcheck="false" maxlength="253" /></label>
          <label class="fld">{t('ts.server_address')}<input type="text" bind:value={s.address} name={'ts-addr-' + i} autocomplete="off" spellcheck="false" inputmode="decimal" maxlength="15" /></label>
          <div class="btns">
            <label class="fld grow">{t('ts.server_tcp')}<input type="text" bind:value={s.tcp} name={'ts-tcp-' + i} inputmode="numeric" maxlength="5" /></label>
            <label class="fld grow">{t('ts.server_stun')}<input type="text" bind:value={s.stun} name={'ts-stun-' + i} inputmode="numeric" maxlength="5" /></label>
          </div>
          {#if servers.length > 1}<button class="btn link dng" type="button" onclick={() => servers.splice(i, 1)}>{t('ts.server_remove')}</button>{/if}
        </div>
      {/each}
      {#if servers.length < 8}<button class="btn link" type="button" onclick={() => servers.push({ host: '', address: '', tcp: '443', stun: '' })} data-test="ts-server-add">{t('ts.server_add')}</button>{/if}
    {/if}
    <p class="mut sm">{t('ts.sees')}</p>
    {#each uniq(issues) as i (i.code)}<Hint level={i.level}><p>{issueText(i.code)}</p></Hint>{/each}
    {#if error}<p class="badc sm" role="alert" data-test="ts-error">{error}</p>{/if}
    <div class="btns">
      {#if oncancel}<button class="btn" type="button" onclick={oncancel}>{t('common.cancel')}</button>{/if}
      <button class="btn pri" type="submit" disabled={busy || !controlUrl.trim() || !authKey.trim()} data-test="ts-check">{busy ? t('import.working') : t('import.check')}</button>
    </div>
  </form>
{/if}
