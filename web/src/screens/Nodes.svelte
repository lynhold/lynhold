<script lang="ts">
  // 节点与群组（设计稿 Nodes、Import、ImportSub、SubDiff、Group）：群组和节点、导入（先预览再导入）、
  // 订阅更新（先看变化再应用）、改名、删除（先确认，不能删时说清楚为什么、该怎么办）、固定用一个节点或改回自动。
  // v0.1 的群组只有两种用法（D79）：自动（选最快的）和固定用一个节点；不管配置里存的策略叫什么，都按这两种说
  import { post } from '../lib/api';
  import { app, refresh } from '../lib/app.svelte';
  import { agoText, bytesText, codeText, dateText, has, i18n, issueText, t } from '../lib/i18n.svelte';
  import { countryName, flag, nameCountry } from '../lib/country';
  import { explain } from '../lib/explain';
  import { latency } from '../lib/net';
  import type { GroupView, ImportPreview, NodeView, SubCheck, SubscriptionView, UserInfo } from '../lib/types';
  import Hint from '../components/Hint.svelte';
  import Icon from '../components/Icon.svelte';
  import More from '../components/More.svelte';
  import ImportForm from '../components/ImportForm.svelte';
  import TailscaleForm from '../components/TailscaleForm.svelte';
  import OpenConnectForm from '../components/OpenConnectForm.svelte';

  // sub：从别的页面跳过来时直接打开的一屏："import"、"group:<id>"、"update:<id>"（打开群组并检查订阅更新）
  let { sub = null }: { sub?: string | null } = $props();
  const view = $derived(app.view);
  // svelte-ignore state_referenced_locally
  const start = sub;
  let mode = $state<'list' | 'import' | 'tailscale' | 'openconnect' | 'group' | 'sub'>(start === 'import' ? 'import' : start ? 'group' : 'list');
  let gid = $state<string | null>(start && start.includes(':') ? start.slice(start.indexOf(':') + 1) : null);
  const group = $derived(view?.groups.find((g) => g.id === gid) ?? null);
  let msg = $state<{ level: 'ok' | 'fail' | 'info'; text: string } | null>(null);
  let busy = $state(false);
  let renaming = $state<null | { kind: 'node' | 'group'; id: string; name: string }>(null);
  let confirm = $state<null | { kind: 'node' | 'group'; id: string }>(null);
  let diff = $state<ImportPreview | null>(null);
  // 出口国家（D127）：群组里正在改的选择（null：照设备上的）；节点列表按国家筛选（只在浏览器里）
  let picked = $state<string[] | null>(null);
  let only = $state('');

  const activeChain = $derived(view?.chains.find((c) => c.id === view?.active_chain) ?? null);
  const onActiveLine = (g: GroupView) => !!activeChain?.hops.some((h) => h.group === g.id);
  /** 引擎在给这个群组测速吗：只有自动（最低延迟）、多于一个节点、没固定的群组才测 */
  const measured = (g: GroupView) => g.nodes.length > 1 && !g.pinned && g.policy === 'latency';

  function groupSummary(g: GroupView) {
    const count = t('nodes.count', { n: g.nodes.length });
    if (g.nodes.length <= 1) return count;
    if (g.pinned) return t('nodes.pinned_to', { name: g.pinned.name }) + ' · ' + count;
    const limit = filtering(g) ? ' · ' + t('nodes.only_countries', { list: g.exit_countries.map(cname).join(t('common.list_sep')) }) : '';
    return t('nodes.auto_fastest') + ' · ' + count + limit;
  }

  /** 国家的旗帜和名字（浏览器按界面语言给） */
  const cname = (c: string) => `${flag(c)} ${countryName(c, i18n.lang)}`.trim();
  /** 群组按国家挑节点：设了国家、没固定节点（D127，privd 的 Group::country_filter） */
  const filtering = (g: GroupView) => g.exit_countries.length > 0 && g.policy !== 'manual';
  /** 节点因为国家暂时停用：出口在所选国家以外（out），或者出口还未测到（unknown） */
  function countryOut(g: GroupView, n: NodeView): 'out' | 'unknown' | null {
    if (!filtering(g)) return null;
    if (!n.exit_country) return 'unknown';
    return g.exit_countries.includes(n.exit_country) ? null : 'out';
  }
  /** 群组里能选的国家：成员测到的，加上已经选了的 */
  function countryChoices(g: GroupView) {
    const codes = new Set([...g.nodes.map((n) => n.exit_country).filter((c): c is string => !!c), ...g.exit_countries]);
    const coll = new Intl.Collator(i18n.lang);
    return [...codes].sort((a, b) => coll.compare(countryName(a, i18n.lang), countryName(b, i18n.lang)));
  }
  const chosen = $derived(picked ?? group?.exit_countries ?? []);
  const countriesChanged = $derived(!!group && [...chosen].sort().join() !== [...group.exit_countries].sort().join());
  function toggleCountry(c: string, on: boolean) {
    const cur = chosen.filter((x) => x !== c);
    picked = on ? [...cur, c] : cur;
  }
  async function saveCountries() {
    if (!group) return;
    if (await act('group_countries', { id: group.id, countries: chosen }, t('nodes.countries_ok'))) picked = null;
  }
  /** 节点列表能按哪些国家筛选：测到的出口国家，两个以上才显示筛选 */
  const listCountries = $derived.by(() => {
    const codes = new Set((view?.groups ?? []).flatMap((g) => g.nodes.map((n) => n.exit_country)).filter((c): c is string => !!c));
    const coll = new Intl.Collator(i18n.lang);
    return [...codes].sort((a, b) => coll.compare(countryName(a, i18n.lang), countryName(b, i18n.lang)));
  });
  const shown = (g: GroupView) => (only ? g.nodes.filter((n) => n.exit_country === only) : g.nodes);

  /** 节点旁边显示什么。测过的给延迟或"连不上"；没人测的不显示一个永远不变的"还没测"，
   *  只有当前线路上正在用的那个节点，按线路检查的结果说"正常"或"连不上" */
  function nodeState(g: GroupView, n: NodeView): { text: string; cls: string } | null {
    if (measured(g)) {
      if (n.alive === true) return { text: latency(n.latency_ms), cls: 'ok' };
      if (n.alive === false) return { text: t('nodes.dead'), cls: 'bad' };
      return { text: t('nodes.untested'), cls: '' };
    }
    const inUse = (g.in_use?.id ?? g.pinned?.id ?? g.nodes[0]?.id) === n.id;
    const st = app.status;
    if (!inUse || !onActiveLine(g) || !st) return null;
    if (st.state === 'protected') return { text: t('nodes.ok'), cls: 'ok' };
    if (st.state === 'fail_closed' && (st.reason === 'line_down' || st.reason === 'pinned_line_down')) {
      return { text: t('nodes.dead'), cls: 'bad' };
    }
    return null;
  }

  function open(g: GroupView) {
    gid = g.id;
    msg = null;
    confirm = null;
    renaming = null;
    picked = null;
    mode = 'group';
  }

  async function act(route: string, body: Record<string, unknown>, okText: string) {
    busy = true;
    msg = { level: 'info', text: t('common.applying') };
    const r = await post(route, body);
    busy = false;
    msg = r.ok ? { level: 'ok', text: okText } : { level: 'fail', text: r.rolled_back ? t('lines.rolled_back', { why: codeText(r.error) }) : explain(r, view) };
    await refresh();
    return r.ok;
  }

  async function pin(node: string | null) {
    if (!group) return;
    await act('group_select', node ? { id: group.id, node } : { id: group.id }, node ? t('nodes.pinned_ok') : t('nodes.auto_ok'));
  }

  async function saveName(e: SubmitEvent) {
    e.preventDefault();
    if (!renaming) return;
    const r = renaming;
    if (await act(r.kind + '_rename', { id: r.id, name: r.name }, t('nodes.renamed'))) renaming = null;
  }

  async function del(kind: 'node' | 'group', id: string) {
    confirm = null;
    if ((await act(kind + '_delete', { id }, t('nodes.deleted'))) && kind === 'group') mode = 'list';
  }

  function deleteQuestion(kind: 'node' | 'group', id: string) {
    if (kind === 'node') {
      const g = view?.groups.find((x) => x.nodes.some((n) => n.id === id));
      const n = g?.nodes.find((x) => x.id === id);
      return t('nodes.delete_node_q', { name: n?.name ?? '', group: g?.name ?? '' });
    }
    const g = view?.groups.find((x) => x.id === id);
    return g?.subscription
      ? t('nodes.delete_group_sub_q', { name: g.name, n: g.nodes.length })
      : t('nodes.delete_group_q', { name: g?.name ?? '', n: g?.nodes.length ?? 0 });
  }

  async function checkSub() {
    if (!group?.subscription) return;
    busy = true;
    msg = { level: 'info', text: t('nodes.sub_fetching') };
    const r = await post('update_subscription', { id: group.subscription.id, apply: false });
    busy = false;
    if (!r.ok) return void (msg = { level: 'fail', text: explain(r, view) });
    msg = null;
    diff = r.import ?? null;
    mode = 'sub';
  }

  /** 定时更新开或关（D89）：引擎看不到它，只保存 */
  async function setAuto(s: SubscriptionView, on: boolean) {
    await act('subscription_set', { id: s.id, auto_update: on }, on ? t('nodes.sub_auto_on') : t('nodes.sub_auto_off'));
  }

  /** 等待确认的变更：打开群组，走手动更新的预览和确认 */
  async function review(g: GroupView) {
    open(g);
    await checkSub();
  }

  /** 上次定时检查的结果，失败、等待确认时带上原因 */
  function outcome(c: SubCheck) {
    const why = (c.codes ?? []).map((x) => (has('code.' + x) ? codeText(x) : issueText(x))).join(' ');
    switch (c.outcome) {
      case 'unchanged': return t('nodes.sub_r_unchanged');
      case 'applied': return t('nodes.sub_r_applied');
      case 'unpinned': return t('nodes.sub_r_unpinned');
      case 'rolled_back': return t('nodes.sub_r_rolled_back');
      case 'kept': return t('nodes.sub_r_kept', { why });
      case 'held': return t('nodes.sub_r_held', { why });
      case 'conflict': return t('nodes.sub_r_conflict');
      default: return t('nodes.sub_r_aborted');
    }
  }

  /** 预览里的提示：每种一条 */
  function subIssues(p: ImportPreview) {
    const seen = new Map<string, ImportPreview['issues'][number]>();
    for (const i of p.issues) if (!seen.has(i.code)) seen.set(i.code, i);
    return [...seen.values()];
  }

  const subCount = (p: ImportPreview) => p.added.length + p.removed.length + (p.readdressed?.length ?? 0);

  /** 应用的是刚才预览过的那一份（设备记着它，不再获取）。预览已经失效（过期、锁定过）时设备重新获取、什么都不应用，
   *  返回新的预览：换成它，说明一句，让用户再确认一次 */
  async function applySub() {
    if (!group?.subscription) return;
    busy = true;
    msg = { level: 'info', text: t('common.applying') };
    const r = await post('update_subscription', { id: group.subscription.id, apply: true });
    busy = false;
    if (r.ok && r.import && !r.import.applied) {
      diff = r.import;
      msg = { level: 'info', text: t('nodes.sub_refetched') };
    } else if (r.ok) {
      msg = { level: 'ok', text: t('nodes.sub_applied') };
      diff = null;
      mode = 'group';
    } else {
      msg = { level: 'fail', text: r.rolled_back ? t('lines.rolled_back', { why: codeText(r.error) }) : explain(r, view) };
    }
    await refresh();
  }

  // 从总览的"更新订阅"过来：打开群组就检查一次
  let autoChecked = false;
  $effect(() => {
    if (start?.startsWith('update:') && group && !autoChecked) {
      autoChecked = true;
      void checkSub();
    }
  });

  function updated(ts: number | null) {
    if (!ts) return '';
    // 不到 1 分钟（或者两边的时钟差一点、算出来是负的）："刚刚更新"
    const min = Math.floor((Date.now() / 1000 - ts) / 60);
    if (min < 1) return t('time.updated_now');
    return min < 60 ? t('time.min_ago', { n: min }) : t('time.hour_ago', { n: Math.round(min / 60) });
  }

  /** 用量的比例（有已用和总量时画进度条），0～100 */
  function usedPct(u: UserInfo | null): number | null {
    if (!u?.total || (u.upload == null && u.download == null)) return null;
    return Math.min(100, (((u.upload ?? 0) + (u.download ?? 0)) / u.total) * 100);
  }

  /** 订阅的用量（subscription-userinfo，§11.5）：有哪项写哪项，都没有时是空的。总量 0 按没有处理 */
  function usage(u: UserInfo | null) {
    if (!u) return '';
    const used = u.upload == null && u.download == null ? null : (u.upload ?? 0) + (u.download ?? 0);
    const total = u.total || null;
    if (used !== null && total !== null) return t('import.usage', { used: bytesText(used), total: bytesText(total) });
    if (used !== null) return t('nodes.sub_used', { used: bytesText(used) });
    return total !== null ? t('nodes.sub_total', { total: bytesText(total) }) : '';
  }
</script>

{#snippet nodeRow(g: GroupView, n: NodeView)}
  {@const st = nodeState(g, n)}
  {#if renaming?.kind === 'node' && renaming.id === n.id}
    <li class="form" data-test={'node-' + n.id}>
      <form class="btns" onsubmit={saveName}>
        <input type="text" bind:value={renaming.name} maxlength="64" name="rename" aria-label={t('nodes.rename')} data-test="rename-input" />
        <button class="btn" type="button" onclick={() => (renaming = null)}>{t('common.cancel')}</button>
        <button class="btn pri" type="submit" data-test="rename-save">{t('common.save')}</button>
      </form>
    </li>
  {:else if confirm?.kind === 'node' && confirm.id === n.id}
    <li class="form" data-test={'node-' + n.id}>
      <p class="sm">{deleteQuestion('node', n.id)}</p>
      <div class="btns"><button class="btn" type="button" onclick={() => (confirm = null)}>{t('common.cancel')}</button>
        <button class="btn dng solid" type="button" disabled={busy} onclick={() => del('node', n.id)} data-test={'del-yes-' + n.id}>{t('common.delete')}</button></div>
    </li>
  {:else}
    <li data-test={'node-' + n.id}>
      <div class="grow"><div class="li-t"><span>{n.name}</span>
          {#if g.in_use?.id === n.id && g.nodes.length > 1}<span class="chip ok"><Icon name="check" />{t('nodes.in_use')}</span>{/if}
          {#if st}<span class={'chip ' + st.cls} data-test={'alive-' + n.id}>{st.text}</span>{/if}
          {#if countryOut(g, n)}<span class="chip out" data-test={'country-out-' + n.id}>{countryOut(g, n) === 'out' ? t('nodes.country_out') : t('nodes.country_unknown')}</span>{/if}</div>
        <div class="li-s">{t('proto.' + n.protocol)} · <span class="mono">{n.host}:{n.port}</span>
          {#if n.ech != null}<span data-test={'ech-' + n.id}>{' · '}{#if n.ech}{t('nodes.ech', { name: n.ech })}{:else}<span class="badc">{t('nodes.ech_invalid')}</span>{/if}</span>{/if}
          {#if n.exit_country}<span data-test={'country-' + n.id}>{' · ' + t('nodes.exit_in', { country: cname(n.exit_country) })}</span>{/if}</div>
        {#if n.exit_country}{@const named = nameCountry(n.name)}
          {#if named && named !== n.exit_country}<div class="li-s"><span class="badc" data-test={'mismatch-' + n.id}>{t('nodes.name_mismatch', { named: cname(named), real: cname(n.exit_country) })}</span></div>{/if}{/if}</div>
      <More id={'node-' + n.id} bare>
        <button type="button" role="menuitem" onclick={() => (renaming = { kind: 'node', id: n.id, name: n.name })} data-test={'rename-' + n.id}><Icon name="edit" />{t('nodes.rename')}</button>
        <button type="button" role="menuitem" class="dng" disabled={busy} onclick={() => (confirm = { kind: 'node', id: n.id })} data-test={'del-' + n.id}><Icon name="trash" />{t('common.delete')}</button>
      </More>
    </li>
  {/if}
{/snippet}

{#if mode === 'list'}
  <header class="top"><h1 class="ttl">{t('tab.nodes')}</h1>
    <div class="acts">
      <button class="btn pri" type="button" onclick={() => { mode = 'import'; msg = null; }} data-test="import-open"><Icon name="import" />{t('nodes.import')}</button>
      <More id="nodes"><button type="button" role="menuitem" onclick={() => { mode = 'tailscale'; msg = null; }} data-test="ts-open"><Icon name="plus" />{t('ts.open')}</button>
        <button type="button" role="menuitem" onclick={() => { mode = 'openconnect'; msg = null; }} data-test="oc-open"><Icon name="plus" />{t('oc.open')}</button></More>
    </div></header>
{:else}
  <header class="top col">
    <button class="back" type="button" onclick={() => { mode = mode === 'sub' ? 'group' : 'list'; msg = null; confirm = null; }}><Icon name="chev-left" />{mode === 'sub' ? (group?.name ?? t('tab.nodes')) : t('tab.nodes')}</button>
    {#if mode === 'group'}<div class="sm mut">{t('nodes.group')}</div>{/if}
    <div class="rl"><h1 class="ttl">{mode === 'import' ? t('nodes.import_title') : mode === 'tailscale' ? t('ts.title') : mode === 'openconnect' ? t('oc.title') : mode === 'group' ? (group?.name ?? '') : t('nodes.sub_title')}</h1>
      {#if mode === 'group' && group?.subscription}<span class="chip">{t('nodes.sub')}</span>{/if}</div>
  </header>
{/if}
<main class="main">
  {#if msg}<Hint level={msg.level}><p data-test="nodes-msg">{msg.text}</p></Hint>{/if}

  {#if mode === 'import'}
    <ImportForm oncancel={() => (mode = 'list')} ondone={(p, note) => { msg = { level: 'ok', text: note ?? t('nodes.imported', { n: p.added.length }) }; mode = 'list'; void refresh(); }} />
  {:else if mode === 'tailscale'}
    <TailscaleForm oncancel={() => (mode = 'list')} ondone={(p) => { msg = { level: 'ok', text: p.chain ? t('ts.added_first') : t('ts.added_inner') }; mode = 'list'; }} />
  {:else if mode === 'openconnect'}
    <OpenConnectForm oncancel={() => (mode = 'list')} ondone={() => { msg = { level: 'ok', text: t('oc.added') }; mode = 'list'; }} />
  {:else if mode === 'sub' && diff}
    <section class="card" data-test="sub-diff">
      {#if diff.changed}<p class="sm sec2">{t('nodes.sub_intro')}</p>{/if}
      <h3>{diff.changed ? t('nodes.sub_changes', { n: subCount(diff) }) : t('nodes.sub_none')}</h3>
      {#if subCount(diff)}
        <div>
          {#each diff.added as n (n.id)}<div class="row"><span class="rl"><span class="chip ok">{t('nodes.sub_added')}</span>{n.name}</span><span class="sm mut">{t('proto.' + n.protocol)}</span></div>{/each}
          {#each diff.removed as n (n.id)}<div class="row"><span class="rl"><span class="chip bad">{t('nodes.sub_removed')}</span>{n.name}</span><span class="sm mut">{t('proto.' + n.protocol)}</span></div>{/each}
          {#each diff.readdressed ?? [] as n (n.id)}<div class="row"><span class="rl"><span class="chip">{t('nodes.sub_readdressed')}</span>{n.name}</span><span class="sm mut mono">{n.host}</span></div>{/each}
        </div>
      {/if}
      {#if diff.unchanged}<p class="sm mut">{t('nodes.sub_unchanged', { n: diff.unchanged })}</p>{/if}
      {#if diff.still_deleted}<p class="sm mut" data-test="sub-still-deleted">{t('nodes.sub_still_deleted', { n: diff.still_deleted })}</p>{/if}
      {#each subIssues(diff) as i (i.code)}<Hint level={i.level === 'error' ? 'warning' : i.level}><p data-test={'sub-issue-' + i.code}>{issueText(i.code)}</p></Hint>{/each}
      {#if diff.unpinned}<Hint level="notice"><p>{t('nodes.sub_unpinned')}</p></Hint>{/if}
      {#if diff.changed}
        <p class="sm sec2">{t('nodes.sub_txn')}</p>
        <div class="btns"><button class="btn" type="button" onclick={() => { diff = null; mode = 'group'; }}>{t('common.cancel')}</button>
          <button class="btn pri" type="button" disabled={busy} onclick={applySub} data-test="sub-apply">{t('nodes.sub_apply')}</button></div>
      {:else}
        <button class="btn wide" type="button" onclick={() => { diff = null; mode = 'group'; }} data-test="sub-ok">{t('common.ok')}</button>
      {/if}
    </section>
  {:else if mode === 'group' && group}
    {#if group.nodes.length > 1}
      <section class="grp" aria-labelledby="sel-title" data-test="group-pick">
        <h2 class="cap" id="sel-title">{t('nodes.which')}</h2>
        <div class="radios" role="radiogroup" aria-labelledby="sel-title">
          <label class="radio"><input type="radio" id="pick-auto" name="pick" checked={!group.pinned} onchange={() => pin(null)} disabled={busy} />
            <span class="grow strong">{t('nodes.auto')}</span>
            {#if !group.pinned && group.in_use}{@const u = group.nodes.find((x) => x.id === group.in_use?.id)}
              <span class="sm mut">{group.in_use.name}{#if u?.latency_ms != null}{' '}<span class="nw">{'· ' + latency(u.latency_ms)}</span>{/if}</span>{/if}</label>
          {#each group.nodes as n (n.id)}
            <label class="radio"><input type="radio" id={'pick-' + n.id} name="pick" checked={group.pinned?.id === n.id} onchange={() => pin(n.id)} disabled={busy} data-test={'pin-' + n.id} />
              <span class="grow">{t('nodes.pin_this', { name: n.name })}</span>
              {#if group.pinned?.id === n.id && group.in_use?.id === n.id}<span class="chip ok">{t('nodes.in_use')}</span>{/if}</label>
          {/each}
        </div>
        <p class="sm sec2 pad">{t('nodes.pin_note')}</p>
      </section>
    {/if}
    {#if group.nodes.length > 1 && group.policy !== 'manual'}
      {@const choices = countryChoices(group)}
      <section class="grp" aria-labelledby="cty-title" data-test="group-countries">
        <h2 class="cap" id="cty-title">{t('nodes.countries_title')}</h2>
        {#if choices.length}
          <div class="radios">
            {#each choices as c (c)}
              <label class="radio"><input type="checkbox" checked={chosen.includes(c)} disabled={busy} onchange={(e) => toggleCountry(c, (e.target as HTMLInputElement).checked)} data-test={'cty-' + c} />
                <span class="grow">{cname(c)}</span>
                <span class="sm mut">{t('nodes.count', { n: group.nodes.filter((n) => n.exit_country === c).length })}</span></label>
            {/each}
          </div>
          <p class="sm sec2 pad">{t('nodes.countries_hint')}</p>
          {#if countriesChanged}<div class="btns"><button class="btn" type="button" onclick={() => (picked = null)}>{t('common.cancel')}</button>
            <button class="btn pri" type="button" disabled={busy} onclick={saveCountries} data-test="cty-save">{t('common.save')}</button></div>{/if}
        {:else}
          <p class="sm sec2 pad" data-test="cty-none">{t('nodes.countries_none')}</p>
        {/if}
      </section>
    {/if}
    {#if group.subscription}
      {@const s = group.subscription}
      {@const pct = usedPct(s.userinfo)}
      <section class="grp" aria-labelledby="sub-title">
        <h2 class="cap" id="sub-title">{t('nodes.sub')}</h2>
        <div class="card" data-test="sub-card">
          <p data-test="sub-host"><span class="strong">{s.host}</span>{#if s.updated}<span class="sm mut">{' · ' + updated(s.updated)}</span>{/if}</p>
          {#if usage(s.userinfo)}
            <div class="grp"><p class="sm sec2" id="usage-text" data-test="sub-usage">{usage(s.userinfo)}</p>
              {#if pct !== null}<div class="bar" role="progressbar" aria-labelledby="usage-text" aria-valuemin="0" aria-valuemax="100" aria-valuenow={Math.round(pct)}><span style:width={pct + '%'}></span></div>{/if}</div>
          {/if}
          {#if s.userinfo?.expire}<p class="sm sec2" data-test="sub-expire">{t('nodes.sub_expire', { date: dateText(s.userinfo.expire) })}</p>{/if}
          {#if s.check?.held}
            <Hint level="notice"><p data-test="sub-held">{t('nodes.sub_held')}</p>
              <button class="btn pri wide" type="button" disabled={busy} onclick={checkSub} data-test="sub-held-review">{t('nodes.sub_held_review')}</button></Hint>
          {/if}
          <label class="switch sep-top"><span><span class="strong">{t('nodes.sub_auto')}</span><br /><span class="mut sm">{t('nodes.sub_auto_hint')}</span></span>
            <input type="checkbox" role="switch" checked={s.auto_update} disabled={busy} onchange={(e) => setAuto(s, (e.target as HTMLInputElement).checked)} name="sub-auto" data-test="sub-auto" /></label>
          {#if s.check}<p class="sm mut" data-test="sub-last-check">{t('nodes.sub_last', { ago: agoText(s.check.ago_secs), result: outcome(s.check) })}</p>{/if}
          <button class="btn wide" type="button" disabled={busy} onclick={checkSub} data-test="sub-check"><Icon name="refresh" />{t('nodes.sub_check')}</button>
        </div>
      </section>
    {/if}
    <section class="grp" aria-labelledby="nodes-title">
      <h2 class="cap" id="nodes-title">{t('nodes.nodes_in_group', { n: group.nodes.length })}</h2>
      <ul class="lst" data-test="group-nodes">{#each group.nodes as n (n.id)}{@render nodeRow(group, n)}{/each}</ul>
      {#if group.nodes.some((n) => n.ech != null)}<p class="sm sec2 pad" data-test="ech-note">{t('nodes.ech_note')}</p>{/if}
    </section>
    <section class="grp" aria-labelledby="manage-title">
      <h2 class="cap" id="manage-title">{t('nodes.manage')}</h2>
      {#if renaming?.kind === 'group'}
        <form class="card" onsubmit={saveName}><input type="text" bind:value={renaming.name} maxlength="64" name="rename" aria-label={t('nodes.rename_group')} />
          <div class="btns"><button class="btn" type="button" onclick={() => (renaming = null)}>{t('common.cancel')}</button>
            <button class="btn pri" type="submit">{t('common.save')}</button></div></form>
      {:else if confirm?.kind === 'group'}
        <div class="card"><p class="sm">{deleteQuestion('group', group.id)}</p>
          <div class="btns"><button class="btn" type="button" onclick={() => (confirm = null)}>{t('common.cancel')}</button>
            <button class="btn dng solid" type="button" disabled={busy} onclick={() => del('group', group.id)} data-test="group-delete-yes">{t('common.delete')}</button></div></div>
      {:else}
        <ul class="lst">
          <li class="lnk"><button class="lrow" type="button" onclick={() => (renaming = { kind: 'group', id: group.id, name: group.name })}><Icon name="edit" /><span class="grow">{t('nodes.rename_group')}</span></button></li>
          <li class="lnk"><button class="lrow dng" type="button" disabled={busy} onclick={() => (confirm = { kind: 'group', id: group.id })} data-test="group-delete"><Icon name="trash" /><span class="grow">{t('nodes.delete_group')}</span></button></li>
        </ul>
      {/if}
    </section>
  {:else}
    {#if listCountries.length > 1}
      <label class="fld">{t('nodes.filter_country')}
        <select bind:value={only} name="only-country" data-test="nodes-country-filter">
          <option value="">{t('nodes.filter_all')}</option>
          {#each listCountries as c (c)}<option value={c}>{cname(c)}</option>{/each}
        </select></label>
    {/if}
    {#each (view?.groups ?? []).filter((g) => !only || shown(g).length) as g (g.id)}
      <section class="card gcard" data-test={'group-' + g.id}>
        <button class="lrow ghead" type="button" onclick={() => open(g)} data-test={'group-open-' + g.id}>
          <span class="grow"><span class="li-t"><span class="h-line">{g.name}</span>
              {#if g.subscription}<span class="chip">{t('nodes.sub')}</span>{/if}
              {#if g.subscription?.check?.held}<span class="chip warn" data-test={'held-' + g.id}><Icon name="warn" />{t('nodes.sub_held_chip')}</span>{/if}</span>
            <span class="li-s">{groupSummary(g)}</span></span>
          <Icon name="chev" cls="ic go" /></button>
        {#if shown(g).length}<ul class="lst">{#each shown(g) as n (n.id)}{@render nodeRow(g, n)}{/each}</ul>{/if}
      </section>
    {:else}
      <Hint level="info"><p>{t('nodes.empty')}</p></Hint>
    {/each}
  {/if}
</main>
