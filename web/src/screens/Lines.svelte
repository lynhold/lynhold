<script lang="ts">
  // 线路（设计稿 Exit、ChainEdit、ChainHop、ChainNoEnc）：列表、切换、新建和编辑（每一跳选一个群组）、删除。
  // "注意"和"风险"只提示、不限制（§12.1）；被拒绝时说清楚是谁在用它。底部是分流规则的入口（D99，Split.svelte）
  import { post } from '../lib/api';
  import { app, refresh } from '../lib/app.svelte';
  import { codeText, issueText, t } from '../lib/i18n.svelte';
  import { explain } from '../lib/explain';
  import type { ChainView, Issue } from '../lib/types';
  import Hint from '../components/Hint.svelte';
  import Icon from '../components/Icon.svelte';
  import More from '../components/More.svelte';
  import Split from './Split.svelte';
  import { rulesOf } from '../lib/split';

  let { sub = null }: { sub?: string | null } = $props();
  // 分流规则的页面（总览上"分流线路连接失败"的提示也直接打开它）。sub 变了 App 整个重建这一页（{#key sub}）
  // svelte-ignore state_referenced_locally
  const start = sub;
  let split = $state(start === 'split');
  const view = $derived(app.view);
  const splitCount = $derived(rulesOf(view?.split_rules).length);
  let editing = $state<null | { id: string | null; name: string; hops: string[] }>(null);
  let busy = $state<string | null>(null);
  let msg = $state<{ level: 'ok' | 'fail' | 'info'; text: string } | null>(null);
  let saved = $state<Issue[]>([]);
  let confirmDelete = $state<string | null>(null);

  function groupName(id: string) {
    return view?.groups.find((g) => g.id === id)?.name ?? id;
  }

  // 线路上的提示（单跳的那一条由线路下面的说明代替）；其他线路的行里只标风险的条数（D100）
  const lineIssues = (c: ChainView) => dedupIssues(c.issues.filter((i) => i.code !== 'single_hop_sees_both'));
  const riskCount = (c: ChainView) => lineIssues(c).filter((i) => i.level !== 'notice').length;
  const current = $derived(view?.chains.find((c) => c.id === view?.active_chain) ?? null);
  const others = $derived((view?.chains ?? []).filter((c) => c.id !== view?.active_chain));

  function dedupIssues<T extends { code: string }>(list: T[]): T[] {
    const seen = new Set<string>();
    return list.filter((i) => !seen.has(i.code) && (seen.add(i.code), true));
  }

  async function switchTo(c: ChainView) {
    busy = c.id;
    msg = { level: 'info', text: t('lines.switching', { name: c.name }) };
    const r = await post('switch_line', { chain: c.id });
    // 先拿到新的视图再报结果：报"已切换"时，"使用中"的卡片已是新线路
    await refresh();
    busy = null;
    msg = r.ok
      ? { level: 'ok', text: t('lines.switched', { name: c.name }) }
      : { level: 'fail', text: r.rolled_back ? t('lines.rolled_back', { why: codeText(r.error) }) : explain(r, view) };
  }

  function edit(c: ChainView | null) {
    msg = null;
    saved = [];
    editing = c ? { id: c.id, name: c.name, hops: c.hops.map((h) => h.group) } : { id: null, name: '', hops: [view?.groups[0]?.id ?? ''] };
  }

  function move(i: number, d: number) {
    if (!editing) return;
    const j = i + d;
    if (j < 0 || j >= editing.hops.length) return;
    const h = [...editing.hops];
    [h[i], h[j]] = [h[j], h[i]];
    editing.hops = h;
  }

  async function save(e: SubmitEvent) {
    e.preventDefault();
    if (!editing) return;
    busy = 'save';
    msg = { level: 'info', text: t('common.applying') };
    const body: Record<string, unknown> = { name: editing.name, hops: editing.hops };
    if (editing.id) body.id = editing.id;
    const r = await post('chain_put', body);
    busy = null;
    if (r.ok) {
      saved = dedupIssues(r.issues ?? []);
      msg = { level: 'ok', text: t('lines.saved') };
      editing = null;
    } else {
      msg = { level: 'fail', text: r.rolled_back ? t('lines.rolled_back', { why: codeText(r.error) }) : explain(r, view) };
      if (r.issues?.length) saved = dedupIssues(r.issues);
    }
    await refresh();
  }

  async function remove(id: string) {
    busy = id;
    const r = await post('chain_delete', { id });
    busy = null;
    confirmDelete = null;
    msg = r.ok ? { level: 'ok', text: t('lines.deleted') } : { level: 'fail', text: explain(r, view) };
    await refresh();
  }
</script>

{#if split}
  <Split onback={() => (split = false)} />
{:else}
{#if editing}
  <header class="top col"><button class="back" type="button" onclick={() => (editing = null)}><Icon name="chev-left" />{t('tab.lines')}</button>
    <h1 class="ttl">{editing.id ? t('lines.edit_title') : t('lines.new_title')}</h1></header>
{:else}
  <header class="top"><h1 class="ttl">{t('tab.lines')}</h1>
    <button class="mbtn" type="button" aria-label={t('lines.new')} title={t('lines.new')} onclick={() => edit(null)} data-test="line-new"><Icon name="plus" /></button></header>
  <p class="sub-ttl" data-test="lines-mode">{t('lines.global_mode')}</p>
{/if}
<main class="main">
  {#if msg}<Hint level={msg.level}><p data-test="lines-msg">{msg.text}</p></Hint>{/if}
  {#each saved as i (i.code)}<Hint level={i.level}><p>{issueText(i.code)}</p></Hint>{/each}

  {#if editing}
    <form class="card" onsubmit={save}>
      <label class="fld">{t('lines.name')}<input type="text" bind:value={editing.name} maxlength="64" name="line-name" required /></label>
      <div class="cap">{t('lines.path')}</div>
      <p class="sm mut">{t('lines.path_start')}</p>
      {#each editing.hops as _, i (i)}
        <div class="row">
          <label class="fld grow">{t('lines.hop', { n: i + 1 })}
            <select bind:value={editing.hops[i]} name={'hop-' + i}>
              {#each view?.groups ?? [] as g (g.id)}<option value={g.id}>{g.name} · {t('nodes.count', { n: g.nodes.length })}</option>{/each}
            </select>
          </label>
          <div class="ord">
            <button class="btn" type="button" aria-label={t('lines.up')} onclick={() => move(i, -1)} disabled={i === 0}>↑</button>
            <button class="btn" type="button" aria-label={t('lines.down')} onclick={() => move(i, 1)} disabled={i === editing.hops.length - 1}>↓</button>
            <button class="btn" type="button" aria-label={t('lines.remove_hop')} onclick={() => editing && (editing.hops = editing.hops.filter((_, k) => k !== i))} disabled={editing.hops.length === 1}>✕</button>
          </div>
        </div>
      {/each}
      {#if editing.hops.length < 8}<button class="btn link" type="button" onclick={() => editing && (editing.hops = [...editing.hops, view?.groups[0]?.id ?? ''])}>+ {t('lines.add_hop')}</button>{/if}
      <p class="sm mut">{editing.hops.length === 1 ? t('lines.single_hop_note') : t('lines.multi_hop_note')}</p>
      <div class="btns">
        <button class="btn" type="button" onclick={() => (editing = null)}>{t('common.cancel')}</button>
        <button class="btn pri" type="submit" disabled={busy !== null} data-test="line-save">{t('lines.save')}</button>
      </div>
    </form>
  {:else}
    {#if current}
      {@const c = current}
      <section class="card cur" aria-labelledby="cur-title" data-test={'line-' + c.id}>
        <div class="rl"><h2 class="grow h-line" id="cur-title">{c.name}</h2><span class="chip ok"><Icon name="check" />{t('lines.in_use')}</span>
          <More id={'line-' + c.id}><button type="button" role="menuitem" onclick={() => edit(c)} data-test={'line-edit-' + c.id}><Icon name="edit" />{t('common.edit')}</button></More></div>
        <div class="pills">{#each c.hops as h, i (i)}<span class="pill"><span class="strong">{h.group_name}</span><span class="sec2">{h.selected?.name ?? t('lines.no_node')}</span></span>{/each}</div>
        <p class="sm sec2">{c.hops.length === 1 ? t('lines.single_hop_note') : t('lines.multi_hop_note')}</p>
        {#if app.status?.exit_ip}<div><div class="sm mut">{t('overview.exit_ip')}</div><div class="mono strong big" data-test="lines-exit-ip">{app.status.exit_ip}</div></div>{/if}
        {#each lineIssues(c) as i (i.code)}<Hint level={i.level}><p>{issueText(i.code)}</p></Hint>{/each}
      </section>
    {/if}
    {#if others.length}
      <section class="grp" aria-labelledby="other-title">
        <h2 class="cap" id="other-title">{t('lines.others')}</h2>
        <ul class="lst">
          {#each others as c (c.id)}
            {#if confirmDelete === c.id}
              <li class="form" data-test={'line-' + c.id}>
                <p class="sm">{t('lines.delete_q', { name: c.name })}</p>
                <div class="btns"><button class="btn" type="button" onclick={() => (confirmDelete = null)}>{t('common.cancel')}</button>
                  <button class="btn dng solid" type="button" disabled={busy !== null} onclick={() => remove(c.id)} data-test={'delete-' + c.id}>{t('common.delete')}</button></div>
              </li>
            {:else}
              <li data-test={'line-' + c.id}>
                <div class="grow"><div class="li-t"><span>{c.name}</span>
                    {#if riskCount(c)}<span class="chip bad"><Icon name="warn" />{t('lines.risk_n', { n: riskCount(c) })}</span>{/if}</div>
                  <div class="li-s">{c.hops.map((h) => groupName(h.group)).join(' → ')}</div></div>
                <button class="btn" type="button" disabled={busy !== null} onclick={() => switchTo(c)} aria-label={t('lines.switch_to', { name: c.name })}
                  data-test={'switch-' + c.id}>{busy === c.id ? t('common.applying') : t('lines.switch')}</button>
                <More id={'line-' + c.id} bare>
                  <button type="button" role="menuitem" onclick={() => edit(c)} data-test={'line-edit-' + c.id}><Icon name="edit" />{t('common.edit')}</button>
                  <button type="button" role="menuitem" class="dng" onclick={() => (confirmDelete = c.id)} data-test={'line-delete-' + c.id}><Icon name="trash" />{t('common.delete')}</button>
                </More>
              </li>
            {/if}
          {/each}
        </ul>
      </section>
    {/if}
    <!-- 高级：分流规则（D99） -->
    <section class="grp" aria-labelledby="adv-title">
      <h2 class="cap" id="adv-title">{t('lines.advanced')}</h2>
      <ul class="lst"><li class="lnk"><button class="lrow" type="button" onclick={() => { msg = null; split = true; }} data-test="open-split">
        <span class="grow"><span class="li-t">{t('split.title')}</span><span class="li-s">{t('split.entry_text')}</span></span>
        <span class="val" data-test="split-count">{splitCount ? t('split.count', { n: splitCount }) : t('split.none')}</span><Icon name="chev" cls="ic go" /></button></li></ul>
    </section>
  {/if}
</main>
{/if}
