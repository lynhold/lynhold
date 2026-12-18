<script lang="ts">
  // 分流规则（D99，DESIGN.md §8.6）：线路页底部"分流规则"进来。命中规则的网站经所选线路访问，没命中的照旧走当前线路；
  // 所选线路连接失败时这些网站无法访问，设备不改用其他线路。规则按顺序匹配，第一条命中的生效。
  // 每次修改都把整张表交给 privd（split_set），照常走配置事务
  import { post } from '../lib/api';
  import { app, refresh } from '../lib/app.svelte';
  import { codeText, issueText, t } from '../lib/i18n.svelte';
  import { explain } from '../lib/explain';
  import { entryCount, namesText, parseCidrs, parseNames, rulesOf } from '../lib/split';
  import type { Issue, SplitRule } from '../lib/types';
  import Hint from '../components/Hint.svelte';
  import Icon from '../components/Icon.svelte';
  import More from '../components/More.svelte';

  let { onback }: { onback: () => void } = $props();

  const view = $derived(app.view);
  const rules = $derived(rulesOf(view?.split_rules));
  const down = $derived(app.status?.split_down ?? []);
  let editing = $state<null | { index: number | null; id: string | null; name: string; chain: string; names: string; cidrs: string }>(null);
  let busy = $state(false);
  let msg = $state<{ level: 'ok' | 'fail' | 'info'; text: string } | null>(null);
  let issues = $state<Issue[]>([]);
  let confirmDelete = $state<string | null>(null);

  const chainName = (id: string) => view?.chains.find((c) => c.id === id)?.name ?? id;

  /** 交给 privd 的样子：新规则没有 id（privd 分配） */
  function body(r: SplitRule): Record<string, unknown> {
    const b: Record<string, unknown> = { name: r.name, chain: r.chain, domains: r.domains, suffixes: r.suffixes, keywords: r.keywords, cidrs: r.cidrs };
    if (r.id) b.id = r.id;
    return b;
  }

  async function submit(next: Record<string, unknown>[], done: string): Promise<boolean> {
    busy = true;
    msg = { level: 'info', text: t('common.applying') };
    issues = [];
    const r = await post('split_set', { rules: next });
    busy = false;
    confirmDelete = null;
    if (r.ok) {
      msg = { level: 'ok', text: done };
    } else {
      msg = { level: 'fail', text: r.rolled_back ? t('lines.rolled_back', { why: codeText(r.error) }) : explain(r, view) };
      issues = dedup(r.issues ?? []);
    }
    await refresh();
    return r.ok;
  }

  function dedup(list: Issue[]): Issue[] {
    const seen = new Set<string>();
    return list.filter((i) => !seen.has(i.code) && (seen.add(i.code), true));
  }

  function edit(i: number | null) {
    msg = null;
    issues = [];
    const r = i === null ? null : rules[i];
    editing = r
      ? { index: i, id: r.id, name: r.name, chain: r.chain, names: namesText(r), cidrs: r.cidrs.join('\n') }
      : { index: null, id: null, name: '', chain: view?.chains.find((c) => c.id !== view?.active_chain)?.id ?? view?.chains[0]?.id ?? '', names: '', cidrs: '' };
  }

  async function save(e: SubmitEvent) {
    e.preventDefault();
    if (!editing) return;
    const n = parseNames(editing.names);
    const c = parseCidrs(editing.cidrs);
    if (n.bad.length || c.bad.length) {
      const parts = [];
      if (n.bad.length) parts.push(t('split.bad_names', { lines: n.bad.join(t('ref.sep')) }));
      if (c.bad.length) parts.push(t('split.bad_cidrs', { lines: c.bad.join(t('ref.sep')) }));
      msg = { level: 'fail', text: parts.join(' ') };
      return;
    }
    if (!n.names.domains.length && !n.names.suffixes.length && !n.names.keywords.length && !c.cidrs.length) {
      msg = { level: 'fail', text: issueText('split_rule_empty') };
      return;
    }
    const mine = { id: editing.id ?? '', name: editing.name, chain: editing.chain, ...n.names, cidrs: c.cidrs };
    const next = rules.map(body);
    if (editing.index === null) next.push(body(mine));
    else next[editing.index] = body(mine);
    if (await submit(next, t('split.saved'))) editing = null;
  }

  async function move(i: number, d: number) {
    const j = i + d;
    if (j < 0 || j >= rules.length) return;
    const next = rules.map(body);
    [next[i], next[j]] = [next[j], next[i]];
    await submit(next, t('split.moved'));
  }

  async function remove(id: string) {
    await submit(rules.filter((r) => r.id !== id).map(body), t('split.deleted'));
  }
</script>

<header class="top col"><button class="back" type="button" onclick={() => (editing ? (editing = null) : onback())} data-test="split-back"><Icon name="chev-left" />{editing ? t('split.title') : t('tab.lines')}</button>
  <h1 class="ttl">{editing ? (editing.index === null ? t('split.new_title') : t('split.edit_title')) : t('split.title')}</h1>
  {#if !editing}<button class="mbtn" type="button" aria-label={t('split.new')} title={t('split.new')} onclick={() => edit(null)} data-test="split-new"><Icon name="plus" /></button>{/if}
</header>
<main class="main">
  {#if msg}<Hint level={msg.level}><p data-test="split-msg">{msg.text}</p></Hint>{/if}
  {#each issues as i (i.code)}<Hint level={i.level}><p>{issueText(i.code)}</p></Hint>{/each}

  {#if editing}
    <form class="card" onsubmit={save} data-test="split-form">
      <label class="fld">{t('split.name')}<input type="text" bind:value={editing.name} maxlength="64" name="split-name" required data-test="split-name" /></label>
      <label class="fld">{t('split.line')}
        <select bind:value={editing.chain} name="split-chain" data-test="split-chain">
          {#each view?.chains ?? [] as c (c.id)}<option value={c.id}>{c.name}{c.id === view?.active_chain ? ' · ' + t('lines.in_use') : ''}</option>{/each}
        </select>
      </label>
      <label class="fld">{t('split.names')}
        <textarea rows="6" bind:value={editing.names} name="split-names" spellcheck="false" autocapitalize="off" data-test="split-names" placeholder="example.com"></textarea>
      </label>
      <p class="sm mut">{t('split.names_help')}</p>
      <label class="fld">{t('split.cidrs')}
        <textarea rows="3" bind:value={editing.cidrs} name="split-cidrs" spellcheck="false" autocapitalize="off" data-test="split-cidrs" placeholder="203.0.113.0/24"></textarea>
      </label>
      <p class="sm mut">{t('split.cidrs_help')}</p>
      <div class="btns">
        <button class="btn" type="button" onclick={() => (editing = null)}>{t('common.cancel')}</button>
        <button class="btn pri" type="submit" disabled={busy} data-test="split-save">{t('common.save')}</button>
      </div>
    </form>
  {:else}
    <p class="sec2 sm pad" data-test="split-intro">{t('split.intro')}</p>
    {#if rules.length}
      <section class="grp" aria-labelledby="split-list-title">
        <h2 class="cap" id="split-list-title">{t('split.order')}</h2>
        <ul class="lst">
          {#each rules as r, i (r.id)}
            {#if confirmDelete === r.id}
              <li class="form" data-test={'split-' + r.id}>
                <p class="sm">{t('split.delete_q', { name: r.name })}</p>
                <div class="btns"><button class="btn" type="button" onclick={() => (confirmDelete = null)}>{t('common.cancel')}</button>
                  <button class="btn dng solid" type="button" disabled={busy} onclick={() => remove(r.id)} data-test={'split-delete-ok-' + r.id}>{t('common.delete')}</button></div>
              </li>
            {:else}
              <li data-test={'split-' + r.id}>
                <div class="grow"><div class="li-t"><span>{r.name}</span>
                    {#if down.includes(r.chain)}<span class="chip bad" data-test={'split-down-' + r.id}><Icon name="warn" />{t('split.line_down')}</span>{/if}</div>
                  <div class="li-s">{t('split.summary', { n: entryCount(r), line: chainName(r.chain) })}</div></div>
                <More id={'split-' + r.id} bare>
                  <button type="button" role="menuitem" onclick={() => edit(i)} data-test={'split-edit-' + r.id}><Icon name="edit" />{t('common.edit')}</button>
                  {#if i > 0}<button type="button" role="menuitem" disabled={busy} onclick={() => move(i, -1)} data-test={'split-up-' + r.id}><Icon name="chev-up" />{t('lines.up')}</button>{/if}
                  {#if i < rules.length - 1}<button type="button" role="menuitem" disabled={busy} onclick={() => move(i, 1)} data-test={'split-down-btn-' + r.id}><Icon name="chev-down" />{t('lines.down')}</button>{/if}
                  <button type="button" role="menuitem" class="dng" onclick={() => (confirmDelete = r.id)} data-test={'split-delete-' + r.id}><Icon name="trash" />{t('common.delete')}</button>
                </More>
              </li>
            {/if}
          {/each}
        </ul>
        <p class="sm mut pad">{t('split.rest', { line: chainName(view?.active_chain ?? '') })}</p>
      </section>
    {:else}
      <section class="card" data-test="split-empty"><p class="sec2">{t('split.empty')}</p>
        <button class="btn pri wide" type="button" onclick={() => edit(null)} data-test="split-first">{t('split.new')}</button></section>
    {/if}
    <Hint level="info"><p class="sm">{t('split.fail_closed')}</p></Hint>
  {/if}
</main>
