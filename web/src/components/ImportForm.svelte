<script lang="ts">
  // 导入节点或订阅（设计稿 Wizard4、Import、ImportSub）。粘贴、选一个文件或者扫描二维码，自动识别。
  // 二维码在这个浏览器里识别（D91，lib/qr.ts）：识别出来的文字放进输入框，用户核对后自己点"识别"，图片不发给设备。
  // 首次配置（向导）：直接导入；要联网解析时先拿到"要联系谁"，用户同意了才做这一次（D76）。
  // 平时（节点页）：先预览，确认后才导入（D41）。导入的群组总会有一条同名的线路；
  // "导入后直接用它上网"打开时，导入完就切过去（原来的线路留着）。
  // `.ovpn` 有 auth-user-pass、没内嵌账号时显示用户名、密码两栏，每次请求都带上（D121）；只做内层的节点
  // （SOCKS5、HTTP、SSH）导入成没有线路的群组，预览里说明，不显示"立即使用"
  import { post } from '../lib/api';
  import { app, refresh } from '../lib/app.svelte';
  import { bytesText, codeText, issueText, t } from '../lib/i18n.svelte';
  import { explain } from '../lib/explain';
  import { QR_MAX_MB, decodeQr, type QrError } from '../lib/qr';
  import type { BootstrapPlan, ImportPreview, Issue, Reply } from '../lib/types';
  import ConsentCard from './ConsentCard.svelte';
  import Hint from './Hint.svelte';
  import PortalCard from './PortalCard.svelte';

  let { first = false, ondone, onuplink, oncancel }: {
    first?: boolean;
    ondone?: (p: ImportPreview, note?: string) => void;
    onuplink?: () => void;
    oncancel?: () => void;
  } = $props();

  /** 预览里最多直接列几项跳过的，再多就折起来 */
  const SKIP_SHOWN = 3;

  let input = $state('');
  let name = $state('');
  // 现在没有能用的线路时，默认导入完就用它
  const usable = $derived(app.status?.state === 'protected' && !!app.view?.active_chain);
  const currentLine = $derived(app.view?.chains.find((c) => c.id === app.view?.active_chain)?.name ?? null);
  let useNow = $state<boolean | null>(null);
  const useIt = $derived(useNow ?? !usable);
  let busy = $state(false);
  let error = $state('');
  let plan = $state<BootstrapPlan | null>(null);
  // 引导解析里加密 DNS 连不上、检测出上联要网页登录（D114）：先登录，再用同一份同意继续导入
  let portal = $state(false);
  let preview = $state<ImportPreview | null>(null);
  let showSkipped = $state(false);
  // OpenVPN 的账号（D121）：只在内存里，导入完、取消时清掉
  let user = $state('');
  let pass = $state('');
  const wantsAccount = $derived(/^\s*auth-user-pass\b/m.test(input) && !/<auth-user-pass>/.test(input));
  // 只做内层的节点导入成没有线路的群组：没有可以立即使用的线路
  const innerOnly = $derived(preview?.notice === 'inner_only_added');

  function pickFile(e: Event) {
    const f = (e.target as HTMLInputElement).files?.[0];
    if (!f) return;
    qrNote = false;
    if (f.size > 200 * 1024) return void (error = codeText('input_too_large'));
    const r = new FileReader();
    r.onload = () => (input = String(r.result ?? ''));
    r.readAsText(f);
  }

  /** 正在识别二维码；识别出来以后提示一句"请核对" */
  let scanning = $state(false);
  let qrNote = $state(false);

  function qrError(e: QrError): string {
    if (e === 'too_large') return t('import.qr_too_large', { mb: QR_MAX_MB });
    if (e === 'none') return t('import.qr_none');
    return t('import.qr_unreadable');
  }

  async function pickImage(e: Event) {
    const el = e.target as HTMLInputElement;
    const f = el.files?.[0];
    // 同一张图片可以再选一次（选了一样的文件，浏览器不再触发 change）
    el.value = '';
    if (!f || scanning) return;
    error = '';
    qrNote = false;
    scanning = true;
    try {
      const r = await decodeQr(f);
      if (!r.ok) return void (error = qrError(r.error));
      input = r.text;
      qrNote = true;
    } catch {
      // 识别用的文件（按需加载）下载失败：连接中断
      error = codeText('offline');
    } finally {
      scanning = false;
    }
  }

  /** 预览里开着 ECH 的节点的公共名称（去重，D117） */
  const echNames = (p: ImportPreview) => [...new Set(p.added.flatMap((n) => (n.ech ? [n.ech] : [])))];

  function counts(p: ImportPreview): [string, number][] {
    const m = new Map<string, number>();
    for (const n of p.added) m.set(n.protocol, (m.get(n.protocol) ?? 0) + 1);
    return [...m.entries()];
  }

  /** 预览里的提示按种类合起来，写明是哪几个节点（提示的 object 是节点的 id；线路的提示 detail 里是节点的 id） */
  function hints(p: ImportPreview): { level: Issue['level']; text: string; key: string }[] {
    const byCode = new Map<string, { level: Issue['level']; names: string[]; line: boolean }>();
    for (const i of p.issues) {
      const node = p.added.find((n) => n.id === i.object) ?? p.added.find((n) => n.id === i.detail);
      const e = byCode.get(i.code) ?? { level: i.level, names: [], line: false };
      if (node && !e.names.includes(node.name)) e.names.push(node.name);
      if (!node) e.line = true;
      byCode.set(i.code, e);
    }
    return [...byCode.entries()].map(([code, e]) => {
      const text = issueText(code);
      if (!e.names.length) return { level: e.level, key: code, text };
      const who =
        e.names.length === 1
          ? t('import.issue_one', { name: e.names[0] })
          : e.names.length <= 3
            ? t('import.issue_some', { names: e.names.map((n) => t('import.quoted', { name: n })).join(t('ref.sep')) })
            : t('import.issue_many', { n: e.names.length });
      return { level: e.level, key: code, text: who + text };
    });
  }

  async function send(apply: boolean, bootstrap = false): Promise<Reply> {
    const body: Record<string, unknown> = { input: input.trim(), apply, bootstrap };
    if (name.trim()) body.name = name.trim();
    if (!first) body.chain = true;
    if (wantsAccount && user.trim() && pass) body.account = { username: user.trim(), password: pass };
    // 导入后立即使用：在同一个事务里改用新线路，事务核对的就是它。当前线路断着时只有这样导入得进来
    if (apply && !first && useIt && !innerOnly) body.use_line = true;
    return post('import', body);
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
    error = explain(r, app.view);
    // 没有可用节点：说明跳过的原因（例如 OpenVPN 要填账号）
    const why = [...new Set((r.skipped ?? []).map((s) => codeText(s.reason)))].slice(0, 3);
    if (r.error === 'no_usable_nodes' && why.length) error += ' ' + why.join(' ');
  }

  function clearAccount() {
    user = '';
    pass = '';
  }

  async function go(e?: SubmitEvent) {
    e?.preventDefault();
    if (!input.trim() || busy) return;
    error = '';
    busy = true;
    const r = await send(first);
    busy = false;
    if (!r.ok) return failed(r);
    if (first && r.import) {
      clearAccount();
      ondone?.(r.import);
    } else {
      preview = r.import ?? null;
      showSkipped = false;
    }
  }

  async function consent() {
    busy = true;
    error = '';
    const r = await send(true, true);
    busy = false;
    plan = null;
    if (!r.ok) return failed(r);
    clearAccount();
    if (r.import) ondone?.(r.import, r.import.notice ? codeText(r.import.notice) : undefined);
  }

  async function apply() {
    busy = true;
    error = '';
    const r = await send(true);
    if (!r.ok) {
      busy = false;
      // 新线路没通过核对：整个导入回退，什么都没加
      if (!first && useIt && r.rolled_back) {
        error = t('import.use_failed', { why: codeText(r.error) });
        return;
      }
      return failed(r);
    }
    const p = r.import;
    if (p && !p.applied) {
      // 预览已失效，后端重新拉取了订阅：展示新的预览，等用户再次确认
      busy = false;
      preview = p;
      showSkipped = false;
      return;
    }
    let note: string | undefined;
    if (p?.notice) note = codeText(p.notice);
    else if (p && !first && useIt && p.chain) {
      note = t('import.now_using', { n: p.added.length });
      await refresh();
    }
    busy = false;
    preview = null;
    input = '';
    clearAccount();
    if (p) ondone?.(p, note);
  }
</script>

{#if portal}
  <PortalCard wizard onretry={() => { portal = false; consent(); }} />
  {#if busy}<p class="mut sm"><span class="spin"></span> {t('import.working')}</p>{/if}
{:else if plan}
  <ConsentCard {plan} {busy} onyes={consent} onno={() => (plan = null)} />
{:else if preview}
  <section class="card" data-test="preview">
    <h3>{t('import.preview_title', { n: preview.added.length })}</h3>
    {#if preview.refetched}<Hint level="info"><p>{t('nodes.sub_refetched')}</p></Hint>{/if}
    <div class="btns">{#each counts(preview) as [proto, n] (proto)}<span class="chip">{t('proto.' + proto)} {n}</span>{/each}</div>
    {#if preview.skipped.length > SKIP_SHOWN && !showSkipped}
      <p class="mut sm">{t('import.skipped_many', { n: preview.skipped.length })}
        <button class="btn link" type="button" onclick={() => (showSkipped = true)} data-test="skipped-more">{t('import.skipped_show')}</button></p>
    {:else}
      {#each preview.skipped as s, i (i)}<p class="mut sm">{t('import.skipped', { name: s.name, why: codeText(s.reason) })}</p>{/each}
    {/if}
    {#if preview.notice}<Hint level="info"><p data-test="preview-notice">{preview.notice === 'inner_only_added' ? t('import.inner_only_preview') : codeText(preview.notice)}</p></Hint>{/if}
    {#each hints(preview) as h (h.key)}<Hint level={h.level}><p>{h.text}</p></Hint>{/each}
    {#if echNames(preview).length}
      <Hint level="info"><p data-test="preview-ech">{t('import.ech', { n: preview.added.filter((n) => n.ech).length, names: echNames(preview).join(', ') })}</p>
        <p>{t('nodes.ech_blocked')}</p></Hint>
    {/if}
    {#if preview.userinfo && preview.userinfo.total}
      <p class="sm">{t('import.usage', { used: bytesText((preview.userinfo.upload ?? 0) + (preview.userinfo.download ?? 0)), total: bytesText(preview.userinfo.total) })}</p>
    {/if}
    <label class="fld">{t('import.group_name')}<input type="text" bind:value={name} name="group-name" maxlength="64" /></label>
    {#if !innerOnly}
    <label class="switch"><span><span class="strong">{t('import.use_now')}</span><br />
      <span class="mut sm">{useIt ? (currentLine ? t('import.use_now_on', { line: currentLine }) : t('import.use_now_first')) : t('import.use_now_off')}</span></span>
      <input type="checkbox" role="switch" checked={useIt} onchange={(e) => (useNow = (e.target as HTMLInputElement).checked)} name="use-now" /></label>
    {/if}
    {#if error}<p class="badc sm" role="alert">{error}</p>{/if}
    <div class="btns">
      <button class="btn" type="button" onclick={() => { preview = null; clearAccount(); }} data-test="preview-cancel">{t('common.cancel')}</button>
      <button class="btn pri" type="button" disabled={busy} onclick={apply} data-test="import-apply">{busy ? t('common.applying') : t('import.apply')}</button>
    </div>
  </section>
{:else}
  <form class="card" onsubmit={go}>
    <label class="fld">{t('import.input')}
      <textarea bind:value={input} name="import" spellcheck="false" autocomplete="off" placeholder={t('import.placeholder')}></textarea>
    </label>
    <div class="btns">
      <label class="btn link">{t('import.scan')}<input type="file" accept="image/*" class="sr" onchange={pickImage} name="qr-image" data-test="import-qr" /></label>
      <label class="btn link">{t('import.file')}<input type="file" class="sr" onchange={pickFile} /></label>
    </div>
    {#if wantsAccount}
      <div class="card" data-test="ovpn-account">
        <p class="sm strong">{t('import.ovpn_account')}</p>
        <p class="mut sm">{t('import.ovpn_account_hint')}</p>
        <label class="fld">{t('import.ovpn_user')}<input type="text" bind:value={user} name="ovpn-user" autocomplete="off" spellcheck="false" maxlength="256" /></label>
        <label class="fld">{t('import.ovpn_pass')}<input type="password" bind:value={pass} name="ovpn-pass" autocomplete="off" maxlength="256" /></label>
      </div>
    {/if}
    {#if scanning}<p class="mut sm" data-test="qr-working"><span class="spin"></span> {t('import.qr_working')}</p>{/if}
    {#if qrNote}<p class="mut sm" data-test="qr-read">{t('import.qr_read')}</p>{/if}
    {#if first}<p class="mut sm">{t('import.first_note')}</p>{/if}
    {#if error}<p class="badc sm" role="alert" data-test="import-error">{error}</p>{/if}
    <div class="btns">
      {#if oncancel}<button class="btn" type="button" onclick={() => { clearAccount(); oncancel?.(); }}>{t('common.cancel')}</button>{/if}
      <button class="btn pri" type="submit" disabled={busy || scanning || !input.trim()} data-test="import-go">
        {busy ? t('import.working') : first ? t('import.connect') : t('import.check')}
      </button>
    </div>
  </form>
{/if}
