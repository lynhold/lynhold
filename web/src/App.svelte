<script lang="ts">
  // 进到哪一屏：还没初始化 → 向导；锁着 → 解锁页；没登录 → 登录页；还没有配置 → 向导接着走；否则四个标签页。
  // 用着用着会话没了：在当前页面上盖一层登录（输入的东西不丢）。连不上：顶上说"正在重新连接"，接着试
  import { app, start, type Tab } from './lib/app.svelte';
  import { t } from './lib/i18n.svelte';
  import Auth from './screens/Auth.svelte';
  import Lines from './screens/Lines.svelte';
  import Nodes from './screens/Nodes.svelte';
  import Overview from './screens/Overview.svelte';
  import System from './screens/System.svelte';
  import Wizard from './screens/Wizard.svelte';
  import TabBar from './components/TabBar.svelte';

  start();

  // 从别的页面跳过来时要直接打开的那一屏（系统页的子页、节点页的某个群组、导入）
  let sub = $state<string | null>(null);
  const screen = $derived.by(() => {
    const p = app.pub;
    if (!app.loaded || !p) return 'loading';
    if (!p.initialized) return 'wizard';
    if (p.state === 'locked') return 'unlock';
    if (!app.authed && !app.needLogin) return 'login';
    if (app.wizard !== null || (app.view && !app.view.configured)) return 'wizard';
    return 'main';
  });

  function goto(tab: Tab, to?: string) {
    sub = to ?? null;
    app.tab = tab;
    if (typeof window !== 'undefined') window.scrollTo(0, 0);
  }
</script>

{#if app.offline}
  <div class="banner" role="status" data-test="offline"><span class="spin"></span>{t('app.reconnecting')}</div>
{/if}

{#if screen === 'loading'}
  <div class="solo-page"><div class="brand">{t('app.title')}</div><p class="mut"><span class="spin"></span> {t('app.loading')}</p></div>
{:else if screen === 'wizard'}
  <Wizard />
{:else if screen === 'unlock'}
  <Auth mode="unlock" />
{:else if screen === 'login'}
  <Auth mode="login" />
{:else}
  <div class="scr" data-screen={app.tab}>
    {#if app.tab === 'overview'}
      <Overview {goto} />
    {:else if app.tab === 'lines'}
      {#key sub}<Lines {sub} />{/key}
    {:else if app.tab === 'nodes'}
      {#key sub}<Nodes {sub} />{/key}
    {:else}
      {#key sub}<System {sub} />{/key}
    {/if}
  </div>
  <TabBar onpick={() => (sub = null)} />
{/if}

{#if app.needLogin && (screen === 'main' || screen === 'wizard')}
  <Auth mode="login" overlay />
{/if}
