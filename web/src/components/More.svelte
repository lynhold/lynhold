<script lang="ts" module>
  // 同一时间只开一个菜单：打开一个时关掉别的
  let closeOpen: (() => void) | null = null;
</script>

<script lang="ts">
  // "更多操作"（D100）：次要和危险的操作收在这里。44 的按钮，菜单是浮层；Esc、点菜单以外的地方、选了一项以后都关上，
  // 关上时焦点回到按钮。菜单项是普通的 <button>（role=menuitem），各自带原来的 data-test，测试先点 more-* 再点它
  import { onDestroy, type Snippet } from 'svelte';
  import Icon from './Icon.svelte';
  import { t } from '../lib/i18n.svelte';

  let {
    id,
    label = undefined,
    bare = false,
    children,
  }: { id: string; label?: string; bare?: boolean; children: Snippet } = $props();
  let open = $state(false);
  let root: HTMLDivElement | undefined = $state();
  let btn: HTMLButtonElement | undefined = $state();
  let menu: HTMLDivElement | undefined = $state();

  function close(focus = false) {
    if (!open) return;
    open = false;
    if (closeOpen === closeSelf) closeOpen = null;
    if (focus) btn?.focus();
  }
  const closeSelf = () => close();

  function toggle() {
    if (open) return close();
    closeOpen?.();
    open = true;
    closeOpen = closeSelf;
    queueMicrotask(() => menu?.querySelector<HTMLButtonElement>('button:not([disabled])')?.focus());
  }

  function onDoc(e: MouseEvent) {
    if (open && root && !root.contains(e.target as Node)) close();
  }

  function onKey(e: KeyboardEvent) {
    if (!open) return;
    if (e.key === 'Escape') {
      e.preventDefault();
      close(true);
      return;
    }
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      const items = [...(menu?.querySelectorAll<HTMLButtonElement>('button:not([disabled])') ?? [])];
      if (!items.length) return;
      e.preventDefault();
      const i = items.indexOf(document.activeElement as HTMLButtonElement);
      const j = e.key === 'ArrowDown' ? (i + 1) % items.length : (i - 1 + items.length) % items.length;
      items[j].focus();
    }
  }

  // 选了一项以后关上（菜单项自己的 onclick 先执行）
  function onMenuClick(e: MouseEvent) {
    if ((e.target as HTMLElement).closest('button')) close();
  }

  onDestroy(() => {
    if (closeOpen === closeSelf) closeOpen = null;
  });
</script>

<svelte:document onclick={onDoc} onkeydown={onKey} />

<div class="more" bind:this={root}>
  <button class="mbtn" class:bare type="button" bind:this={btn} aria-label={label ?? t('common.more')} aria-haspopup="menu"
    aria-expanded={open} onclick={toggle} data-test={'more-' + id}>
    <Icon name="more" />
  </button>
  {#if open}
    <!-- svelte-ignore a11y_click_events_have_key_events -->
    <div class="menu" role="menu" tabindex="-1" aria-label={label ?? t('common.more')} bind:this={menu} onclick={onMenuClick}>
      {@render children()}
    </div>
  {/if}
</div>
