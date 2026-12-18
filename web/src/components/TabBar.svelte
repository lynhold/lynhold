<script lang="ts">
  import Icon from './Icon.svelte';
  import { app, type Tab } from '../lib/app.svelte';
  import { t } from '../lib/i18n.svelte';

  const tabs: { id: Tab; icon: string }[] = [
    { id: 'overview', icon: 'shield-ok' },
    { id: 'lines', icon: 'lines' },
    { id: 'nodes', icon: 'nodes' },
    { id: 'system', icon: 'system' },
  ];
  let { onpick }: { onpick?: (tab: Tab) => void } = $props();
</script>

<nav class="tb" aria-label={t('tab.label')}>
  {#each tabs as tab (tab.id)}
    <button type="button" class:on={app.tab === tab.id} aria-current={app.tab === tab.id ? 'page' : undefined}
      data-tab={tab.id} onclick={() => { app.tab = tab.id; onpick?.(tab.id); }}>
      <Icon name={tab.icon} />
      <span>{t('tab.' + tab.id)}</span>
    </button>
  {/each}
</nav>
