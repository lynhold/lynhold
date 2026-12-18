<script lang="ts">
  // 选语言：马上换（§12.1）。语言的名字用它自己的写法，不翻译
  import Icon from './Icon.svelte';
  import { LANGS, t } from '../lib/i18n.svelte';
  import type { Lang } from '../lib/types';

  let { value, onpick, plain = false }: { value: Lang; onpick: (l: Lang) => void; plain?: boolean } = $props();
  const names: Record<Lang, string> = { zh: '简体中文', en: 'English' };
</script>

{#snippet seg()}
  <div class="seg" role="group" aria-label={t('lang.label')}>
    {#each LANGS as l (l)}
      <button type="button" class:on={value === l} aria-pressed={value === l} lang={l} data-lang={l}
        onclick={() => onpick(l)}>{#if value === l}<Icon name="check" cls="ic sm" />{/if}{names[l]}</button>
    {/each}
  </div>
{/snippet}
<!-- plain：只有分段控件（系统页的"界面语言"一节自己有标题）；否则标签和控件一行（向导、登录页） -->
{#if plain}{@render seg()}{:else}
  <div class="row"><span class="mut sm">{t('lang.label')}</span>{@render seg()}</div>
{/if}
