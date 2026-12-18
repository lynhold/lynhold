<script lang="ts">
  // "注意"和"风险"两级提示（§12.1：只提示、不限制，配置检查的提示用），普通的说明，
  // 和操作没成功时的说明（fail：不加"风险"两个字，那不是风险提示）
  import Icon from './Icon.svelte';
  import { t } from '../lib/i18n.svelte';
  import type { Snippet } from 'svelte';

  let { level = 'info', children }: { level?: 'notice' | 'warning' | 'error' | 'info' | 'ok' | 'fail'; children: Snippet } =
    $props();
  const cls = $derived(level === 'ok' ? 'okh' : level);
  // 级别字样后面的间隔号两边带空格：写成表达式，Svelte 会去掉标签里开头、结尾的空白
  const SEP = ' · ';
</script>

<div class="hint {cls}" role={level === 'warning' || level === 'error' || level === 'fail' ? 'alert' : undefined}>
  <Icon name={level === 'info' ? 'info' : level === 'ok' ? 'check' : level === 'fail' ? 'alert' : 'warn'} />
  <div class="grow">
    {#if level === 'notice'}<span class="lvl">{t('hint.notice')}</span><span class="sep" aria-hidden="true">{SEP}</span>{/if}
    {#if level === 'warning' || level === 'error'}<span class="lvl">{t('hint.risk')}</span><span class="sep" aria-hidden="true">{SEP}</span>{/if}
    {@render children()}
  </div>
</div>
