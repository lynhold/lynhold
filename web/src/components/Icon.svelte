<script lang="ts">
  // 内置的图标（照设计稿画的线条图标），没有任何外部资源
  let { name, cls = 'ic' }: { name: string; cls?: string } = $props();
</script>

<svg class={cls} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"
  stroke-linejoin="round" aria-hidden="true">
  {#if name === 'shield-ok'}
    <path d="M12 3l7 3v5c0 4.5-3 8.2-7 10-4-1.8-7-5.5-7-10V6l7-3z"></path><path d="M9 12l2 2 4-4"></path>
  {:else if name === 'shield-x'}
    <path d="M12 3l7 3v5c0 4.5-3 8.2-7 10-4-1.8-7-5.5-7-10V6l7-3z"></path><path d="M9.5 9.5l5 5M14.5 9.5l-5 5"></path>
  {:else if name === 'shield'}
    <path d="M12 3l7 3v5c0 4.5-3 8.2-7 10-4-1.8-7-5.5-7-10V6l7-3z"></path>
  {:else if name === 'lines'}
    <circle cx="6" cy="18" r="2"></circle><circle cx="18" cy="6" r="2"></circle><path d="M8 18h7a3 3 0 0 0 0-6H9a3 3 0 0 1 0-6h7"></path>
  {:else if name === 'nodes'}
    <rect x="4" y="4" width="16" height="6" rx="1.5"></rect><rect x="4" y="14" width="16" height="6" rx="1.5"></rect><path d="M8 7h.01M8 17h.01"></path>
  {:else if name === 'system'}
    <circle cx="12" cy="12" r="3"></circle><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"></path>
  {:else if name === 'power'}
    <path d="M12 3v8"></path><path d="M6.5 7a8 8 0 1 0 11 0"></path>
  {:else if name === 'check'}
    <path d="M5 12l4 4 10-10"></path>
  {:else if name === 'x'}
    <path d="M6 6l12 12M18 6L6 18"></path>
  {:else if name === 'warn'}
    <path d="M12 4l9 16H3l9-16z"></path><path d="M12 10v4M12 17h.01"></path>
  {:else if name === 'info'}
    <circle cx="12" cy="12" r="9"></circle><path d="M12 11v5M12 8h.01"></path>
  {:else if name === 'lock'}
    <rect x="5" y="11" width="14" height="9" rx="2"></rect><path d="M8 11V8a4 4 0 0 1 8 0v3"></path>
  {:else if name === 'plug'}
    <path d="M9 7V3M15 7V3M7 7h10v4a5 5 0 0 1-10 0V7zM12 16v5"></path>
  {:else if name === 'refresh'}
    <path d="M20 12a8 8 0 1 1-2.3-5.7"></path><path d="M20 4v5h-5"></path>
  {:else if name === 'wifi'}
    <path d="M2 9a15 15 0 0 1 20 0M5 12.5a10 10 0 0 1 14 0M8.5 16a5 5 0 0 1 7 0"></path><path d="M12 19.5h.01"></path>
  {:else if name === 'pin'}
    <path d="M12 21s-6-5.3-6-11a6 6 0 0 1 12 0c0 5.7-6 11-6 11z"></path><circle cx="12" cy="10" r="2"></circle>
  {:else if name === 'more'}
    <circle cx="5" cy="12" r="1.3" fill="currentColor"></circle><circle cx="12" cy="12" r="1.3" fill="currentColor"></circle><circle cx="19" cy="12" r="1.3" fill="currentColor"></circle>
  {:else if name === 'chev'}
    <path d="M9 6l6 6-6 6"></path>
  {:else if name === 'chev-left'}
    <path d="M15 6l-6 6 6 6"></path>
  {:else if name === 'chev-up'}
    <path d="M6 15l6-6 6 6"></path>
  {:else if name === 'chev-down'}
    <path d="M6 9l6 6 6-6"></path>
  {:else if name === 'switch'}
    <path d="M4 8h14l-3-3M20 16H6l3 3"></path>
  {:else if name === 'edit'}
    <path d="M4 20h4L19 9l-4-4L4 16v4z"></path><path d="M14 6l4 4"></path>
  {:else if name === 'trash'}
    <path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"></path>
  {:else if name === 'plus'}
    <path d="M12 5v14M5 12h14"></path>
  {:else if name === 'import'}
    <path d="M12 4v11M7 10l5 5 5-5"></path><path d="M5 20h14"></path>
  {:else if name === 'devices'}
    <rect x="2.5" y="5" width="13" height="9.5" rx="1.5"></rect><path d="M1.5 18h15"></path><rect x="17" y="8.5" width="5" height="11" rx="1.2"></rect>
  {:else if name === 'alert'}
    <circle cx="12" cy="12" r="9"></circle><path d="M12 7.5v5.5M12 16.5h.01"></path>
  {/if}
</svg>
