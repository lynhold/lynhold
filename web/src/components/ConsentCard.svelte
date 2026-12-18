<script lang="ts">
  // 首次配置时引导解析的同意卡片（D76）：写明要在隧道外联系谁、做什么，用户同意了才做这一次。
  // 导入框、OpenConnect 表单共用
  import { t } from '../lib/i18n.svelte';
  import type { BootstrapPlan } from '../lib/types';

  let { plan, busy = false, onyes, onno }: { plan: BootstrapPlan; busy?: boolean; onyes: () => void; onno: () => void } =
    $props();
</script>

<section class="card" data-test="consent">
  <h3>{plan.fetch ? t('import.consent_title_sub') : plan.names.length ? t('import.consent_title_node') : t('import.consent_title_ech')}</h3>
  <p class="sm">{t('import.consent_intro')}</p>
  <ol class="list sm">
    {#if plan.names.length}<li>{t('import.consent_resolve', { names: plan.names.join(t('ref.sep')) })}
      {#if plan.doh.length}
        <span class="mut">{t('import.consent_doh', { servers: plan.doh.join(t('ref.sep')) })}</span>
        {#if plan.plain_dns.length}<span class="mut">{t('import.consent_plain', { servers: plan.plain_dns.join(t('ref.sep')) })}</span>{/if}
      {:else if plan.ipv6_only && plan.plain_dns.length}
        <span class="mut" data-test="consent-plain-only">{t('import.consent_plain_only', { servers: plan.plain_dns.join(t('ref.sep')) })}</span>
      {/if}
    </li>{/if}
    {#if plan.ech_names?.length}<li data-test="consent-ech">{t('import.consent_ech', { names: plan.ech_names.join(t('ref.sep')) })}</li>{/if}
    {#if plan.fetch}<li>{t('import.consent_fetch', { host: plan.fetch.host })}</li>
      <li>{t('import.consent_sub_hosts')}</li>{/if}
  </ol>
  <p class="sm strong">{t('import.consent_once')}</p>
  <div class="btns">
    <button class="btn" type="button" onclick={onno} data-test="consent-no">{t('import.consent_no')}</button>
    <button class="btn pri" type="button" disabled={busy} onclick={onyes} data-test="consent-yes">{t('import.consent_yes')}</button>
  </div>
  {#if busy}<p class="mut sm"><span class="spin"></span> {t('import.working')}</p>{/if}
</section>
