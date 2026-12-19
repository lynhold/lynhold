// 把 privd 的回复变成给人看的话：错误码翻译成一句话，refs（谁在用它）换成名字
import { codeText, t } from './i18n.svelte';
import type { Ref, Reply, View } from './types';

export function refText(ref: Ref, view: View | null): string {
  const chain = view?.chains.find((c) => c.id === ref.id)?.name;
  const group = view?.groups.find((g) => g.id === ref.id)?.name;
  switch (ref.kind) {
    case 'chain':
      return t('ref.chain', { name: chain ?? ref.id });
    case 'group':
      return t('ref.group', { name: group ?? ref.id });
    case 'active':
      return t('ref.active');
    case 'system':
      return t('ref.system');
    case 'segment':
      return t('ref.segment');
    case 'split':
      return t('ref.split', { name: view?.split_rules?.find((r) => r.id === ref.id)?.name ?? ref.id });
    // 设备（D148）：privd 直接给名字，没起名的给 MAC
    case 'device':
      return t('ref.device', { name: ref.id });
    default:
      return ref.id;
  }
}

/** 失败的回复：一句话说发生了什么、怎么办；有 refs 时接着说谁在用它 */
export function explain(r: Reply, view: View | null = null): string {
  let s = codeText(r.error ?? 'unavailable');
  if (r.refs?.length) {
    s += ' ' + t('ref.used_by', { list: r.refs.map((x) => refText(x, view)).join(t('ref.sep')) });
  }
  return s;
}
