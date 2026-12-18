// 断网保护中的下一步（§12.1、J2）：只给这时候真能做成的事。总览（Overview.svelte）用，down.test.ts 测
import type { ChainView, GroupView, View } from './types';

/** 原因在设备这一侧的码：隧道程序（退出、启动失败、停了、Clash API 无响应或应答无效、选择器改不过来）、
 *  防火墙和路由（开机时规则还没装好）。切换线路解决不了它们，设备自己重试或者要重启 */
const DEVICE = /^(engine_|clash_api_|guard_|routing_)|^(selector_mismatch|sets_failed)$/;

/** 断网保护的原因在哪一侧：设备（隧道程序、防火墙），还是线路（线路连接失败、固定节点失败、事务回退、原因为空、
 *  不认识的码：切换到可用线路即可恢复）。只看冒号前面的码 */
export function failSide(reason: string | null | undefined): 'device' | 'line' {
  const code = (reason ?? '').split(':')[0].trim();
  return DEVICE.test(code) ? 'device' : 'line';
}

/** 断网保护中可以更新的订阅：当前线路上属于订阅的群组。订阅经系统线路拉取（§11.5）：系统线路就是断了的这条
 *  （全局模式下系统线路就是当前线路，所以总是这样）、或者原因在设备一侧时拉不下来，一个都不给 */
export function updatableSubs(view: View | null, chain: ChainView | null, reason: string | null | undefined): GroupView[] {
  if (!view?.system_chain || !chain || view.system_chain === chain.id || failSide(reason) === 'device') return [];
  const seen = new Set<string>();
  const out: GroupView[] = [];
  for (const h of chain.hops) {
    const g = view.groups.find((x) => x.id === h.group);
    if (g?.subscription && !seen.has(g.id)) {
      seen.add(g.id);
      out.push(g);
    }
  }
  return out;
}

/** 断网保护中当前线路断在哪一跳（D100，总览标出来）：第一个"选中的节点检测为连接失败"的跳的序号；
 *  都没有检测为失败（还没检测、或者断在别处）时为 null，总览就不标具体哪一跳 */
export function failedHop(view: View | null, chain: ChainView | null): number | null {
  if (!view || !chain) return null;
  for (const [i, h] of chain.hops.entries()) {
    const g = view.groups.find((x) => x.id === h.group);
    const n = g?.nodes.find((x) => x.id === h.selected?.id);
    if (n?.alive === false) return i;
  }
  return null;
}
