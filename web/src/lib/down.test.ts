// 断网保护中的下一步（down.ts）：原因在哪一侧；什么时候给"更新订阅"
import { describe, expect, it } from 'vitest';
import { failedHop, failSide, updatableSubs } from './down';
import type { ChainView, GroupView, SubscriptionView, View } from './types';

const sub: SubscriptionView = {
  id: 'sub-1', name: 'sub', host: 'sub.example.com', updated: 1, userinfo: null, auto_update: true, check: null,
};
const group = (id: string, subscription: SubscriptionView | null = null): GroupView =>
  ({ id, name: id, policy: 'latency', pinned: null, in_use: null, nodes: [], subscription, exit_countries: [] });
const chain = (id: string, ...hops: string[]): ChainView =>
  ({ id, name: id, hops: hops.map((g) => ({ group: g, group_name: g, selected: null })), issues: [] });

/** 当前线路 sub-1-c（订阅的群组 sub-1 做第一跳，g-exit 做第二跳）；还有一条线路 c2 */
function view(mode: View['mode'], active: string, system: string | null): View {
  return {
    configured: true, mode, active_chain: active, system_chain: system,
    chains: [chain('sub-1-c', 'sub-1', 'g-exit'), chain('c2', 'g-entry', 'g-exit')],
    groups: [group('sub-1', sub), group('g-entry'), group('g-exit')],
  } as unknown as View;
}

describe('断网保护的原因在哪一侧', () => {
  it('隧道程序、防火墙的码是设备这一侧（带细节的只看冒号前面）', () => {
    for (const r of ['engine_stopped', 'engine_exited: exit status: 1', 'engine_start_failed: spawn', 'clash_api_unreachable',
      'clash_api_error: 500', 'selector_mismatch', 'guard_missing', 'routing_missing_rule', 'sets_failed'])
      expect(failSide(r), r).toBe('device');
  });

  it('线路断了、固定节点断了、回退、没有原因、不认识的码按线路处理', () => {
    for (const r of ['line_down', 'pinned_line_down', 'rolled_back', 'health_check_failed', '', null, undefined, 'zz_new'])
      expect(failSide(r), String(r)).toBe('line');
  });
});

describe('断网保护中的"更新订阅"', () => {
  it('全局模式：系统线路就是断了的当前线路，不给（以前视图里的系统线路是首次配置的那条，就给了）', () => {
    const v = view('global', 'sub-1-c', 'sub-1-c');
    expect(updatableSubs(v, v.chains[0], 'line_down')).toEqual([]);
  });

  it('系统线路是另一条（按网段模式）：给当前线路上属于订阅的群组', () => {
    const v = view('per-segment', 'sub-1-c', 'c2');
    expect(updatableSubs(v, v.chains[0], 'line_down').map((g) => g.id)).toEqual(['sub-1']);
    // 当前线路上没有订阅的群组：没有可更新的
    expect(updatableSubs(v, v.chains[1], 'line_down')).toEqual([]);
    // 同一订阅群组出现在多跳中时按 id 去重（避免 Svelte keyed each 崩溃）
    expect(updatableSubs(v, chain('dup', 'sub-1', 'sub-1'), 'line_down').map((g) => g.id)).toEqual(['sub-1']);
  });

  it('原因在设备这一侧、或者不知道系统线路：不给', () => {
    const v = view('per-segment', 'sub-1-c', 'c2');
    expect(updatableSubs(v, v.chains[0], 'engine_exited: exit status: 1')).toEqual([]);
    expect(updatableSubs(view('global', 'sub-1-c', null), v.chains[0], 'line_down')).toEqual([]);
    expect(updatableSubs(null, v.chains[0], 'line_down')).toEqual([]);
    expect(updatableSubs(v, null, 'line_down')).toEqual([]);
  });
});

describe('断网保护中断在哪一跳', () => {
  const node = (id: string, alive: boolean | null) => ({ id, name: id, alive, latency_ms: null }) as unknown as GroupView['nodes'][number];
  const g = (id: string, ...nodes: GroupView['nodes']) => ({ ...group(id), nodes });
  const c = (...sel: [string, string | null][]) =>
    ({ id: 'c', name: 'c', issues: [], hops: sel.map(([grp, n]) => ({ group: grp, group_name: grp, selected: n ? { id: n, name: n } : null })) }) as unknown as ChainView;
  const v = (...groups: GroupView[]) => ({ groups }) as unknown as View;

  it('第一个选中的节点检测为失败的跳', () => {
    const view = v(g('a', node('a1', true)), g('b', node('b1', false), node('b2', true)), g('x', node('x1', false)));
    expect(failedHop(view, c(['a', 'a1'], ['b', 'b1'], ['x', 'x1']))).toBe(1);
    expect(failedHop(view, c(['b', 'b1'], ['a', 'a1']))).toBe(0);
  });

  it('选中的节点还没检测、没有选中的、群组里别的节点失败：不标', () => {
    const view = v(g('a', node('a1', null), node('a2', false)), g('b', node('b1', true)));
    expect(failedHop(view, c(['a', 'a1'], ['b', 'b1']))).toBeNull();
    expect(failedHop(view, c(['a', null], ['b', 'b1']))).toBeNull();
    expect(failedHop(null, c(['a', 'a1']))).toBeNull();
    expect(failedHop(view, null)).toBeNull();
  });
});
