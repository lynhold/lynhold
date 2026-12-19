import { describe, expect, it } from 'vitest';
import { deviceRates, downLines, lineExit, sortDevices } from './devices';
import type { OnlineDevice, View } from './types';

const dev = (mac: string, up: number, down: number, extra: Partial<OnlineDevice> = {}): OnlineDevice => ({
  mac,
  link: 'wifi',
  up,
  down,
  ...extra,
});

describe('devices', () => {
  it('computes each device rate from two samples', () => {
    const first = deviceRates(new Map(), [dev('02:00:00:00:00:01', 1000, 4000)], 10_000);
    expect(first.rates.size).toBe(0);
    const second = deviceRates(first.next, [dev('02:00:00:00:00:01', 3000, 12000), dev('02:00:00:00:00:02', 5, 5)], 14_000);
    expect(second.rates.get('02:00:00:00:00:01')).toEqual({ up: 500, down: 2000 });
    expect(second.rates.has('02:00:00:00:00:02')).toBe(false);
    // 计数从 0 重新开始（元素过期了）：这一次没有速率
    const third = deviceRates(second.next, [dev('02:00:00:00:00:01', 10, 10)], 18_000);
    expect(third.rates.size).toBe(0);
    // 隔得太久
    const late = deviceRates(third.next, [dev('02:00:00:00:00:01', 20, 20)], 60_000);
    expect(late.rates.size).toBe(0);
  });

  it('puts this device first, then named ones, then the rest', () => {
    const list = [
      dev('02:00:00:00:00:03', 0, 0),
      dev('02:00:00:00:00:02', 0, 0, { name: 'tablet' }),
      dev('02:00:00:00:00:01', 0, 0),
      dev('02:00:00:00:00:04', 0, 0, { name: 'laptop' }),
      dev('02:00:00:00:00:05', 0, 0, { this: true }),
    ];
    expect(sortDevices(list).map((d) => d.mac.slice(-2))).toEqual(['05', '04', '02', '01', '03']);
  });

  const hop = (group: string, id: string | null) => ({ group, group_name: group, selected: id ? { id, name: id, protocol: 'trojan' } : null });
  const view = {
    active_chain: 'c1',
    chains: [
      { id: 'c1', name: 'Home', hops: [hop('g1', 'n1')], issues: [] },
      { id: 'c2', name: 'TV', hops: [hop('g1', 'n1'), hop('g2', 'n3')], issues: [], devices: 2 },
      { id: 'c3', name: 'Sites', hops: [hop('g2', null)], issues: [] },
      { id: 'c4', name: 'Both', hops: [hop('g1', 'n1')], issues: [], devices: 1 },
    ],
    groups: [
      { id: 'g1', nodes: [{ id: 'n1', exit_ip: '192.0.2.1' }] },
      { id: 'g2', nodes: [{ id: 'n2', exit_ip: '192.0.2.2' }, { id: 'n3', exit_ip: '192.0.2.3' }] },
    ],
    split_rules: [{ id: 'r1', chain: 'c3' }, { id: 'r2', chain: 'c4' }],
  } as unknown as View;

  it('takes a line\'s exit from the node its last hop uses', () => {
    expect(lineExit(view, 'c2')).toBe('192.0.2.3');
    // 这一跳还没有选中节点、没有这条线路、视图还没到：不猜
    expect([lineExit(view, 'c3'), lineExit(view, 'nope'), lineExit(null, 'c2')]).toEqual([null, null, null]);
  });

  it('tells lines used by devices from lines used by rules', () => {
    expect(downLines(view, ['c2'])).toEqual({ split: [], devices: ['TV'] });
    expect(downLines(view, ['c3', 'c4'])).toEqual({ split: ['Sites', 'Both'], devices: ['Both'] });
    expect(downLines(null, ['c9'])).toEqual({ split: ['c9'], devices: [] });
  });
});
