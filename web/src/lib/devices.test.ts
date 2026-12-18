import { describe, expect, it } from 'vitest';
import { deviceRates, sortDevices } from './devices';
import type { OnlineDevice } from './types';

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
});
