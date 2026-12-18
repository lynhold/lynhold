import { describe, expect, it } from 'vitest';
import { latency, maskOf, prefixOf, rate, throughput } from './net';

describe('net', () => {
  it('converts masks and prefixes', () => {
    expect(prefixOf('255.255.255.0')).toBe(24);
    expect(prefixOf('255.0.255.0')).toBeNull();
    expect(maskOf(20)).toBe('255.255.240.0');
    expect(maskOf(33)).toBeNull();
  });

  it('shows latency', () => {
    expect(latency(null)).toBe('');
    expect(latency(0)).toBe('<1 ms');
    expect(latency(142)).toBe('142 ms');
  });

  it('shows rates in bits per second', () => {
    expect(rate(0)).toBe('0 bps');
    expect(rate(100)).toBe('800 bps');
    expect(rate(125)).toBe('1.0 Kbps');
    expect(rate(1250)).toBe('10 Kbps');
    expect(rate(5_250_000)).toBe('42 Mbps');
    expect(rate(750_000)).toBe('6.0 Mbps');
    expect(rate(124_900)).toBe('999 Kbps');
    expect(rate(124_990)).toBe('1.0 Mbps');
    expect(rate(250_000_000)).toBe('2.0 Gbps');
    expect(rate(-5)).toBe('0 bps');
  });

  it('computes throughput between two samples', () => {
    const a = { down: 1000, up: 500, at_ms: 10_000 };
    expect(throughput(a, { down: 9000, up: 900, at_ms: 14_000 })).toEqual({ down: 2000, up: 100 });
    // 第一次、没有数
    expect(throughput(null, a)).toBeNull();
    expect(throughput(a, undefined)).toBeNull();
    // 计数变小（引擎重启）、时间没往前走（privd 重启）、隔得太久
    expect(throughput(a, { down: 10, up: 900, at_ms: 14_000 })).toBeNull();
    expect(throughput(a, { down: 9000, up: 10, at_ms: 14_000 })).toBeNull();
    expect(throughput(a, { down: 9000, up: 900, at_ms: 10_000 })).toBeNull();
    expect(throughput(a, { down: 9000, up: 900, at_ms: 3_000 })).toBeNull();
    expect(throughput(a, { down: 9000, up: 900, at_ms: 26_000 })).toBeNull();
    expect(throughput(a, { down: 9000, up: 900, at_ms: 26_000 }, 20_000)).toEqual({ down: 500, up: 25 });
  });
});
