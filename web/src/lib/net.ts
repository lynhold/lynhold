import type { TunBytes } from './types';

/** 255.255.255.0 → 24；不是合法的子网掩码返回 null */
export function prefixOf(m: string): number | null {
  const parts = m.trim().split('.');
  if (parts.length !== 4 || parts.some((p) => !/^\d{1,3}$/.test(p) || Number(p) > 255)) return null;
  const bits = parts.map((p) => Number(p).toString(2).padStart(8, '0')).join('');
  if (!/^1*0*$/.test(bits)) return null;
  const zero = bits.indexOf('0');
  return zero === -1 ? 32 : zero;
}

/** 24 → 255.255.255.0；超出 0–32 返回 null */
export function maskOf(prefix: number): string | null {
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
  const bits = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return [(bits >>> 24) & 255, (bits >>> 16) & 255, (bits >>> 8) & 255, bits & 255].join('.');
}

/** 毫秒数显示成延迟；0 是不到 1 毫秒 */
export function latency(ms: number | null): string {
  if (ms === null) return '';
  return ms === 0 ? '<1 ms' : `${ms} ms`;
}

/** 每秒的字节数显示成速率（比特每秒，和运营商、测速网站的说法一样） */
export function rate(bytesPerSec: number): string {
  const bps = Math.max(0, bytesPerSec) * 8;
  if (bps < 1000) return `${Math.round(bps)} bps`;
  const units = ['Kbps', 'Mbps', 'Gbps'];
  let v = bps / 1000;
  let i = 0;
  while (v >= 999.5 && i < units.length - 1) {
    v /= 1000;
    i++;
  }
  return `${v < 9.95 ? v.toFixed(1) : Math.round(v)} ${units[i]}`;
}


/**
 * 相邻两次取数之间的速率（字节每秒）。计数变小（引擎重启以后从 0 开始）、时间没有往前走（privd 重启）、
 * 两次隔得太久（超过 maxGapMs，页面在后台时浏览器会放慢询问）时是 null，这一次不显示
 */
export function throughput(
  prev: TunBytes | null | undefined,
  cur: TunBytes | null | undefined,
  maxGapMs = 15000,
): { down: number; up: number } | null {
  if (!prev || !cur) return null;
  const dt = cur.at_ms - prev.at_ms;
  if (dt <= 0 || dt > maxGapMs || cur.down < prev.down || cur.up < prev.up) return null;
  return { down: ((cur.down - prev.down) * 1000) / dt, up: ((cur.up - prev.up) * 1000) / dt };
}
