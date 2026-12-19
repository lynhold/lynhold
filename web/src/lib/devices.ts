// 设备页（D131）的小工具：排序、按相邻两次取数算每台设备的速率
import { throughput } from './net';
import type { OnlineDevice, View } from './types';

export interface DevSample {
  up: number;
  down: number;
  at_ms: number;
}

/**
 * 每台设备的速率（字节每秒）：和上一次取到的计数比。上一次没有它、计数变小（5 分钟没发数据，计数从 0 重新开始）、
 * 隔得太久时这一次没有它的速率。返回这一次的速率和下一次要比的计数
 */
export function deviceRates(
  prev: Map<string, DevSample>,
  cur: OnlineDevice[],
  atMs: number,
): { rates: Map<string, { up: number; down: number }>; next: Map<string, DevSample> } {
  const rates = new Map<string, { up: number; down: number }>();
  const next = new Map<string, DevSample>();
  for (const d of cur) {
    const now = { up: d.up, down: d.down, at_ms: atMs };
    const r = throughput(prev.get(d.mac), now);
    if (r) rates.set(d.mac, r);
    next.set(d.mac, now);
  }
  return { rates, next };
}

/** 这台设备排最前，然后是起了名字的（按名字），最后是没起名字的（按 MAC） */
export function sortDevices<T extends { mac: string; name?: string; this?: boolean }>(list: T[]): T[] {
  return [...list].sort((a, b) => {
    if (!!a.this !== !!b.this) return a.this ? -1 : 1;
    if (!!a.name !== !!b.name) return a.name ? -1 : 1;
    if (a.name && b.name && a.name !== b.name) return a.name.localeCompare(b.name);
    return a.mac.localeCompare(b.mac);
  });
}

/** 一条线路的出口 IP（最后一跳现在选中的节点最近一次测到的，D127）；没测过是 null。指定了线路的设备自检时和它比（D148） */
export function lineExit(view: View | null, chain: string): string | null {
  const last = view?.chains.find((c) => c.id === chain)?.hops.slice(-1)[0];
  const nodes = view?.groups.find((g) => g.id === last?.group)?.nodes;
  return nodes?.find((n) => n.id === last?.selected?.id)?.exit_ip ?? null;
}

/** 连接失败的线路（status.split_down）里，分流规则用着的、指定给设备的（D99、D148）：一条线路可能两边都有 */
export function downLines(view: View | null, down: string[]): { split: string[]; devices: string[] } {
  const name = (id: string) => view?.chains.find((c) => c.id === id)?.name ?? id;
  const devices = down.filter((id) => view?.chains.find((c) => c.id === id)?.devices);
  // 两边都认不出来的（视图还没更新）按分流规则说，和以前一样
  const split = down.filter((id) => view?.split_rules?.some((r) => r.chain === id) || !devices.includes(id));
  return { split: split.map(name), devices: devices.map(name) };
}
