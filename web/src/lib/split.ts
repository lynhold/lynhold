// 分流规则（D99，DESIGN.md §8.6）：编辑框里的文字和 privd 的规则之间的转换。
// 域名一行一个：`example.com`（也可以写 `*.example.com`、`.example.com`）匹配这个域名和它下面的所有域名；
// `full:www.example.com` 只匹配这一个域名；`keyword:video` 匹配含有这段文字的域名。国际化域名在这里转成 xn-- 的形式
// （浏览器自己的 URL 解析），privd 只收小写的 ASCII。IP 段一行一个：`203.0.113.0/24`，单个地址也可以
import type { SplitRule } from './types';

export interface SplitNames {
  domains: string[];
  suffixes: string[];
  keywords: string[];
}

const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

/** 主机名转成小写的 ASCII（国际化域名转成 xn--）；不是合格的域名时返回 null */
export function asciiHost(s: string): string | null {
  const v = s.trim().replace(/\.$/, '');
  if (!v || /[\s/:@?#\\[\]%]/.test(v)) return null;
  let host: string;
  try {
    host = new URL('http://' + v + '/').hostname;
  } catch {
    return null;
  }
  if (host.length > 253 || !host.split('.').every((l) => LABEL.test(l))) return null;
  // IP 地址写在 IP 段里
  if (host.split('.').every((l) => /^\d+$/.test(l))) return null;
  return host;
}

function uniq(v: string[]): string[] {
  return [...new Set(v)];
}

/** 域名框的文字 → 三类条目；看不懂的行的行号（从 1 开始，空行不算错） */
export function parseNames(text: string): { names: SplitNames; bad: number[] } {
  const names: SplitNames = { domains: [], suffixes: [], keywords: [] };
  const bad: number[] = [];
  text.split('\n').forEach((raw, i) => {
    const line = raw.trim();
    if (!line) return;
    const lower = line.toLowerCase();
    if (lower.startsWith('keyword:')) {
      const k = lower.slice(8).trim();
      if (/^[a-z0-9.-]{1,63}$/.test(k)) names.keywords.push(k);
      else bad.push(i + 1);
      return;
    }
    const full = lower.startsWith('full:');
    let d = full ? line.slice(5) : line;
    if (!full) d = d.replace(/^\*\./, '').replace(/^\./, '');
    const host = asciiHost(d);
    if (!host) bad.push(i + 1);
    else (full ? names.domains : names.suffixes).push(host);
  });
  return { names: { domains: uniq(names.domains), suffixes: uniq(names.suffixes), keywords: uniq(names.keywords) }, bad };
}

const V4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

/** IP 段框的文字 → IP 段（主机位、规范写法由 privd 整理）；看不懂的行的行号 */
export function parseCidrs(text: string): { cidrs: string[]; bad: number[] } {
  const cidrs: string[] = [];
  const bad: number[] = [];
  text.split('\n').forEach((raw, i) => {
    const line = raw.trim();
    if (!line) return;
    const [addr, len, more] = line.split('/');
    const v4 = V4.test(addr);
    const v6 = !v4 && addr.includes(':') && /^[0-9a-fA-F:.]+$/.test(addr);
    const max = v4 ? 32 : 128;
    const lenOk = len === undefined || (/^\d{1,3}$/.test(len) && Number(len) <= max);
    if ((v4 || v6) && lenOk && more === undefined) cidrs.push(line.toLowerCase());
    else bad.push(i + 1);
  });
  return { cidrs: uniq(cidrs), bad };
}

/** 规则 → 域名框的文字（parseNames 的反方向） */
export function namesText(r: Pick<SplitRule, 'domains' | 'suffixes' | 'keywords'>): string {
  return [...r.suffixes, ...r.domains.map((d) => 'full:' + d), ...r.keywords.map((k) => 'keyword:' + k)].join('\n');
}

/** 视图里的规则（空的条目类别没有发过来）补齐成完整的样子 */
export function rulesOf(raw: Partial<SplitRule>[] | undefined): SplitRule[] {
  return (raw ?? []).map((r) => ({
    id: r.id ?? '',
    name: r.name ?? '',
    chain: r.chain ?? '',
    domains: r.domains ?? [],
    suffixes: r.suffixes ?? [],
    keywords: r.keywords ?? [],
    cidrs: r.cidrs ?? [],
  }));
}

/** 规则的条目数 */
export function entryCount(r: SplitRule): number {
  return r.domains.length + r.suffixes.length + r.keywords.length + r.cidrs.length;
}
