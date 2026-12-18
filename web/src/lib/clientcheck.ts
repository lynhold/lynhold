// 浏览器端的客户端自检（I2，D132，DESIGN.md §11.6"客户端自检的做法"）：WebRTC 收集候选，和路由器测到的出口 IP 比对。
// 比对只在浏览器里做：看到的地址不发给路由器，也不保存。只有正面证据才算通过：
// - STUN 反射回来的地址（srflx、prflx）都等于出口 IP：通过；
// - 没有反射地址（线路断开、不转发 UDP、STUN 没有回应）：无法确认，不算通过；
// - 反射地址和出口 IP 不一样：两个都写出来，不直接说泄漏（出口 IP 可能是一会儿以前测的、最低延迟群组换了节点、
//   出口有多个地址），请用户再检测一次；
// - 候选里出现这台设备自己的公网地址（不是内网、ULA、链路本地、mDNS 的名字）：未通过。
// IPv6 只按候选里的 IPv6 地址说；没有 IPv6 地址时不声称 IPv6 从出口出去。DNS 在浏览器里查不了（D47），页面上写明。

/** Cloudflare 的 STUN 服务器（D47：没有自己的 STUN 时用它；经隧道访问，它只看到出口） */
export const STUN_URL = 'stun:stun.cloudflare.com:3478';
/** 收集候选最多等多久 */
export const GATHER_MS = 8000;

export type WebrtcState = 'pass' | 'differs' | 'exposed' | 'no_reply' | 'no_exit' | 'unsupported';
export type V6State = 'pass' | 'differs' | 'none' | 'unknown';

export interface ClientCheck {
  webrtc: WebrtcState;
  /** 网站经 WebRTC 看到的地址（STUN 反射回来的），去重 */
  seen: string[];
  /** 反射地址里和出口 IP 不一样的 */
  other: string[];
  /** 候选里这台设备自己的公网地址（不是出口） */
  exposed: string[];
  ipv6: V6State;
  /** 上面两组里的 IPv6 地址 */
  seen6: string[];
}

interface Candidate {
  type: string;
  address: string;
}

/** 读一行候选（`candidate:…`，前面可以有 `a=`）：地址和类型。认不出来是 null */
export function parseCandidate(line: string): Candidate | null {
  const s = line.trim().replace(/^a=/, '');
  if (!s.startsWith('candidate:')) return null;
  const f = s.split(/\s+/);
  const i = f.indexOf('typ');
  if (f.length < 8 || i !== 6 || !f[4]) return null;
  return { type: f[7], address: f[4].toLowerCase() };
}

function v4(a: string): number[] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(a);
  if (!m) return null;
  const o = m.slice(1).map(Number);
  return o.every((x) => x <= 255) ? o : null;
}

/** IPv6 展开成 8 段（数字）。不是 IPv6 是 null；末尾是 IPv4 的写法也认 */
function v6(a: string): number[] | null {
  let s = a.toLowerCase().replace(/^\[|\]$/g, '');
  const pct = s.indexOf('%');
  if (pct >= 0) s = s.slice(0, pct);
  if (!s.includes(':')) return null;
  const tail = /(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(s);
  if (tail) {
    const o = v4(tail[1]);
    if (!o) return null;
    s = s.slice(0, -tail[1].length) + ((o[0] << 8) | o[1]).toString(16) + ':' + ((o[2] << 8) | o[3]).toString(16);
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const part = (x: string) => (x ? x.split(':') : []);
  const head = part(halves[0]);
  const rest = halves.length === 2 ? part(halves[1]) : [];
  const fill = halves.length === 2 ? 8 - head.length - rest.length : 0;
  if (fill < 0 || (halves.length === 1 && head.length !== 8) || (halves.length === 2 && fill < 1)) return null;
  const all = [...head, ...Array(fill).fill('0'), ...rest];
  if (all.length !== 8 || !all.every((x) => /^[0-9a-f]{1,4}$/.test(x))) return null;
  return all.map((x) => parseInt(x, 16));
}

export function isV6(a: string): boolean {
  return v6(a) !== null;
}

/** 同一个地址（IPv6 的不同写法算同一个） */
export function sameAddr(a: string, b: string): boolean {
  const x = v6(a);
  const y = v6(b);
  if (x && y) return x.every((n, i) => n === y[i]);
  return a.trim().toLowerCase() === b.trim().toLowerCase();
}

function publicV4(o: number[]): boolean {
  const [a, b] = o;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false; // 运营商级 NAT 的共享段
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 198 && (b === 18 || b === 19)) return false; // FakeIP 用的段
  return true;
}

/** 别人能从外面连到的地址：mDNS 的名字、内网、ULA、链路本地、回环、组播都不算 */
export function isPublic(a: string): boolean {
  if (a.endsWith('.local')) return false;
  const o = v4(a);
  if (o) return publicV4(o);
  const h = v6(a);
  if (!h) return false;
  if (h.slice(0, 5).every((x) => x === 0) && h[5] === 0xffff) return publicV4([h[6] >> 8, h[6] & 255, h[7] >> 8, h[7] & 255]);
  if (h.slice(0, 6).every((x) => x === 0)) return false; // ::、::1、旧的 IPv4 兼容写法
  if ((h[0] & 0xfe00) === 0xfc00) return false; // ULA
  if ((h[0] & 0xffc0) === 0xfe80) return false; // 链路本地
  if ((h[0] & 0xff00) === 0xff00) return false; // 组播
  return true;
}

function uniq(xs: string[]): string[] {
  const out: string[] = [];
  for (const x of xs) if (!out.some((y) => sameAddr(x, y))) out.push(x);
  return out;
}

/** 判定。supported 为 false：浏览器没有 WebRTC */
export function judge(lines: string[], exitIp: string | null, supported = true): ClientCheck {
  const cands = lines.map(parseCandidate).filter((c): c is Candidate => c !== null);
  const seen = supported ? uniq(cands.filter((c) => c.type === 'srflx' || c.type === 'prflx').map((c) => c.address)) : [];
  const exposed = supported
    ? uniq(cands.filter((c) => c.type === 'host' && isPublic(c.address) && !(exitIp && sameAddr(c.address, exitIp))).map((c) => c.address))
    : [];
  const other = exitIp ? seen.filter((a) => !sameAddr(a, exitIp)) : [];
  let webrtc: WebrtcState;
  if (!supported) webrtc = 'unsupported';
  else if (exposed.length) webrtc = 'exposed';
  else if (!seen.length) webrtc = 'no_reply';
  else if (!exitIp) webrtc = 'no_exit';
  else webrtc = other.length ? 'differs' : 'pass';
  const seen6 = uniq([...seen, ...exposed].filter(isV6));
  let ipv6: V6State;
  if (seen6.length) ipv6 = exitIp && seen6.every((a) => sameAddr(a, exitIp)) ? 'pass' : 'differs';
  else ipv6 = webrtc === 'unsupported' || webrtc === 'no_reply' ? 'unknown' : 'none';
  return { webrtc, seen, other, exposed, ipv6, seen6 };
}

/** 在浏览器里收集候选：数据通道（不要摄像头和麦克风），等收集完或者 ms 毫秒，然后关掉 */
export async function gather(urls: string[] = [STUN_URL], ms = GATHER_MS): Promise<{ supported: boolean; candidates: string[] }> {
  const PC = (globalThis as { RTCPeerConnection?: typeof RTCPeerConnection }).RTCPeerConnection;
  if (typeof PC !== 'function') return { supported: false, candidates: [] };
  const pc = new PC({ iceServers: [{ urls }] });
  const out: string[] = [];
  try {
    pc.createDataChannel('check');
    const done = new Promise<void>((resolve) => {
      const timer = setTimeout(resolve, ms);
      pc.onicecandidate = (e) => {
        if (e.candidate?.candidate) out.push(e.candidate.candidate);
        else if (!e.candidate) {
          clearTimeout(timer);
          resolve();
        }
      };
    });
    await pc.setLocalDescription(await pc.createOffer());
    await done;
    // 有的浏览器只把候选写进 SDP
    for (const ln of (pc.localDescription?.sdp ?? '').split(/\r?\n/)) if (ln.startsWith('a=candidate:')) out.push(ln.slice(2));
  } finally {
    pc.close();
  }
  return { supported: true, candidates: [...new Set(out)] };
}
