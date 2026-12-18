// 和 privweb 说话（DESIGN.md §12.4）：只有同源的 /api/，JSON 进出。会改东西的请求带上跨站检查要的头。
// 会话在 HttpOnly 的 Cookie 里，这里看不到也不碰；不往 URL 和浏览器存储里放任何东西。
import type { Reply } from './types';

/** 请求结束以后通知一下（app.svelte.ts 用来发现会话没了、连不上了，改设置成功以后收起上一次的"已回退"） */
let listener: ((route: string, r: Reply, method: 'GET' | 'POST') => void) | null = null;

export function onReply(f: (route: string, r: Reply, method: 'GET' | 'POST') => void): void {
  listener = f;
}

async function send(method: 'GET' | 'POST', route: string, body?: unknown, timeoutMs = 300_000): Promise<Reply> {
  const init: RequestInit = { method, credentials: 'same-origin', cache: 'no-store', headers: {} };
  if (method === 'POST') {
    init.headers = { 'Content-Type': 'application/json', 'X-CSRF': '1' };
    init.body = JSON.stringify(body ?? {});
  }
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  init.signal = ctl.signal;
  let r: Reply;
  try {
    const res = await fetch('/api/' + route, init);
    let data: Partial<Reply> = {};
    try {
      data = (await res.json()) as Partial<Reply>;
    } catch {
      data = { ok: false, error: res.status === 429 ? 'too_many_requests' : res.status === 413 || res.status === 431 ? 'input_too_large' : 'unavailable' };
    }
    if (res.status === 429 && !data.error) {
      data.error = 'too_many_requests';
    }
    r = { ok: false, ...data, http: res.status } as Reply;
  } catch {
    // 连不上（换 WiFi、privweb 或 privd 重启）
    r = { ok: false, http: 0, error: 'offline' };
  } finally {
    clearTimeout(timer);
  }
  listener?.(route, r, method);
  return r;
}

export function get(route: string): Promise<Reply> {
  return send('GET', route, undefined, 15_000);
}

export function post(route: string, body?: unknown): Promise<Reply> {
  return send('POST', route, body);
}
