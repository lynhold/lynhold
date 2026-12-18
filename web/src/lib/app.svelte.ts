// 界面的全局状态：状态和视图（定时问 privd）、登没登录、连不连得上、在哪一页。
// 只在内存里：不用 localStorage、sessionStorage、IndexedDB，也不往 URL 里放任何东西（§12.1 D36）。
import { get, onReply, post } from './api';
import { i18n, setLang } from './i18n.svelte';
import type { Lang, PublicStatus, Reply, Status, View } from './types';

export type Tab = 'overview' | 'lines' | 'nodes' | 'system';

/** 页面可见时多久问一次 */
export const POLL_MS = 4000;

export const app = $state({
  loaded: false,
  pub: null as PublicStatus | null,
  status: null as Status | null,
  view: null as View | null,
  authed: false,
  /** 用着用着会话没了：在当前页面上盖一层登录，输入的东西不丢 */
  needLogin: false,
  /** 连不上 privweb，或者 privd 不在（正在重启、换了 WiFi） */
  offline: false,
  tab: 'overview' as Tab,
  /** 首次启动向导走到哪一步（null：不在向导里） */
  wizard: null as null | 'password' | 'wifi' | 'uplink' | 'import' | 'check',
  /** 用户在这一次打开页面时自己选过语言（就不再按设备上存的改回去） */
  langChosen: false,
  /** 最近一次配置事务回滚了：原因的错误码，总览上显示一张卡片 */
  rollback: null as null | string,
  /** 拿到 status 时浏览器的时间（毫秒）：和状态里设备的时间比，看设备的时钟准不准 */
  statusAt: 0,
  /** 现在的视图是什么时候问的（浏览器的时间，毫秒，发出请求的时刻） */
  viewAskedAt: 0,
  /** 上一次 wifi_set 成功回复的时刻（毫秒）：之前问的视图还没反映这次修改（D93，setupwifi.ts） */
  wifiSentAt: 0,
});

function pubFrom(s: Status): PublicStatus {
  return {
    state: s.state,
    reason: s.reason,
    initialized: s.unlock_method !== null,
    unlock_method: s.unlock_method,
    uplink_up: s.uplink_up,
    bootstrap: s.bootstrap,
    locked: s.locked,
    language: s.language,
    device_unlock_available: s.device_unlock_available,
    device_unlock_reason: s.device_unlock_reason ?? '',
    device_key_remaining: s.device_key_remaining ?? false,
  };
}

function followLanguage(l: Lang | null): void {
  if (l && !app.langChosen && l !== i18n.lang) setLang(l);
}

let refreshing: Promise<void> | null = null;
let pending: Promise<void> | null = null;

async function runRefresh(): Promise<void> {
  const r = await get('status');
  if (r.http === 0 || r.http === 503) {
    app.offline = true;
    return;
  }
  app.offline = false;
  if (r.status) {
    app.status = r.status;
    app.statusAt = Date.now();
    app.pub = pubFrom(r.status);
    app.authed = true;
    app.needLogin = false;
  } else if (r.public_status) {
    app.pub = r.public_status;
    app.status = null;
    if (app.authed) {
      // 本来登着，现在不是了（会话过期、privd 重启）
      app.authed = false;
      app.needLogin = app.pub.initialized && app.pub.state !== 'locked';
    } else if (!app.pub.initialized || app.pub.state === 'locked') {
      app.needLogin = false;
    }
  }
  followLanguage(app.pub?.language ?? null);
  if (app.authed) {
    const asked = Date.now();
    const v = await get('view');
    if (v.view) {
      app.view = v.view;
      app.viewAskedAt = asked;
    }
  } else if (!app.needLogin) {
    // 会话过期盖着登录层时保留上次视图（输入中的表单/向导不卸载）；未初始化、锁定或登出时清空
    app.view = null;
  }
  app.loaded = true;
}

function startRefresh(): Promise<void> {
  const p = runRefresh().finally(() => {
    if (refreshing === p) refreshing = null;
  });
  refreshing = p;
  return p;
}

/** 问一次状态（登录了还问视图）；已有请求在途时顺延再问一次，确保登录后立刻拿到最新状态 */
export function refresh(): Promise<void> {
  if (!refreshing) return startRefresh();
  if (!pending) {
    const next = () => {
      pending = null;
      return refreshing ?? startRefresh();
    };
    pending = refreshing.then(next, next);
  }
  return pending;
}

let timer: ReturnType<typeof setInterval> | null = null;

/** 这些请求成功了也没有改设置（登录、扫描、检查更新、导入前的预览……）：总览上的"已回退"照旧留着 */
const READ_ONLY = new Set(['login', 'unlock', 'init', 'logout', 'set_language', 'wlup_scan', 'engine_check',
  'firmware_check', 'firmware_ack', 'set_time', 'portal_open', 'portal_done', 'set_auto_update', 'rekey', 'lock', 'devices']);

/** 改设置的请求成功了：上一次的"新设置未生效，已回退"说的已是旧事 */
function changesSettings(route: string, r: Reply): boolean {
  if (READ_ONLY.has(route)) return false;
  return !(r.import && !r.import.applied);
}

function schedule(): void {
  if (timer) clearInterval(timer);
  timer = null;
  if (document.visibilityState === 'visible') {
    timer = setInterval(() => void refresh(), POLL_MS);
  }
}

export function start(): void {
  onReply((route: string, r: Reply, method: 'GET' | 'POST') => {
    if (r.error === 'auth_required' && app.authed) {
      app.authed = false;
      app.needLogin = true;
    }
    if (r.http === 0 || r.http === 503) app.offline = true;
    if (r.rolled_back && r.error) app.rollback = r.error;
    else if (method === 'POST' && r.ok && changesSettings(route, r)) app.rollback = null;
  });
  document.addEventListener('visibilitychange', () => {
    schedule();
    if (document.visibilityState === 'visible') void refresh();
  });
  setLang(i18n.lang);
  schedule();
  void refresh();
}

/** 登录或解锁成功以后：把这次打开页面时选的语言存到设备上 */
export async function afterLogin(): Promise<void> {
  if (app.langChosen && app.pub?.language !== i18n.lang) {
    await post('set_language', { lang: i18n.lang });
  }
  await refresh();
}

/** 用户换语言：马上换；能存就存到设备上（还没初始化，或者已经登录） */
export async function chooseLang(l: Lang): Promise<void> {
  app.langChosen = true;
  setLang(l);
  if (!app.pub?.initialized || app.authed) {
    await post('set_language', { lang: l });
  }
}

/** 一个请求要多久才算"慢"：口令检查失败以后 privd 会等一会儿再回（1、2、4…秒） */
export const SLOW_MS = 1200;

/** 设备时钟和这个浏览器相差超过这么多（毫秒），就算设备的时间有误（§6.6、D85） */
export const CLOCK_TOLERANCE_MS = 120_000;

/** 设备的时钟比这个浏览器快多少毫秒；没有时钟的信息（没登录）时是 null */
export function clockSkew(): number | null {
  const c = app.status?.clock;
  return c ? c.now - app.statusAt : null;
}

/** 设备开机以来未经隧道校准（未校准，或者按某个浏览器校准过：那个浏览器的钟也可能是错的）、
 *  和这个浏览器相差超过 2 分钟。这时 privd 接受浏览器的时间（set_time），经隧道校准过以后不接受 */
export function clockOff(): boolean {
  const s = clockSkew();
  const state = app.status?.clock?.state;
  return state !== undefined && state !== 'synced' && s !== null && Math.abs(s) > CLOCK_TOLERANCE_MS;
}

/** 按这个浏览器的时间校准设备的时钟（privd 只在开机以来未经隧道校准时接受） */
export async function setTimeFromBrowser(): Promise<Reply> {
  const r = await post('set_time', { unix_ms: Date.now() });
  await refresh();
  return r;
}
