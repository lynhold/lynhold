// 设备的时钟有误时页面提示、按浏览器的时间校准（D85，app.svelte.ts 的 clockOff）：开机以来未经隧道校准
// （未校准，或者按某个浏览器校准过）而且和这个浏览器相差超过 2 分钟才算有误；经隧道校准过的从不算（privd 也不再接受浏览器的时间）
import { describe, expect, it } from 'vitest';
import { app, CLOCK_TOLERANCE_MS, clockOff, clockSkew } from './app.svelte';
import type { ClockInfo, Status } from './types';

function withClock(state: ClockInfo['state'] | null, skewMs: number): void {
  const now = 1_795_262_400_000;
  app.statusAt = now;
  app.status = (state === null
    ? { state: 'protected' }
    : { state: 'fail_closed', clock: { state, now: now + skewMs, last_sync: null, disagree: false } }) as Status;
}

describe('设备的时钟有误（clockOff）', () => {
  it('未校准、按浏览器校准过：相差超过 2 分钟才算', () => {
    for (const state of ['unsynced', 'browser'] as const) {
      withClock(state, CLOCK_TOLERANCE_MS + 1);
      expect(clockOff(), state).toBe(true);
      withClock(state, -(CLOCK_TOLERANCE_MS + 1));
      expect(clockOff(), state).toBe(true);
      withClock(state, CLOCK_TOLERANCE_MS);
      expect(clockOff(), state).toBe(false);
    }
  });

  it('经隧道校准过的从不算有误', () => {
    withClock('synced', 5 * 365 * 86_400_000);
    expect(clockOff()).toBe(false);
  });

  it('没有时钟的信息（没登录）时不算', () => {
    withClock(null, 0);
    expect(clockSkew()).toBeNull();
    expect(clockOff()).toBe(false);
    app.status = null;
    expect(clockOff()).toBe(false);
  });
});
