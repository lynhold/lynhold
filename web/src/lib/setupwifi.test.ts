import { describe, expect, it } from 'vitest';
import { changeUndone, mustChange, onPublicSetup } from './setupwifi';
import type { WifiView } from './types';

const base: WifiView = {
  radio: true, ssid: 'Router-AB12_nomap', setup: true, setup_wifi_public: true, compat: false,
  applying: false, awaiting_confirm: false, notice: null, country: null, countries: [], radios: [],
};
const w = (o: Partial<WifiView>): WifiView => ({ ...base, ...o });

describe('公开的设置用 WiFi（D93）', () => {
  it('还在用公开的设置用 WiFi：必须换掉', () => {
    expect(onPublicSetup(base)).toBe(true);
    expect(mustChange(base)).toBe(true);
  });

  it('普通的镜像、已经换掉、没有射频、没有视图：照旧', () => {
    for (const v of [w({ setup_wifi_public: false }), w({ setup: false }), w({ radio: false }), null, undefined]) {
      expect(onPublicSetup(v)).toBe(false);
      expect(mustChange(v)).toBe(false);
    }
  });

  it('修改正在生效、在等确认：不算还没换', () => {
    for (const v of [w({ applying: true }), w({ awaiting_confirm: true })]) {
      expect(onPublicSetup(v)).toBe(true);
      expect(mustChange(v)).toBe(false);
    }
  });

  it('改回了原来的 WiFi：又必须换掉', () => {
    const reverted = w({ notice: 'wifi_reverted' });
    expect(mustChange(reverted)).toBe(true);
    expect(changeUndone(reverted)).toBe(true);
  });

  it('修改没有留下：改回了、没能生效；正在生效、等确认、没有提示时不算', () => {
    expect(changeUndone(w({ setup_wifi_public: false, notice: 'wifi_reverted' }))).toBe(true);
    expect(changeUndone(w({ notice: 'wifi_apply_failed' }))).toBe(true);
    expect(changeUndone(w({ notice: 'wifi_reverted', applying: true }))).toBe(false);
    expect(changeUndone(w({ notice: 'wifi_reverted', awaiting_confirm: true }))).toBe(false);
    expect(changeUndone(base)).toBe(false);
    expect(changeUndone(null)).toBe(false);
  });
});
