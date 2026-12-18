// WiFi 名称和 _nomap 开关（ssid.ts，D92）：最终的名称、打开表单时怎么定开关、长度
import { describe, expect, it } from 'vitest';
import { BASE_MAX, NOMAP, SSID_MAX, bytes, deriveName, finalName, nameProblem } from './ssid';

describe('最终的 WiFi 名称', () => {
  it('开关打开时末尾加 _nomap，关着时原样', () => {
    expect(finalName('MyHome', true)).toBe('MyHome_nomap');
    expect(finalName('MyHome', false)).toBe('MyHome');
    expect(finalName('家里', true)).toBe('家里_nomap');
  });

  it('已经以 _nomap 结尾的不再加一次', () => {
    expect(finalName('MyHome_nomap', true)).toBe('MyHome_nomap');
    expect(finalName('_nomap', true)).toBe('_nomap');
    expect(finalName('MyHome_nomap', false)).toBe('MyHome_nomap');
  });

  it('只认小写的 _nomap 结尾（别的写法照样加）', () => {
    expect(finalName('MyHome_NOMAP', true)).toBe('MyHome_NOMAP_nomap');
    expect(finalName('MyHome_nomap ', true)).toBe('MyHome_nomap _nomap');
    expect(finalName('nomap', true)).toBe('nomap_nomap');
  });
});

describe('打开表单：按现在的名称定开关，不悄悄改名', () => {
  it('以 _nomap 结尾：开关打开，输入框里是去掉后缀的部分', () => {
    expect(deriveName('Home_nomap')).toEqual({ base: 'Home', nomap: true });
    expect(deriveName('mask-setup_nomap')).toEqual({ base: 'mask-setup', nomap: true });
    expect(deriveName('家里的网_nomap')).toEqual({ base: '家里的网', nomap: true });
  });

  it('其他名称：开关关着，输入框里是完整的名称', () => {
    expect(deriveName('Home')).toEqual({ base: 'Home', nomap: false });
    expect(deriveName('Café-E2E')).toEqual({ base: 'Café-E2E', nomap: false });
    expect(deriveName('Home_NOMAP')).toEqual({ base: 'Home_NOMAP', nomap: false });
    expect(deriveName('Home_nomap ')).toEqual({ base: 'Home_nomap ', nomap: false });
  });

  it('去掉后缀以后是空的、或者还以 _nomap 结尾：输入框里放完整的名称', () => {
    expect(deriveName('_nomap')).toEqual({ base: '_nomap', nomap: true });
    expect(deriveName('X_nomap_nomap')).toEqual({ base: 'X_nomap_nomap', nomap: true });
    expect(deriveName('_nomap_nomap')).toEqual({ base: '_nomap_nomap', nomap: true });
  });

  it('还没有名称：开关默认打开', () => {
    expect(deriveName(null)).toEqual({ base: '', nomap: true });
    expect(deriveName(undefined)).toEqual({ base: '', nomap: true });
    expect(deriveName('')).toEqual({ base: '', nomap: true });
  });

  it('只改密码（名称和开关都不动）时名称一个字节都不变', () => {
    const fixed = ['Home', 'Home_nomap', '_nomap', 'X_nomap_nomap', '_nomap_nomap', 'nomap', 'Home_NOMAP', 'Home_nomap ',
      ' Home', 'a', '家里的网_nomap', 'Café-E2E', 'x'.repeat(32), 'y'.repeat(26) + NOMAP, '路由器路由器路由器路由_nomap',
      '_nomap_', 'a_nomapb', '😀_nomap', 'Router-6CBF_nomap'];
    // 随机的名称：由几个片段拼成（_nomap 和它的一部分、汉字、表情、空格、字母）
    const parts = [NOMAP, '_nomap', 'nomap', '_', 'map', '家', '😀', ' ', 'a', 'Z', '-', 'é'];
    let seed = 92;
    const rnd = (n: number) => ((seed = (seed * 1103515245 + 12345) % 2 ** 31), seed % n);
    const random = Array.from({ length: 2000 }, () => Array.from({ length: 1 + rnd(6) }, () => parts[rnd(parts.length)]).join(''));
    for (const s of [...fixed, ...random]) {
      const { base, nomap } = deriveName(s);
      expect(finalName(base, nomap), JSON.stringify(s)).toBe(s);
      // 再打开一次：还是同样的开关和输入框
      expect(deriveName(finalName(base, nomap)), JSON.stringify(s)).toEqual({ base, nomap });
    }
  });
});

describe('长度（按 UTF-8 字节，和 privd 一样）', () => {
  it('加上 _nomap 以后最多 32 个字节：留给名称 26 个字节，约 8 个汉字', () => {
    expect(BASE_MAX).toBe(26);
    expect(bytes('家')).toBe(3);
    expect(nameProblem('a'.repeat(26), true)).toBeNull();
    expect(nameProblem('a'.repeat(27), true)).toBe('too_long_nomap');
    expect(nameProblem('家'.repeat(8), true)).toBeNull();
    expect(nameProblem('家'.repeat(9), true)).toBe('too_long_nomap');
    expect(bytes(finalName('家'.repeat(8), true))).toBe(30);
  });

  it('开关关着时最多 32 个字节', () => {
    expect(nameProblem('a'.repeat(32), false)).toBeNull();
    expect(nameProblem('a'.repeat(33), false)).toBe('invalid');
    expect(nameProblem('家'.repeat(11), false)).toBe('invalid');
    expect(nameProblem('a'.repeat(27), false)).toBeNull();
  });

  it('已经以 _nomap 结尾的名称按它本身算（不加后缀），超过 32 个字节是普通的长度错误', () => {
    expect(nameProblem('a'.repeat(26) + NOMAP, true)).toBeNull();
    expect(nameProblem('a'.repeat(27) + NOMAP, true)).toBe('invalid');
  });

  it('空的名称', () => {
    expect(nameProblem('', true)).toBe('invalid');
    expect(nameProblem('', false)).toBe('invalid');
  });

  it('上限和 privd 一致', () => {
    expect(SSID_MAX).toBe(32);
  });
});
