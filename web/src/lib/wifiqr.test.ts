// 加入 WiFi 的二维码（wifiqr.ts，W4，D125）：Wi-Fi URI 的转义，二维码的模块和 SVG 路径
import { describe, expect, it } from 'vitest';
import { qrModules, qrSvg, wifiUri } from './wifiqr';

describe('Wi-Fi URI', () => {
  it('只用 WPA3 和过渡模式都写 T:WPA，不写 R:', () => {
    expect(wifiUri('Home_nomap', 'pw-at-home-42')).toBe('WIFI:T:WPA;S:Home_nomap;P:pw-at-home-42;;');
  });

  it('\\ ; , : " 前面加 \\，别的原样（汉字、空格、单引号）', () => {
    expect(wifiUri('QR;Home:"x"_nomap', 'qr,pass\\word;1')).toBe('WIFI:T:WPA;S:QR\\;Home\\:\\"x\\"_nomap;P:qr\\,pass\\\\word\\;1;;');
    expect(wifiUri("家里 它's", 'a b c d e')).toBe("WIFI:T:WPA;S:家里 它's;P:a b c d e;;");
  });
});

describe('二维码', () => {
  it('正方形、版本按长度变，四角是定位图形', () => {
    const short = qrModules(wifiUri('A', '12345678'));
    const long = qrModules(wifiUri('x'.repeat(32), 'p'.repeat(63)));
    for (const m of [short, long]) {
      expect(m.every((row) => row.length === m.length)).toBe(true);
      expect((m.length - 17) % 4).toBe(0);
      // 左上角的定位图形：7×7 的外框是深色，里面一圈是浅色，中间 3×3 是深色
      expect(m[0].slice(0, 7).every(Boolean)).toBe(true);
      expect(m[1][1]).toBe(false);
      expect(m[3][3]).toBe(true);
    }
    expect(long.length).toBeGreaterThan(short.length);
  });

  it('SVG：四周留 4 个模块，每个深色模块一个方块', () => {
    const m = [
      [true, false],
      [false, true],
    ];
    expect(qrSvg(m)).toEqual({ viewBox: '0 0 10 10', d: 'M4 4h1v1h-1zM5 5h1v1h-1z' });
  });
});
