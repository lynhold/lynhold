// 配色的对比度（D100，DESIGN.md §12）：app.css 里浅色、深色两套配色，界面上用到的每一组文字和背景都不低于 4.5:1（WCAG AA）。
// 颜色从 app.css 读：改了配色、这里没跟上时测试失败
import { describe, expect, it } from 'vitest';
// app.css 的原文（vite.config.ts 的 test.css 让 Vitest 读它，默认读到的是空文字）
import css from '../app.css?raw';

function tokens(block: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const m of block.matchAll(/--([a-z0-9-]+):\s*(#[0-9a-f]{6})\s*;/gi)) out[m[1]] = m[2].toLowerCase();
  return out;
}

const light = tokens(css.slice(css.indexOf(':root {'), css.indexOf('}', css.indexOf(':root {'))));
const darkAt = css.indexOf(':root', css.indexOf('@media (prefers-color-scheme: dark)'));
const dark = tokens(css.slice(darkAt, css.indexOf('}', darkAt)));

function lum(hex: string): number {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);
  const [r, g, b] = c.map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function ratio(a: string, b: string): number {
  const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
}

/** 界面上实际出现的文字 / 背景组合（app.css 的规则和组件里的类） */
const PAIRS: [string, string][] = [
  ['text', 'bg'], ['text', 'surface'], ['text2', 'bg'], ['text2', 'surface'], ['text3', 'bg'], ['text3', 'surface'],
  ['primary', 'bg'], ['primary', 'surface'], ['primary', 'primary-soft'], ['primary', 'neutral-soft'], ['on-primary', 'primary'],
  ['on-primary', 'primary-hover'], ['danger', 'surface'], ['danger', 'bg'], ['danger', 'danger-soft'], ['on-primary', 'danger'],
  ['text', 'danger-soft'], ['text2', 'danger-soft'], ['warning', 'surface'], ['warning', 'warning-soft'], ['text', 'warning-soft'],
  ['text2', 'warning-soft'], ['text', 'neutral-soft'], ['text2', 'neutral-soft'], ['text', 'primary-soft'], ['text2', 'primary-soft'],
  ['surface', 'text'], ['text3', 'neutral-soft'], ['text3', 'danger-soft'], ['text3', 'warning-soft'],
];

describe('配色的对比度', () => {
  it('两套配色的颜色都读到了', () => {
    for (const set of [light, dark]) {
      for (const [a, b] of PAIRS) {
        expect(set[a], a).toMatch(/^#/);
        expect(set[b], b).toMatch(/^#/);
      }
    }
    expect(light.bg).not.toBe(dark.bg);
  });

  for (const [name, set] of [['浅色', light], ['深色', dark]] as const) {
    it(`${name}：用到的每一组文字和背景都不低于 4.5:1`, () => {
      const low = PAIRS.map(([a, b]) => [a, b, ratio(set[a], set[b])] as const).filter(([, , r]) => r < 4.5);
      expect(low.map(([a, b, r]) => `${a} / ${b} ${r.toFixed(2)}`)).toEqual([]);
    });
  }

  it('辅助文字不放在主色浅底上（浅色只有 4.4:1）：app.css 里这些地方换成次要文字', () => {
    expect(ratio(light.text3, light['primary-soft'])).toBeLessThan(4.5);
    expect(css).toMatch(/\.hint\.okh \.mut[^{]*\{[^}]*var\(--text2\)/);
  });
});
