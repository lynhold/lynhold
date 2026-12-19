import { expect, test } from 'vitest';
import { modelName } from './models';

// 平台文件的原文（Vite 在编译时读进来）
const PLATFORMS = import.meta.glob('../../../firmware/platforms/*.sh', { query: '?raw', import: 'default', eager: true }) as Record<string, string>;

test('要手动刷写固件的平台都有型号名', () => {
  const byHand = Object.entries(PLATFORMS)
    .filter(([, text]) => /^LAYOUT=stock$/m.test(text) && !/^TEST_ONLY=1$/m.test(text))
    .map(([path]) => path.replace(/^.*\/(.+)\.sh$/, '$1'));
  expect(byHand).toContain('mediatek-filogic-glinet_gl-mt6000');
  for (const p of byHand) expect(modelName(p), p).not.toBe(p);
});

test('没列的平台显示平台名', () => {
  expect(modelName('x86-64-generic')).toBe('x86-64-generic');
});
