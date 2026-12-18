// 管理界面的前端（DESIGN.md §12）。编译出来的文件要在 privweb 的 CSP 下能用：
// 没有内联脚本和样式、不用 eval、不把资源内联成 data: 地址、不加载任何外部资源。
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { defineConfig, type Plugin } from 'vitest/config';
import { svelte } from '@sveltejs/vite-plugin-svelte';

/** 装着的版本（package.json 里写死的那个） */
const version = (pkg: string): string =>
  JSON.parse(readFileSync(new URL(`./node_modules/${pkg}/package.json`, import.meta.url), 'utf8')).version;
const JSQR = version('jsqr');
const UQR = version('uqr');

/** 编进输出文件的第三方软件包（D94）：每个输出的 JS 文件里有哪些 node_modules 的包，加上 Vite、Rolldown 自己注入的
 *  辅助代码（虚拟模块 \0vite/…、\0rolldown/…，以及 Rolldown 内置的 oxc 运行时辅助函数 \0@oxc-project+runtime@<版本>/…，
 *  它不在 node_modules 里，记成 "<包>@<版本>"）。写在 node_modules/.mask/bundled-packages.json（不在 dist 里：dist 的
 *  每个文件都会编进 privweb、对外提供），固件构建时 firmware/licenses.py 据此列出管理界面的第三方软件 */
function bundledPackages(): Plugin {
  const pkgOf = (id: string): string => {
    if (id.startsWith('\0vite/')) return 'vite';
    if (id.startsWith('\0rolldown/')) return 'rolldown';
    const embedded = id.match(/^\0(@[^+/]+)\+([^@/]+)@([^/]+)\//);
    if (embedded) return `${embedded[1]}/${embedded[2]}@${embedded[3]}`;
    const m = id.replace(/\\/g, '/').match(/\/node_modules\/((?:@[^/]+\/)?[^/]+)\//g);
    if (m) return m[m.length - 1].slice('/node_modules/'.length, -1);
    // 别的虚拟模块：认不出是谁的代码，记下来，生成许可声明时失败
    return id.startsWith('\0') ? `unknown:${id.slice(1)}` : '';
  };
  return {
    name: 'mask-bundled-packages',
    apply: 'build',
    generateBundle(_, bundle) {
      const out: Record<string, string[]> = {};
      for (const c of Object.values(bundle)) {
        if (c.type !== 'chunk') continue;
        const kind = c.isEntry ? 'main' : c.name;
        out[kind] = [...new Set(c.moduleIds.map(pkgOf).filter(Boolean))].sort();
      }
      const dir = new URL('./node_modules/.mask/', import.meta.url);
      mkdirSync(dir, { recursive: true });
      writeFileSync(new URL('bundled-packages.json', dir), JSON.stringify(out, Object.keys(out).sort(), 1) + '\n');
    },
  };
}

export default defineConfig({
  plugins: [svelte({ compilerOptions: { css: 'external' } }), bundledPackages()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    // 小文件也不内联成 data:（CSP 的 img-src、font-src 只放行 'self'）
    assetsInlineLimit: 0,
    // 不注入 modulepreload 的垫片（那是一段内联脚本）
    modulePreload: { polyfill: false },
    cssCodeSplit: false,
    sourcemap: false,
    target: 'es2020',
    reportCompressedSize: true,
    // 识别二维码的 jsQR（D91）、生成二维码的 uqr（D125）按需加载、各自单独成一个文件：文件开头写明它是什么、许可证
    // （全文在 web/THIRD_PARTY_NOTICES）
    rolldownOptions: {
      output: {
        postBanner: (chunk) => {
          const has = (pkg: string) => chunk.moduleIds.some((id) => new RegExp(`[\\\\/]node_modules[\\\\/]${pkg}[\\\\/]`).test(id));
          if (has('jsqr'))
            return `/*! jsQR ${JSQR} (https://github.com/cozmo/jsQR), Apache License 2.0. See THIRD_PARTY_NOTICES in the web/ directory of the router source. */`;
          if (has('uqr'))
            return `/*! uqr ${UQR} (https://github.com/unjs/uqr), MIT License. See THIRD_PARTY_NOTICES in the web/ directory of the router source. */`;
          return '';
        },
      },
    },
  },
  // app.css 交给 Vite 处理（默认换成空文字）：配色的对比度测试按 ?raw 读它的原文
  test: { include: ['src/**/*.test.ts'], environment: 'node', css: { include: [/\/src\/app\.css/] } },
});
