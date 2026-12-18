// 加入 WiFi 的二维码（W4，DESIGN.md §6.5"加入 WiFi 的二维码"，D125）：内容和图形都在浏览器里生成，不经外部服务
import { encode } from 'uqr';

/**
 * WPA3 规范里的 Wi-Fi URI：WIFI:T:WPA;S:<名称>;P:<密码>;;。`\` `;` `,` `:` `"` 前面加 `\`。只用 WPA3 和过渡模式
 * 都写 T:WPA（规范里口令认证写 WPA，SAE 不是规范里的值），不写 R:
 */
export function wifiUri(ssid: string, password: string): string {
  const esc = (s: string) => s.replace(/[\\;,:"]/g, (c) => '\\' + c);
  return `WIFI:T:WPA;S:${esc(ssid)};P:${esc(password)};;`;
}

/** 二维码的模块（true 是深色），四周不留白（留白由 qrSvgPath 的 viewBox 加） */
export function qrModules(text: string): boolean[][] {
  return encode(text, { ecc: 'M', border: 0 }).data;
}

/** 画成一条 SVG 路径（每个深色模块一个 1×1 的方块），和四周 4 个模块的留白一起的 viewBox */
export function qrSvg(modules: boolean[][]): { viewBox: string; d: string } {
  const n = modules.length;
  let d = '';
  modules.forEach((row, y) => row.forEach((dark, x) => dark && (d += `M${x + 4} ${y + 4}h1v1h-1z`)));
  return { viewBox: `0 0 ${n + 8} ${n + 8}`, d };
}
