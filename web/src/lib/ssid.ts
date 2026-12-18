// WiFi 名称和"防止定位服务收录"开关（D92，§6.5）。WifiForm 用，ssid.test.ts 测。
// 开关打开时 WiFi 名称末尾加 _nomap：部分定位服务的 WiFi 位置数据库排除名称这样结尾的接入点。
// 规则：界面上永远显示最终的名称；打开表单时开关按现在的名称定，不悄悄改名；只改密码时名称一个字节都不变；
// 已经以 _nomap 结尾的名称不再加一次。长度按 UTF-8 的字节算（和 privd 的 wifi.rs 一样，1–32 字节）
export const NOMAP = '_nomap';
/** SSID 最多 32 个字节（IEEE 802.11） */
export const SSID_MAX = 32;

export const bytes = (s: string): number => new TextEncoder().encode(s).length;

/** 开关打开时名称的上限（字节）：给 _nomap 留出位置 */
export const BASE_MAX = SSID_MAX - bytes(NOMAP);

/** 输入框里的名称加上开关，得到实际的 WiFi 名称。已经以 _nomap 结尾的不再加 */
export function finalName(base: string, nomap: boolean): string {
  return nomap && !base.endsWith(NOMAP) ? base + NOMAP : base;
}

/** 打开表单时：按现在的名称定开关和输入框（还没有名称时开关默认打开）。保证 finalName(...deriveName(s)) === s：
 *  名称以 _nomap 结尾时开关打开，输入框里是去掉后缀的部分；去掉以后是空的、或者还以 _nomap 结尾（"X_nomap_nomap"），
 *  输入框里就放完整的名称（它本来就以 _nomap 结尾，不会再加）。其他名称开关关着，输入框里是完整的名称 */
export function deriveName(current: string | null | undefined): { base: string; nomap: boolean } {
  if (!current) return { base: '', nomap: true };
  if (!current.endsWith(NOMAP)) return { base: current, nomap: false };
  const base = current.slice(0, -NOMAP.length);
  return base && !base.endsWith(NOMAP) ? { base, nomap: true } : { base: current, nomap: true };
}

/** 名称有什么问题：invalid（空的，或者超过 32 个字节）、too_long_nomap（加上 _nomap 以后超过 32 个字节）；没问题是 null */
export function nameProblem(base: string, nomap: boolean): 'invalid' | 'too_long_nomap' | null {
  const name = finalName(base, nomap);
  if (bytes(base) < 1) return 'invalid';
  if (bytes(name) <= SSID_MAX) return null;
  return name !== base ? 'too_long_nomap' : 'invalid';
}
