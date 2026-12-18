// 文字都从这里来（§12.1 D35：所有文案走翻译表）。组件里不写死任何给人看的字。
// 语言存在设备上（privd 的 set_language），浏览器里不存；没人选过时按浏览器的语言。
import zh from '../i18n/zh.json';
import en from '../i18n/en.json';
import type { Lang } from './types';

export const TABLES: Record<Lang, Record<string, string>> = { zh, en };
export const LANGS: Lang[] = ['zh', 'en'];

/** 浏览器想要的语言里第一个我们有的；都没有就中文 */
export function browserLang(prefs: readonly string[] = typeof navigator === 'undefined' ? [] : navigator.languages): Lang {
  for (const p of prefs) {
    const l = p.toLowerCase();
    if (l.startsWith('zh')) return 'zh';
    if (l.startsWith('en')) return 'en';
  }
  return 'zh';
}

export const i18n = $state({ lang: browserLang() as Lang });

export function setLang(l: Lang): void {
  i18n.lang = l;
  if (typeof document !== 'undefined') {
    document.documentElement.lang = l;
    document.title = TABLES[l]['app.title'];
  }
}

/** 一段文字；{name} 换成参数。参数 n 是 1 而表里有 "键@one" 时用它（英文的单数：1 node，不是 1 nodes） */
export function t(key: string, params?: Record<string, string | number>): string {
  const table = TABLES[i18n.lang];
  const k = params?.n === 1 && key + '@one' in table ? key + '@one' : key;
  const s = table[k] ?? TABLES.zh[k] ?? key;
  if (!params) return s;
  return s.replace(/\{(\w+)\}/g, (_, k: string) => (k in params ? String(params[k]) : ''));
}

/** privd、privweb 的错误码、状态原因、提示码：翻译成人话。不认识的码给一句通用的话（不单独露出码） */
export function codeText(code: string | undefined | null): string {
  if (!code) return '';
  // "码: 细节"（例如跳过原因 transport_unsupported:grpc）：按冒号前面的码翻译，文字里有 {detail} 的换成细节
  // （例如 awg_unsupported_key:J1 里的参数名）
  const [base, ...rest] = code.split(':').map((s) => s.trim());
  const key = 'code.' + base;
  if (key in TABLES[i18n.lang]) return t(key, { detail: rest.join(':') });
  // 导入时逐个节点做配置检查，不合格的节点以检查的码为跳过原因（例如 ss_method_unsupported）：用提示的文字
  if ('issue.' + base in TABLES[i18n.lang]) return t('issue.' + base);
  return t('code._unknown', { code: base });
}

/** 配置检查的提示（注意、风险） */
export function issueText(code: string): string {
  const key = 'issue.' + code;
  if (key in TABLES[i18n.lang]) return t(key);
  return t('issue._unknown', { code });
}

/** 当前语言在 Intl 里的写法（数字、日期按它格式化） */
const LOCALES: Record<Lang, string> = { zh: 'zh-CN', en: 'en' };

/** 流量的字节数：按 1024 进位（和订阅服务商面板的写法一致），最多一位小数，数字按当前语言格式化 */
export function bytesText(bytes: number): string {
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let v = Math.max(0, bytes);
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${new Intl.NumberFormat(LOCALES[i18n.lang], { maximumFractionDigits: 1 }).format(v)} ${units[i]}`;
}

/** Unix 秒数显示成日期（按当前语言，浏览器所在的时区） */
export function dateText(secs: number): string {
  return new Intl.DateTimeFormat(LOCALES[i18n.lang], { year: 'numeric', month: 'long', day: 'numeric' }).format(
    new Date(secs * 1000),
  );
}

/** 多久以前（秒）：刚刚、N 分钟前、N 小时前 */
export function agoText(secs: number): string {
  const min = Math.floor(secs / 60);
  if (min < 1) return t('common.ago_now');
  return min < 60 ? t('common.ago_min', { n: min }) : t('common.ago_hour', { n: Math.round(min / 60) });
}

/** 有没有这个键（测试和"有就显示"用） */
export function has(key: string): boolean {
  return key in TABLES[i18n.lang];
}
