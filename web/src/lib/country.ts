// 国家代码：WiFi 的国家（DESIGN.md §6.5"国家、频段和信道"，D125）、出口所属的国家（§11.6，D127）。国家名、旗帜、
// 排序、向导里的默认值、从节点名称里认国家。都在浏览器里算
import { countryOfTimeZone } from './tzcountry';

/** 浏览器按界面语言给的国家名；浏览器给不出时用代码本身 */
export function countryName(code: string, lang: string): string {
  try {
    return new Intl.DisplayNames([lang], { type: 'region' }).of(code) ?? code;
  } catch {
    return code;
  }
}

/** 国家代码的旗帜（两个区域指示符，D127）。不是两个大写字母时没有 */
export function flag(code: string): string {
  if (!/^[A-Z]{2}$/.test(code)) return '';
  return String.fromCodePoint(...[...code].map((c) => 0x1f1e6 + c.charCodeAt(0) - 65));
}

/** 可选的国家按名字排序（按界面语言的排序规则） */
export function sortedCountries(codes: readonly string[], lang: string): { code: string; name: string }[] {
  const list = codes.map((code) => ({ code, name: countryName(code, lang) }));
  const coll = new Intl.Collator(lang);
  return list.sort((a, b) => coll.compare(a.name, b.name) || a.code.localeCompare(b.code));
}

/** 浏览器语言里的地区：zh-CN → CN、en-US → US；没有地区的（en）是 null */
export function langRegion(tag: string): string | null {
  const m = /^[a-z]{2,3}(?:-[A-Za-z]{4})?-([A-Za-z]{2})(?:-|$)/.exec(tag);
  return m ? m[1].toUpperCase() : null;
}

/**
 * 向导里"设备所在的国家或地区"的默认值：浏览器的时区对得上清单里的国家时用它；否则用浏览器语言里的地区；
 * 再没有时用设备现在的（出厂是 US）。时区和语言只在这里用，不发给设备
 */
export function guessCountry(
  valid: readonly string[],
  current: string | null,
  tz: string | undefined = browserTimeZone(),
  langs: readonly string[] = typeof navigator === 'undefined' ? [] : navigator.languages,
): string | null {
  const ok = (c: string | null | undefined): c is string => !!c && valid.includes(c);
  const fromTz = tz ? countryOfTimeZone(tz) : null;
  if (ok(fromTz)) return fromTz;
  for (const l of langs) {
    const r = langRegion(l);
    if (ok(r)) return r;
  }
  return ok(current) ? current : null;
}

function browserTimeZone(): string | undefined {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone;
  } catch {
    return undefined;
  }
}

// ---- 从节点名称里认国家（D127，§11.6"名称和实测不一致"） ----

/** 不是国家的地区代码（浏览器给得出名字，但节点名称里出现时不代表出口在哪） */
const NOT_COUNTRIES = new Set(['EU', 'EZ', 'UN', 'ZZ', 'QO', 'XA', 'XB']);
/** 节点名称里常见、浏览器给的名字认不出的写法。汉字写成转义（界面的文字都在翻译表里，这里只是用来认的数据）：
 *  中国香港、中国台湾、中国澳门、香港、台湾、臺灣、澳门、美国、日本、新加坡、狮城、韩国、英国、德国 */
const ALIASES: [string, string][] = [
  ['\u4e2d\u56fd\u9999\u6e2f', 'HK'], ['\u4e2d\u56fd\u53f0\u6e7e', 'TW'], ['\u4e2d\u56fd\u6fb3\u95e8', 'MO'], ['\u9999\u6e2f', 'HK'], ['\u53f0\u6e7e', 'TW'], ['\u81fa\u7063', 'TW'], ['\u6fb3\u95e8', 'MO'],
  ['\u7f8e\u56fd', 'US'], ['\u65e5\u672c', 'JP'], ['\u65b0\u52a0\u5761', 'SG'], ['\u72ee\u57ce', 'SG'], ['\u97e9\u56fd', 'KR'], ['\u82f1\u56fd', 'GB'], ['\u5fb7\u56fd', 'DE'],
  ['hong kong', 'HK'], ['macau', 'MO'], ['macao', 'MO'], ['korea', 'KR'], ['usa', 'US'], ['united states', 'US'],
];
/** 两个大写字母的简称：只认这几个常见的，别的（VIP、IP 这类）容易认错 */
const ABBR: Record<string, string> = { HK: 'HK', TW: 'TW', US: 'US', JP: 'JP', SG: 'SG', KR: 'KR', UK: 'GB' };

let table: [string, string][] | null = null;

/** 名字（小写）→ 国家代码，长的在前（"中国香港"先于"中国"） */
function names(): [string, string][] {
  if (table) return table;
  const list: [string, string][] = [...ALIASES];
  for (const lang of ['zh', 'en']) {
    let dn: Intl.DisplayNames;
    try {
      dn = new Intl.DisplayNames([lang], { type: 'region' });
    } catch {
      continue;
    }
    for (let a = 65; a < 91; a++) {
      for (let b = 65; b < 91; b++) {
        const code = String.fromCharCode(a, b);
        let n: string | undefined;
        let canon = code;
        try {
          n = dn.of(code);
          // 废弃的代码（DD、UK、SU 这类）浏览器给的是现行国家的名字：换成现行的代码
          canon = new Intl.Locale('und-' + code).region ?? code;
        } catch {
          continue;
        }
        if (NOT_COUNTRIES.has(canon)) continue;
        if (n && n !== code) list.push([n.toLowerCase(), canon]);
      }
    }
  }
  return (table = list.sort((x, y) => y[0].length - x[0].length));
}

/** 拉丁字母的名字按整词找（"Oman" 不算在 "Romania" 里），汉字的名字直接找 */
function findName(text: string, name: string): number {
  if (!/^[a-z]/.test(name)) return text.indexOf(name);
  for (let i = text.indexOf(name); i >= 0; i = text.indexOf(name, i + 1)) {
    const before = text[i - 1] ?? ' ';
    const after = text[i + name.length] ?? ' ';
    if (!/[a-z]/.test(before) && !/[a-z]/.test(after)) return i;
  }
  return -1;
}

/**
 * 节点名称里写的国家：旗帜（两个区域指示符）、浏览器给的中英文国家名、常见的简称和别称。认出不止一个国家
 * （例如"香港→日本"的中转）或者一个都没有时是 null，不提示
 */
export function nameCountry(name: string): string | null {
  const found = new Set<string>();
  for (const m of name.matchAll(/[\u{1F1E6}-\u{1F1FF}]{2}/gu)) {
    found.add(String.fromCharCode(...[...m[0]].map((c) => c.codePointAt(0)! - 0x1f1e6 + 65)));
  }
  for (const m of name.matchAll(/(?<![A-Za-z])([A-Z]{2})(?![A-Za-z])/g)) {
    if (ABBR[m[1]]) found.add(ABBR[m[1]]);
  }
  let rest = name.toLowerCase();
  for (const [n, code] of names()) {
    const i = findName(rest, n);
    if (i < 0) continue;
    found.add(code);
    // 认过的部分抹掉，短的名字不再从里面认（"中国香港"里的"中国"）
    rest = rest.slice(0, i) + ' '.repeat(n.length) + rest.slice(i + n.length);
  }
  return found.size === 1 ? [...found][0] : null;
}
