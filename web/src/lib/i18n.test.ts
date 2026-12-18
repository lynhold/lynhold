// 翻译表的检查：两种语言的键一样多、不空、占位符一致；页面里写到的每个键都有翻译；
// 拼出来的键（tab.、uplink. 这些）每一种可能都有翻译；组件里、英文表里没有中文；表里没有用不到的键。
// privd、privweb 发出来的码有没有翻译，在 Rust 那边检查（privweb/tests/i18n_codes.rs），新加的码没翻译那边会失败
import { describe, expect, it } from 'vitest';
import zh from '../i18n/zh.json';
import en from '../i18n/en.json';
import { browserLang, bytesText, codeText, dateText, i18n, issueText, setLang, t } from './i18n.svelte';
import { latency, maskOf, prefixOf } from './net';

const ZH = zh as Record<string, string>;
const EN = en as Record<string, string>;
// 页面的全部源码（文字形式，Vite 在编译测试时读进来）
const FILES = import.meta.glob(['../**/*.svelte', '../**/*.ts', '!../**/*.test.ts'], {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

// privweb 自己带的两页（前端没编译时的说明页、开发控制台）：看得见的文字也按文案规范检查
const ASSETS = import.meta.glob(['../../../privweb/assets/fallback.html', '../../../privweb/assets/dev.html',
  '../../../privweb/assets/dev.js'], { query: '?raw', import: 'default', eager: true }) as Record<string, string>;

const placeholders = (s: string) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
/** 汉字和全角标点（中文的逗号、引号、括号这些） */
const CJK = /[一-鿿　-〿＀-￯]/;
const CJK_RUN = /[一-鿿　-〿＀-￯]+/g;
/** 去掉注释（行注释、块注释、HTML 注释），只看真正的代码和标记 */
const stripComments = (s: string) =>
  s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/<!--[\s\S]*?-->/g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');

describe('翻译表', () => {
  it('两种语言的键完全一样，没有空的', () => {
    expect(Object.keys(EN).sort()).toEqual(Object.keys(ZH).sort());
    for (const [k, v] of [...Object.entries(ZH), ...Object.entries(EN)]) expect(v.trim(), k).not.toBe('');
  });

  it('同一个键在两种语言里用的占位符一样', () => {
    for (const k of Object.keys(ZH)) {
      if (k.endsWith('@one')) {
        // 单数的写法可以不写 {n}，但不能多出别的占位符
        const base = placeholders(ZH[k.slice(0, -4)]);
        for (const p of placeholders(EN[k])) expect(base, k).toContain(p);
        expect(k.slice(0, -4) in ZH, k).toBe(true);
      } else expect(placeholders(EN[k]), k).toEqual(placeholders(ZH[k]));
    }
  });

  it('页面里写到的每个键都有翻译', () => {
    const used = new Set<string>();
    for (const text of Object.values(FILES)) {
      for (const m of text.matchAll(/\bt\(\s*'([a-z0-9_.]+)'\s*[,)]/g)) used.add(m[1]);
    }
    expect(used.size).toBeGreaterThan(250);
    const missing = [...used].filter((k) => !(k in ZH) || !(k in EN));
    expect(missing).toEqual([]);
  });

  it('拼出来的键每一种可能都有翻译', () => {
    const families: Record<string, string[]> = {
      tab: ['overview', 'lines', 'nodes', 'system', 'label'],
      uplink: ['dhcp', 'static', 'pppoe'],
      system: ['password', 'uplink', 'wifi', 'wipe'],
      proto: ['shadowsocks', 'vless-reality', 'vless', 'trojan', 'vmess', 'hysteria2', 'tuic', 'anytls', 'hysteria', 'snell', 'wireguard', 'amneziawg', 'tailscale', 'openvpn', 'openconnect', 'socks', 'http', 'ssh'],
      'port.signal': ['dhcp_server', 'dhcpv6_server', 'router_advert', 'pppoe'],
      'port.state': ['open', 'checking', 'held', 'idle'],
    };
    for (const [prefix, list] of Object.entries(families)) {
      for (const s of list) {
        expect(ZH, prefix + '.' + s).toHaveProperty([prefix + '.' + s]);
        expect(EN, prefix + '.' + s).toHaveProperty([prefix + '.' + s]);
      }
    }
  });

  it('组件和脚本里不写死给人看的中文（注释除外）', () => {
    // 文字都走翻译表。唯一的例外：语言选择器里每种语言用它自己的写法（LangPick 的"简体中文"）
    expect(Object.keys(FILES).length).toBeGreaterThan(15);
    for (const [f, text] of Object.entries(FILES)) {
      const code = stripComments(text).replace(/'简体中文'/g, '');
      expect(code.match(CJK_RUN), f).toBeNull();
    }
  });

  it('英文表里没有中文（包括中文的标点）', () => {
    const bad = Object.entries(EN).filter(([, v]) => CJK.test(v));
    expect(bad).toEqual([]);
  });

  it('表里没有用不到的键（码、提示、协议这些按前缀拼的除外）', () => {
    const used = new Set<string>();
    for (const text of Object.values(FILES)) {
      for (const m of text.matchAll(/\bt\(\s*'([a-z0-9_.]+)'/g)) used.add(m[1]);
    }
    const dynamic = /^(code|issue|proto|tab|uplink|system|port\.signal|port\.state)\./;
    const unused = Object.keys(ZH).filter((k) => !used.has(k.replace(/@one$/, '')) && !dynamic.test(k));
    expect(unused).toEqual([]);
  });
});

// 文案规范（D80，DESIGN.md §12.6）：书面语体、肯定陈述、术语统一。下面这些写法出现在任何一条文案里，测试就失败。
// 中文：口语词、否定对比和"不……"式的说法。"不"只许出现在几个正式的单个术语里（不支持、不存在、不一致、不匹配、
// 不完整：它们是技术文档里的标准说法，换成别的写法反而更绕）；"别"排除"识别、区别、类别"这类词里的字；"贴"排除"粘贴"。
// 英文：缩写形式（n't、're、'll、've、'd、'm，以及 it's、that's 一类；名词的所有格 's 是正当的写法，不算）、just、simply、
// oops、"not … but"、感叹号；术语表外的同义词（最快 → 最低延迟，链路、分组、回滚、换回 → 线路、群组、回退；引擎、代理引擎、
// engine → 隧道程序、tunnel program；WAN 口、LAN 口、上联网口 → 上联口、upstream port，网口的标注随硬件型号定，R5）。
// 称呼用"你"，不用"您"。不出现 sing-box（D95：本项目改过的 sing-box 叫 mask-tunnel，界面里就叫隧道程序）
const ZH_BANNED: [RegExp, string][] = [
  [/不(?!支持|存在|一致|匹配|完整)/, '不……'],
  [/没/, '没……（用"无""未"）'],
  [/(?<![识区类分级特个辨差告离性])别/, '别'],
  [/等一等|等等/, '等一等'],
  [/看看/, '看看'],
  [/(?<!粘)贴/, '贴（用"粘贴"）'],
  [/漏/, '漏'],
  [/拦/, '拦（用"阻断"）'],
  [/顺便/, '顺便'],
  [/知道了/, '知道了（用"确定"）'],
  [/连不上/, '连不上（用"连接失败"）'],
  [/还没/, '还没（用"尚未""未"）'],
  [/一下/, '一下'],
  [/[吧呢啊哦嘛呀啦](?=[。，；：！？…]|$)/, '句末语气词'],
  [/了(?=[。，；！？]|$)/, '句末的"了"'],
  [/[!！]/, '感叹号'],
  [/链路|分组|最快|回滚|换回/, '术语表以外的同义词'],
  [/引擎/, '引擎、代理引擎（用"隧道程序"）'],
  [/\b(WAN|LAN)\b|上联网口/, 'WAN 口、LAN 口、上联网口（用"上联口"）'],
  [/您/, '您（用"你"）'],
  [/sing-?box/i, 'sing-box（D95：本项目的隧道程序不叫 sing-box，界面用"隧道程序"）'],
];
const EN_BANNED: [RegExp, string][] = [
  [/\b\w+n['’]t\b/i, "n't"],
  [/\b\w+['’](re|ll|ve|d|m)\b/i, "'re 'll 've 'd 'm"],
  [/\b(it|that|there|what|here|who|let|he|she|where)['’]s\b/i, "it's、that's 一类"],
  [/\b(just|simply|oops|whoops)\b/i, 'just、simply、oops'],
  [/\bnot\b[^.;:]*\bbut\b/i, 'not … but'],
  [/!/, '感叹号'],
  [/\bfastest\b/i, 'fastest（用 lowest latency）'],
  [/\bengines?\b/i, 'engine、proxy engine（用 tunnel program）'],
  [/\b(WAN|LAN)\b/, 'WAN port、LAN port（用 upstream port）'],
  [/sing-?box/i, 'sing-box（D95：本项目的隧道程序不叫 sing-box，界面用 tunnel program）'],
];

/** 一段文字违反了哪些规则 */
function violations(text: string, rules: [RegExp, string][]): string[] {
  return rules.filter(([re]) => re.test(text)).map(([, why]) => why);
}

describe('文案规范（D80）', () => {
  it('中文表没有口语词、否定对比和术语表以外的说法', () => {
    const bad = Object.entries(ZH).flatMap(([k, v]) => violations(v, ZH_BANNED).map((why) => `${k}：${why}：${v}`));
    expect(bad).toEqual([]);
  });

  it('英文表没有缩写、填充词和否定对比', () => {
    const bad = Object.entries(EN).flatMap(([k, v]) => violations(v, EN_BANNED).map((why) => `${k}: ${why}: ${v}`));
    expect(bad).toEqual([]);
  });

  it('规则真的会抓到违反的写法（对照）', () => {
    for (const s of ['这是保护状态，不是故障', '没有任何流量出去，不会泄漏', '或者等一等', '把订阅贴进来', '知道了', '还没测', '好了。'])
      expect(violations(s, ZH_BANNED), s).not.toEqual([]);
    for (const s of ['代理引擎', '新引擎', '本路由器的 WAN 口', '上联网口名称无效', '仅在您点击按钮后进行', '隧道程序（sing-box）'])
      expect(violations(s, ZH_BANNED), s).not.toEqual([]);
    for (const s of ['粘贴订阅链接', '无法识别该格式', '不支持该协议', '已导入 3 个节点。', '隧道程序', '上联口以外的网口'])
      expect(violations(s, ZH_BANNED), s).toEqual([]);
    for (const s of ["It isn't a fault", "you'll be asked", 'Or just wait', 'not a fault but protection', 'Done!'])
      expect(violations(s, EN_BANNED), s).not.toEqual([]);
    for (const s of ['Proxy engine', 'An engine update', 'the WAN port', 'a LAN port', 'Tunnel program (SingBox)'])
      expect(violations(s, EN_BANNED), s).not.toEqual([]);
    for (const s of ['The router web page', "the device's key", 'This action cannot be undone.', 'Tunnel program',
      'Subscription data allowance'])
      expect(violations(s, EN_BANNED), s).toEqual([]);
  });

  it('二维码导入（D91）、"防止定位服务收录"开关（D92）和 release_storage_full 的文案', () => {
    const keys = ['wifi.final_name', 'wifi.nomap', 'wifi.nomap_hint', 'wifi.ssid_too_long_nomap', 'import.scan',
      'import.qr_working', 'import.qr_read', 'import.qr_none', 'import.qr_unreadable', 'import.qr_too_large'];
    for (const k of keys) {
      expect(ZH[k]?.trim(), k).toBeTruthy();
      expect(EN[k]?.trim(), k).toBeTruthy();
      expect(violations(ZH[k], ZH_BANNED), k).toEqual([]);
      expect(violations(EN[k], EN_BANNED), k).toEqual([]);
      // 哪些定位服务认 _nomap 没有在服务商自己的页面上核实：文案里不点名
      for (const v of [ZH[k], EN[k]]) expect(v, k).not.toMatch(/google|apple|microsoft|mozilla|谷歌|苹果|微软/i);
    }
    // 一个概念一个词：二维码是"读取"，"识别"是导入表单上那个按钮（import.check）
    expect(ZH['import.check']).toBe('识别');
    for (const k of keys.filter((k) => k.startsWith('import.qr_'))) expect(ZH[k], k).not.toMatch(/识别/);
    // 超长的说明里写的是开关的名字、加上后缀以后输入的名称的上限（字节，约合几个汉字）
    setLang('zh');
    const zh = t('wifi.ssid_too_long_nomap', { max: 26, cjk: 8 });
    expect(zh).toContain(`「${ZH['wifi.nomap'].split('（')[0]}」`);
    expect(zh).toContain('26 个字节');
    expect(zh).toContain('8 个汉字');
    setLang('en');
    const en = t('wifi.ssid_too_long_nomap', { max: 26, cjk: 8 });
    expect(en).toContain(`"${EN['wifi.nomap'].split(' (')[0]}"`);
    expect(en).toContain('26 bytes');
    expect(t('import.qr_too_large', { mb: 15 })).toContain('15 MB');
    setLang('zh');
    // 英文和中文的意思一致：中文写了"无法安装"
    expect(ZH['code.release_storage_full']).toContain('无法安装');
    expect(EN['code.release_storage_full']).toMatch(/cannot be installed\.$/);
  });

  it('前端没编译时的说明页、开发控制台看得见的文字也按同样的规则', () => {
    const assets = Object.values(ASSETS);
    expect(assets.length).toBe(3);
    // 只看汉字的片段（去掉注释）：这些页面只有中文
    const bad = assets.flatMap((a) =>
      (stripComments(a).match(CJK_RUN) ?? []).flatMap((s) => violations(s, ZH_BANNED).map((why) => `${why}：${s}`)));
    expect(bad).toEqual([]);
  });
});

describe('不碰浏览器存储和地址栏', () => {
  it('源码里不用 localStorage、sessionStorage、IndexedDB、Cookie、service worker，也不改地址', () => {
    // 会话在 HttpOnly 的 Cookie 里（脚本看不到）；密码、节点只在内存里。端到端测试另外在真的浏览器里查存储是空的
    const banned = /localStorage|sessionStorage|indexedDB|document\.cookie|serviceWorker|caches\.|pushState|replaceState|location\.(hash|search|href\s*=)/;
    for (const [f, text] of Object.entries(FILES)) expect(stripComments(text).match(banned), f).toBeNull();
  });
});

describe('码翻译成人话', () => {
  it('认识的码按当前语言翻译，"码: 细节"只看冒号前面', () => {
    setLang('zh');
    expect(codeText('auth_failed')).toBe(ZH['code.auth_failed']);
    expect(codeText('transport_unsupported:grpc')).toBe(ZH['code.transport_unsupported']);
    expect(codeText('engine_exited: exit status: 1')).toBe(ZH['code.engine_exited']);
    setLang('en');
    expect(codeText('auth_failed')).toBe(EN['code.auth_failed']);
    expect(issueText('tls_insecure')).toBe(EN['issue.tls_insecure']);
    setLang('zh');
  });

  it('不认识的码给一句通用的话，带上码', () => {
    expect(codeText('zz_new: detail')).toBe(t('code._unknown', { code: 'zz_new' }));
    // 检查的码做跳过原因（导入时逐个节点检查）：用提示的文字
    expect(codeText('tls_fingerprint_unsupported')).toBe(t('issue.tls_fingerprint_unsupported'));
    expect(issueText('zz_issue')).toBe(t('issue._unknown', { code: 'zz_issue' }));
    expect(codeText(undefined)).toBe('');
  });

  it('参数代进去；英文里 1 用单数', () => {
    expect(t('nodes.count', { n: 3 })).toBe(ZH['nodes.count'].replace('{n}', '3'));
    setLang('en');
    expect(t('nodes.count', { n: 1 })).toBe('1 node');
    expect(t('nodes.count', { n: 2 })).toBe('2 nodes');
    setLang('zh');
    expect(t('nodes.count', { n: 1 })).toBe('1 个节点');
    expect(i18n.lang).toBe('zh');
  });
});

describe('浏览器语言、网络小工具', () => {
  it('按浏览器的语言挑；都不认识就中文', () => {
    expect(browserLang(['en-US', 'zh-CN'])).toBe('en');
    expect(browserLang(['zh-TW'])).toBe('zh');
    expect(browserLang(['de-DE', 'en'])).toBe('en');
    expect(browserLang(['fr'])).toBe('zh');
    expect(browserLang([])).toBe('zh');
  });

  it('子网掩码换成前缀长度', () => {
    expect(prefixOf('255.255.255.0')).toBe(24);
    expect(prefixOf('255.255.0.0')).toBe(16);
    expect(prefixOf('255.255.255.255')).toBe(32);
    expect(prefixOf('0.0.0.0')).toBe(0);
    expect(prefixOf('255.0.255.0')).toBeNull();
    expect(prefixOf('255.255.255')).toBeNull();
    expect(prefixOf('255.255.255.256')).toBeNull();
    expect(prefixOf('abc')).toBeNull();
    expect(maskOf(24)).toBe('255.255.255.0');
    expect(maskOf(16)).toBe('255.255.0.0');
    expect(maskOf(32)).toBe('255.255.255.255');
    expect(maskOf(0)).toBe('0.0.0.0');
    expect(maskOf(-1)).toBeNull();
    expect(maskOf(33)).toBeNull();
    expect(maskOf(Number.NaN)).toBeNull();
  });

  it('延迟', () => {
    expect(latency(0)).toBe('<1 ms');
    expect(latency(83)).toBe('83 ms');
  });

  it('流量按 1024 进位，最多一位小数，数字按语言格式化', () => {
    setLang('zh');
    expect(bytesText(0)).toBe('0 B');
    expect(bytesText(1023)).toBe('1,023 B');
    expect(bytesText(4 * 2 ** 30)).toBe('4 GB');
    expect(bytesText(100 * 2 ** 30)).toBe('100 GB');
    expect(bytesText(1.25 * 2 ** 30)).toBe('1.3 GB');
    expect(bytesText(1536 * 2 ** 40)).toBe('1.5 PB');
    setLang('en');
    expect(bytesText(2.5 * 2 ** 20)).toBe('2.5 MB');
    setLang('zh');
  });

  it('日期按语言写', () => {
    const noon = Date.UTC(2027, 5, 30, 12) / 1000; // 中午：哪个时区都是同一天
    setLang('zh');
    expect(dateText(noon)).toBe('2027年6月30日');
    setLang('en');
    expect(dateText(noon)).toBe('June 30, 2027');
    setLang('zh');
  });
});
