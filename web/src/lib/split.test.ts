// 分流规则的编辑框（D99）：一行一个条目，三种域名写法、国际化域名、IP 段；看不懂的行报行号
import { describe, expect, it } from 'vitest';
import { asciiHost, entryCount, namesText, parseCidrs, parseNames, rulesOf } from './split';

describe('分流规则的编辑框', () => {
  it('域名默认连同下级域名一起匹配；full: 只匹配这一个，keyword: 匹配含有的', () => {
    const { names, bad } = parseNames(' Example.COM \n*.cdn.example.net\n.video.test.\nfull:WWW.Site.Test\nkeyword:Stream\n\n');
    expect(bad).toEqual([]);
    expect(names).toEqual({
      suffixes: ['example.com', 'cdn.example.net', 'video.test'],
      domains: ['www.site.test'],
      keywords: ['stream'],
    });
    expect(namesText({ ...names })).toBe('example.com\ncdn.example.net\nvideo.test\nfull:www.site.test\nkeyword:stream');
  });

  it('国际化域名转成 xn-- 的形式', () => {
    expect(asciiHost('例子.中国')).toBe('xn--fsqu00a.xn--fiqs8s');
    expect(parseNames('中国').names.suffixes).toEqual(['xn--fiqs8s']);
  });

  it('看不懂的行报行号：网址、带端口、空格、IP 地址、非 ASCII 的关键字', () => {
    const { names, bad } = parseNames('https://example.com/\nexample.com:443\nbad name.test\n192.0.2.1\nkeyword:视频\nok.test\n-bad.test');
    expect(bad).toEqual([1, 2, 3, 4, 5, 7]);
    expect(names.suffixes).toEqual(['ok.test']);
  });

  it('重复的条目只留一个', () => {
    expect(parseNames('a.test\nA.test\n*.a.test').names.suffixes).toEqual(['a.test']);
  });

  it('IP 段：IPv4、IPv6、单个地址；前缀长度超出范围、写错的报行号', () => {
    const { cidrs, bad } = parseCidrs('203.0.113.0/24\n198.51.100.7\n2001:DB8::/32\n10.0.0.0/33\n300.1.1.1\nexample.com\n1.2.3.4/24/1\n');
    expect(cidrs).toEqual(['203.0.113.0/24', '198.51.100.7', '2001:db8::/32']);
    expect(bad).toEqual([4, 5, 6, 7]);
  });

  it('视图里没发的条目类别补成空的', () => {
    expect(rulesOf([{ id: 'rule-1', name: 'a', chain: 'c1', suffixes: ['a.test'] }])).toEqual([
      { id: 'rule-1', name: 'a', chain: 'c1', domains: [], suffixes: ['a.test'], keywords: [], cidrs: [] },
    ]);
    expect(rulesOf(undefined)).toEqual([]);
  });

  it('条目数是四类加起来', () => {
    expect(entryCount({ id: 'r', name: 'n', chain: 'c', domains: ['a'], suffixes: ['b', 'c'], keywords: [], cidrs: ['1.2.3.4/32'] })).toBe(4);
  });
});
