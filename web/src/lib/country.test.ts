// WiFi 的国家代码（country.ts、tzcountry.ts，W1，D125）：向导里的默认值、排序、国家名
import { describe, expect, it } from 'vitest';
import { countryName, flag, guessCountry, langRegion, nameCountry, sortedCountries } from './country';
import { countryOfTimeZone } from './tzcountry';

const VALID = ['CA', 'CN', 'DE', 'FR', 'GB', 'JP', 'TW', 'US'];

describe('时区对应的国家', () => {
  it('zone.tab 里的时区和旧名字（链接）', () => {
    expect(countryOfTimeZone('Asia/Shanghai')).toBe('CN');
    expect(countryOfTimeZone('Asia/Taipei')).toBe('TW');
    expect(countryOfTimeZone('Europe/Berlin')).toBe('DE');
    expect(countryOfTimeZone('America/Sao_Paulo')).toBe('BR');
    expect(countryOfTimeZone('Asia/Calcutta')).toBe('IN');
    expect(countryOfTimeZone('Europe/Kiev')).toBe('UA');
  });

  it('不属于某个国家的时区没有对应', () => {
    expect(countryOfTimeZone('UTC')).toBeNull();
    expect(countryOfTimeZone('Etc/GMT+8')).toBeNull();
    expect(countryOfTimeZone('Nowhere/City')).toBeNull();
  });
});

describe('向导里的默认值', () => {
  it('先按时区', () => {
    expect(guessCountry(VALID, 'US', 'Europe/Berlin', ['en-US'])).toBe('DE');
  });

  it('时区推不出（或者不在清单里）时按浏览器语言里的地区', () => {
    expect(guessCountry(VALID, 'US', 'UTC', ['en', 'zh-Hans-CN', 'en-US'])).toBe('CN');
    expect(guessCountry(VALID, 'US', 'Asia/Kolkata', ['fr-FR'])).toBe('FR');
  });

  it('都推不出时用设备现在的；设备的也不在清单里时是 null', () => {
    expect(guessCountry(VALID, 'US', undefined, ['en'])).toBe('US');
    expect(guessCountry(VALID, 'XX', 'UTC', [])).toBeNull();
    expect(guessCountry(VALID, null, 'UTC', [])).toBeNull();
  });

  it('语言标签里的地区', () => {
    expect(langRegion('en-US')).toBe('US');
    expect(langRegion('zh-Hant-TW')).toBe('TW');
    expect(langRegion('en')).toBeNull();
    expect(langRegion('es-419')).toBeNull();
  });
});

describe('国家名和排序', () => {
  it('按界面语言给名字，按名字排序', () => {
    expect(countryName('DE', 'en')).toBe('Germany');
    expect(countryName('DE', 'zh')).toBe('德国');
    expect(sortedCountries(['US', 'DE', 'CA'], 'en').map((c) => c.code)).toEqual(['CA', 'DE', 'US']);
  });
});

describe('出口所在地的旗帜（D127）', () => {
  it('两个大写字母换成两个区域指示符，别的没有', () => {
    expect(flag('JP')).toBe('\u{1F1EF}\u{1F1F5}');
    expect(flag('US')).toBe('\u{1F1FA}\u{1F1F8}');
    expect(flag('jp')).toBe('');
    expect(flag('ZZZ')).toBe('');
    expect(flag('')).toBe('');
  });
});

describe('节点名称里写的国家（D127）', () => {
  it('旗帜、中文名、英文名、常见简称', () => {
    expect(nameCountry('🇯🇵 东京 01')).toBe('JP');
    expect(nameCountry('香港 IPLC 02')).toBe('HK');
    expect(nameCountry('中国香港 03')).toBe('HK');
    expect(nameCountry('台湾 01')).toBe('TW');
    expect(nameCountry('Japan Tokyo')).toBe('JP');
    expect(nameCountry('Hong Kong 01')).toBe('HK');
    expect(nameCountry('Germany - Frankfurt')).toBe('DE');
    expect(nameCountry('US-LA 01')).toBe('US');
    expect(nameCountry('UK London')).toBe('GB');
    expect(nameCountry('新加坡 BGP')).toBe('SG');
  });
  it('认不出、认出不止一个国家时不提示', () => {
    expect(nameCountry('Node 1')).toBeNull();
    expect(nameCountry('VIP 专线 01')).toBeNull();
    expect(nameCountry('香港→日本 中转')).toBeNull();
    expect(nameCountry('🇭🇰→🇯🇵')).toBeNull();
    // 整词：Romania 里的 "oman" 不算阿曼
    expect(nameCountry('Romania 01')).toBe('RO');
    expect(nameCountry('')).toBeNull();
  });
});
