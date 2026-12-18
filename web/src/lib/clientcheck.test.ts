import { describe, expect, it } from 'vitest';
import { isPublic, judge, parseCandidate, sameAddr } from './clientcheck';

const host = (a: string) => `candidate:1 1 udp 2113937151 ${a} 50000 typ host generation 0 network-cost 999`;
const srflx = (a: string) => `candidate:2 1 udp 1677729535 ${a} 50001 typ srflx raddr 0.0.0.0 rport 0 generation 0`;
const EXIT = '198.51.100.20';

describe('parseCandidate', () => {
  it('reads the address and type, with or without the SDP prefix', () => {
    expect(parseCandidate(srflx('203.0.113.7'))).toEqual({ type: 'srflx', address: '203.0.113.7' });
    expect(parseCandidate('a=' + host('0f2c5a.local'))).toEqual({ type: 'host', address: '0f2c5a.local' });
    expect(parseCandidate('candidate:1 1 tcp 1518280447 10.0.0.5 9 typ host tcptype active')?.type).toBe('host');
  });
  it('ignores lines that are not candidates', () => {
    expect(parseCandidate('')).toBeNull();
    expect(parseCandidate('a=ice-ufrag:abcd')).toBeNull();
    expect(parseCandidate('candidate:1 1 udp 1 1.2.3.4 5 host')).toBeNull();
  });
});

describe('addresses', () => {
  it('knows which addresses others can reach', () => {
    for (const a of ['10.1.2.3', '172.16.0.1', '192.168.1.5', '100.64.1.1', '169.254.1.1', '127.0.0.1', '198.18.0.9',
      'fdaa:bbbb:cccc:1::100', 'fe80::1', '::1', '::', '0f2c5a.local', '::ffff:192.168.1.5', 'not-an-ip']) {
      expect(isPublic(a), a).toBe(false);
    }
    for (const a of ['203.0.113.7', '8.8.8.8', '2001:db8::20', '2606:4700:4700::1111', '::ffff:203.0.113.7']) {
      expect(isPublic(a), a).toBe(true);
    }
  });
  it('treats different spellings of one IPv6 address as the same', () => {
    expect(sameAddr('2001:db8::20', '2001:0DB8:0:0:0:0:0:20')).toBe(true);
    expect(sameAddr('2001:db8::20', '2001:db8::21')).toBe(false);
    expect(sameAddr(EXIT, EXIT)).toBe(true);
  });
});

describe('judge', () => {
  it('passes only when every reflected address is the exit', () => {
    const r = judge([host('0f2c5a.local'), srflx(EXIT), srflx(EXIT)], EXIT);
    expect(r.webrtc).toBe('pass');
    expect(r.seen).toEqual([EXIT]);
    expect(r.ipv6).toBe('none');
  });

  it('never passes without a reflected address', () => {
    expect(judge([host('0f2c5a.local')], EXIT).webrtc).toBe('no_reply');
    expect(judge([], EXIT).ipv6).toBe('unknown');
    expect(judge([], null).webrtc).toBe('no_reply');
  });

  it('shows both addresses when the reflected one is not the exit', () => {
    const r = judge([srflx(EXIT), srflx('203.0.113.7')], EXIT);
    expect(r.webrtc).toBe('differs');
    expect(r.other).toEqual(['203.0.113.7']);
    expect(r.seen).toEqual([EXIT, '203.0.113.7']);
  });

  it('has no verdict when the router has not measured its exit', () => {
    const r = judge([srflx('203.0.113.7')], null);
    expect(r.webrtc).toBe('no_exit');
    expect(r.other).toEqual([]);
  });

  it('fails when the device exposes its own public address', () => {
    const r = judge([host('203.0.113.9'), srflx(EXIT)], EXIT);
    expect(r.webrtc).toBe('exposed');
    expect(r.exposed).toEqual(['203.0.113.9']);
    expect(judge([host('192.168.1.5'), host('fdaa:bbbb:cccc:1::100'), srflx(EXIT)], EXIT).webrtc).toBe('pass');
  });

  it('judges IPv6 only from IPv6 addresses it saw', () => {
    expect(judge([srflx('2001:db8::20')], '2001:db8::20').ipv6).toBe('pass');
    const other = judge([srflx(EXIT), host('2001:db8:aa::5')], EXIT);
    expect(other.ipv6).toBe('differs');
    expect(other.seen6).toEqual(['2001:db8:aa::5']);
    expect(judge([srflx('2001:db8::20')], EXIT).ipv6).toBe('differs');
  });

  it('says so when the browser has no WebRTC', () => {
    const r = judge([], EXIT, false);
    expect(r.webrtc).toBe('unsupported');
    expect(r.ipv6).toBe('unknown');
  });
});
