import { describe, expect, it } from 'vitest';
import { backupName, fromBase64, toBase64 } from './backup';

describe('backup files', () => {
  it('round-trips bytes through base64, also past the chunk size', () => {
    for (const n of [0, 1, 2, 3, 0x8000, 0x8000 + 1, 100_000]) {
      const b = new Uint8Array(n).map((_, i) => (i * 37 + 11) & 0xff);
      const s = toBase64(b);
      expect(s).toMatch(/^[A-Za-z0-9+/]*={0,2}$/);
      expect(Array.from(fromBase64(s))).toEqual(Array.from(b));
    }
    expect(toBase64(new TextEncoder().encode('MASKBAK1'))).toBe('TUFTS0JBSzE=');
  });
  it('names the file after the local date', () => {
    expect(backupName(new Date(2026, 0, 5, 23, 59))).toBe('lynhold-backup-2026-01-05.bin');
    expect(backupName(new Date(2026, 11, 15))).toBe('lynhold-backup-2026-12-15.bin');
  });
});
