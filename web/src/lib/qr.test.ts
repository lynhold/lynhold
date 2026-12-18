// 二维码导入（qr.ts，D91）：测试图片（web/tests/qr/，make_fixtures.py 生成）识别出分享链接；没有二维码的图片、
// 读不出来的、太大的各给各的结果；大图片先缩小、认不出来再换尺寸。图片在这里按 PNG 自己解码（vitest 在 Node 里跑，
// 没有 createImageBitmap 和画布），缩小用按面积平均；浏览器里的那一段（createImageBitmap、画布）由端到端测试测
import { describe, expect, it } from 'vitest';
import { QR_MAX_BYTES, QR_SIDES, decodeWith, loadJsQR, sizes, type Decoder, type Picture, type Pixels } from './qr';

const FIXTURES = import.meta.glob('../../tests/qr/*.png', { query: '?inline', import: 'default', eager: true }) as Record<string, string>;
const LINK = (Object.values(import.meta.glob('../../tests/qr/share-link.txt', { query: '?raw', import: 'default', eager: true }))[0] as string).trim();
const SOURCE = Object.values(import.meta.glob('./qr.ts', { query: '?raw', import: 'default', eager: true }))[0] as string;

/** 测试图片的字节（data: 地址里的 base64） */
function fixture(name: string): Uint8Array<ArrayBuffer> {
  const url = FIXTURES[`../../tests/qr/${name}`];
  if (!url) throw new Error(name);
  const bin = atob(url.slice(url.indexOf(',') + 1));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

async function inflate(data: Uint8Array<ArrayBuffer>): Promise<Uint8Array> {
  const stream = new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

/** 最小的 PNG 解码：8 位的灰度、RGB、RGBA，不隔行（make_fixtures.py 生成的就是这样），输出 RGBA */
async function png(bytes: Uint8Array): Promise<Pixels> {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let pos = 8;
  let width = 0;
  let height = 0;
  let type = 0;
  const idat: Uint8Array[] = [];
  while (pos < bytes.length) {
    const len = dv.getUint32(pos);
    const kind = String.fromCharCode(...bytes.subarray(pos + 4, pos + 8));
    const body = bytes.subarray(pos + 8, pos + 8 + len);
    if (kind === 'IHDR') {
      width = dv.getUint32(pos + 8);
      height = dv.getUint32(pos + 12);
      type = body[9];
      if (body[8] !== 8 || body[12] !== 0 || ![0, 2, 6].includes(type)) throw new Error('不支持的 PNG');
    } else if (kind === 'IDAT') idat.push(body);
    pos += 12 + len;
  }
  const all = new Uint8Array(idat.reduce((n, c) => n + c.length, 0));
  idat.reduce((o, c) => (all.set(c, o), o + c.length), 0);
  const raw = await inflate(all);
  const bpp = { 0: 1, 2: 3, 6: 4 }[type] as number;
  const stride = width * bpp;
  const cur = new Uint8Array(height * stride);
  for (let y = 0; y < height; y++) {
    const f = raw[y * (stride + 1)];
    const line = raw.subarray(y * (stride + 1) + 1, (y + 1) * (stride + 1));
    for (let i = 0; i < stride; i++) {
      const a = i >= bpp ? cur[y * stride + i - bpp] : 0;
      const b = y > 0 ? cur[(y - 1) * stride + i] : 0;
      const c = i >= bpp && y > 0 ? cur[(y - 1) * stride + i - bpp] : 0;
      const p = a + b - c;
      const pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
      const pred = [0, a, b, (a + b) >> 1, pa <= pb && pa <= pc ? a : pb <= pc ? b : c][f];
      cur[y * stride + i] = (line[i] + pred) & 255;
    }
  }
  const data = new Uint8ClampedArray(width * height * 4);
  for (let i = 0; i < width * height; i++) {
    const s = cur.subarray(i * bpp, i * bpp + bpp);
    data.set(bpp === 1 ? [s[0], s[0], s[0], 255] : bpp === 3 ? [s[0], s[1], s[2], 255] : s, i * 4);
  }
  return { data, width, height };
}

/** 缩小（按面积平均，和画布的平滑缩放差不多）；同样大小时原样 */
function scale(src: Pixels, width: number, height: number): Pixels {
  if (width === src.width && height === src.height) return src;
  const out = new Uint8ClampedArray(width * height * 4);
  const sx = src.width / width;
  const sy = src.height / height;
  for (let y = 0; y < height; y++) {
    const y0 = Math.floor(y * sy), y1 = Math.max(y0 + 1, Math.floor((y + 1) * sy));
    for (let x = 0; x < width; x++) {
      const x0 = Math.floor(x * sx), x1 = Math.max(x0 + 1, Math.floor((x + 1) * sx));
      for (let ch = 0; ch < 4; ch++) {
        let sum = 0;
        for (let yy = y0; yy < y1; yy++) for (let xx = x0; xx < x1; xx++) sum += src.data[(yy * src.width + xx) * 4 + ch];
        out[(y * width + x) * 4 + ch] = sum / ((y1 - y0) * (x1 - x0));
      }
    }
  }
  return { data: out, width, height };
}

/** 一次识别里画过的大小、关没关图片 */
interface Trace {
  rendered: [number, number][];
  closed: boolean;
}

/** 按 PNG 解码文件（代替浏览器的 createImageBitmap） */
function pngOpener(trace: Trace, edit?: (p: Pixels) => Pixels) {
  return async (f: Blob): Promise<Picture> => {
    let src = await png(new Uint8Array(await f.arrayBuffer()));
    if (edit) src = edit(src);
    return {
      width: src.width,
      height: src.height,
      render(w, h) {
        trace.rendered.push([w, h]);
        return scale(src, w, h);
      },
      close: () => void (trace.closed = true),
    };
  };
}

const file = (name: string) => new Blob([fixture(name)], { type: 'image/png' });
const newTrace = (): Trace => ({ rendered: [], closed: false });

describe('测试图片', () => {
  it('干净的二维码（截图）识别出分享链接，按原来的大小试一次', async () => {
    const tr = newTrace();
    expect(LINK.startsWith('vless://')).toBe(true);
    expect(await decodeWith(file('clean.png'), pngOpener(tr), loadJsQR)).toEqual({ ok: true, text: LINK });
    expect(tr.rendered).toEqual([[414, 414]]);
    expect(tr.closed).toBe(true);
  });

  it('照片：二维码转了角度、透视变形、只占一部分、背景有杂物和噪点；先缩小到最长边 1600 像素', async () => {
    const tr = newTrace();
    expect(await decodeWith(file('photo.png'), pngOpener(tr), loadJsQR)).toEqual({ ok: true, text: LINK });
    expect(tr.rendered[0]).toEqual([1600, 1200]);
    expect(tr.closed).toBe(true);
  });

  it('深色底、浅色码（反色）的二维码也认得', async () => {
    const invert = (p: Pixels): Pixels => ({ ...p, data: p.data.map((v, i) => (i % 4 === 3 ? v : 255 - v)) });
    expect(await decodeWith(file('clean.png'), pngOpener(newTrace(), invert), loadJsQR)).toEqual({ ok: true, text: LINK });
  });

  it('没有二维码的图片：所有尺寸都试过，结果是"未找到二维码"', async () => {
    const tr = newTrace();
    expect(await decodeWith(file('not-qr.png'), pngOpener(tr), loadJsQR)).toEqual({ ok: false, error: 'none' });
    expect(tr.rendered).toEqual([[640, 480]]);
    expect(tr.closed).toBe(true);
  });
});

describe('读不出来、太大', () => {
  const never = async (): Promise<Picture> => {
    throw new Error('不该解码');
  };

  it(`超过 ${QR_MAX_BYTES} 字节的文件不解码，直接说太大；正好是上限的照常解码`, async () => {
    expect(QR_MAX_BYTES).toBe(15 * 1024 * 1024);
    expect(await decodeWith(new Blob([new Uint8Array(QR_MAX_BYTES + 1)]), never, loadJsQR)).toEqual({ ok: false, error: 'too_large' });
    let opened = false;
    const r = await decodeWith(new Blob([new Uint8Array(QR_MAX_BYTES)]), async () => {
      opened = true;
      throw new Error('不是图片');
    }, loadJsQR);
    expect(opened).toBe(true);
    expect(r).toEqual({ ok: false, error: 'unreadable' });
  });

  it('空文件、解码失败（不是图片、格式不认识）、画不出来：读不出来', async () => {
    expect(await decodeWith(new Blob([]), never, loadJsQR)).toEqual({ ok: false, error: 'unreadable' });
    expect(await decodeWith(new Blob(['not an image']), pngOpener(newTrace()), loadJsQR)).toEqual({ ok: false, error: 'unreadable' });
    let closed = false;
    const broken: Picture = { width: 10, height: 10, render: () => { throw new Error('canvas'); }, close: () => void (closed = true) };
    expect(await decodeWith(new Blob(['x']), async () => broken, loadJsQR)).toEqual({ ok: false, error: 'unreadable' });
    expect(closed).toBe(true);
    const empty: Picture = { width: 0, height: 0, render: () => { throw new Error('不该画'); } };
    expect(await decodeWith(new Blob(['x']), async () => empty, loadJsQR)).toEqual({ ok: false, error: 'unreadable' });
    // 解压炸弹（超像素上限）与识别器抛异常：归类为 unreadable，且正确关闭图片
    let bombClosed = false;
    const bomb: Picture = {
      width: 20000,
      height: 20000,
      render: () => { throw new Error('不该画'); },
      close: () => void (bombClosed = true),
    };
    expect(await decodeWith(new Blob(['x']), async () => bomb, loadJsQR)).toEqual({ ok: false, error: 'unreadable' });
    expect(bombClosed).toBe(true);
    const small: Picture = {
      width: 10,
      height: 10,
      render: (w, h) => ({ data: new Uint8ClampedArray(w * h * 4), width: w, height: h }),
    };
    expect(
      await decodeWith(new Blob(['x']), async () => small, async () => () => { throw new Error('boom'); }),
    ).toEqual({ ok: false, error: 'unreadable' });
  });
});

describe('缩放', () => {
  /** 一张假的大图片：只记下画过的大小；识别函数只在宽度是 want 时认出来 */
  function fake(width: number, height: number, want: number | null) {
    const tr = newTrace();
    const pic: Picture = {
      width,
      height,
      render(w, h) {
        tr.rendered.push([w, h]);
        return { data: new Uint8ClampedArray(w * h * 4), width: w, height: h };
      },
      close: () => void (tr.closed = true),
    };
    const dec: Decoder = (_d, w) => (w === want ? 'ss://found' : null);
    return { tr, open: async () => pic, decoder: async () => dec };
  }

  it('大照片：先 1600，认不出来 800，再 2400；认出来就停', async () => {
    expect(QR_SIDES).toEqual([1600, 800, 2400]);
    let f = fake(4000, 3000, 800);
    expect(await decodeWith(new Blob(['x']), f.open, f.decoder)).toEqual({ ok: true, text: 'ss://found' });
    expect(f.tr.rendered).toEqual([[1600, 1200], [800, 600]]);
    f = fake(4000, 3000, 2400);
    expect(await decodeWith(new Blob(['x']), f.open, f.decoder)).toEqual({ ok: true, text: 'ss://found' });
    expect(f.tr.rendered).toEqual([[1600, 1200], [800, 600], [2400, 1800]]);
    f = fake(3000, 4000, null);
    expect(await decodeWith(new Blob(['x']), f.open, f.decoder)).toEqual({ ok: false, error: 'none' });
    expect(f.tr.rendered).toEqual([[1200, 1600], [600, 800], [1800, 2400]]);
    expect(f.tr.closed).toBe(true);
  });

  it('不放大：比目标小的按原来的大小，同样的大小只试一次', () => {
    expect(sizes(300, 200)).toEqual([[300, 200]]);
    expect(sizes(1200, 900)).toEqual([[1200, 900], [800, 600]]);
    expect(sizes(1800, 1350)).toEqual([[1600, 1200], [800, 600], [1800, 1350]]);
    expect(sizes(1600, 1)).toEqual([[1600, 1], [800, 1]]);
  });
});

describe('按需加载', () => {
  it('qr.ts 不静态引入 jsQR（只在识别时 import()，编译成单独的文件）', () => {
    expect(SOURCE).not.toMatch(/^\s*import\b[^;]*from\s+['"]jsqr['"]/m);
    expect(SOURCE).toMatch(/await import\('jsqr'\)/);
  });
});
