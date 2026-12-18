// 二维码导入（D91，§11.5）：图片在管理员的浏览器里识别，设备只收到识别出来的文字（和粘贴的一样走 import）。
// 识别用 jsQR（纯 JS、自身没有依赖、Apache-2.0，web/THIRD_PARTY_NOTICES），按需加载：只有用户选了图片才下载它
// （单独的一个文件，privweb 和别的文件一样编进去），jsQR 本身不在主文件里。
// CSP 不放宽（§12.4 的 img-src 'self' 不许 blob:、data:）：不经 <img>，createImageBitmap 直接解码文件，
// 画到画布上（不挂在页面上）取像素。手机拍的大照片先缩小（最长边约 1600 像素）再识别，认不出来再换几个尺寸试。
// qr.test.ts 用注入的图片来源和识别函数测这里的逻辑；浏览器里的那一段由端到端测试（sim/tests/ui_e2e.js 的 import_qr）测
export type QrError = 'too_large' | 'unreadable' | 'none';
export type QrResult = { ok: true; text: string } | { ok: false; error: QrError };

/** 图片文件的上限：15 MB。手机的截图在 1–3 MB；相机默认设置拍的照片（1200 万到 4800 万像素的 JPEG、HEIC）一般在
 *  12 MB 以下。再大的多半是 RAW 或者上亿像素的照片，解码出来几百 MB，手机的浏览器容易内存不够。
 *  和粘贴、选文件的 200 KB（文字）是两回事：图片本身不发给设备 */
export const QR_MAX_MB = 15;
export const QR_MAX_BYTES = QR_MAX_MB * 1024 * 1024;
/** 解码后的最大像素数（6400 万像素，覆盖 4800 万像素手机照片并拦截解压炸弹） */
export const QR_MAX_PIXELS = 64_000_000;

/** 识别时把图片缩放到的最长边（像素），按顺序试：先 1600（照片里的二维码一般够清楚，又不太慢）；认不出来，
 *  800（模糊、噪点多的照片缩小以后反而好认）；再 2400（二维码在大照片里只占一小块时，要更多的像素）。
 *  图片本身比目标小就用原来的大小，不放大；同样的大小只试一次 */
export const QR_SIDES = [1600, 800, 2400];

export interface Pixels {
  data: Uint8ClampedArray;
  width: number;
  height: number;
}

/** 解码好的一张图片：原来的大小，和画成某个大小以后的 RGBA 像素 */
export interface Picture {
  width: number;
  height: number;
  render(width: number, height: number): Pixels | Promise<Pixels>;
  close?(): void;
}

/** 在一组像素里找二维码，返回里面的文字（没有就是 null） */
export type Decoder = (data: Uint8ClampedArray, width: number, height: number) => string | null;

/** 按 QR_SIDES 要试的几个大小（宽、高） */
export function sizes(width: number, height: number): [number, number][] {
  const longest = Math.max(width, height);
  const out: [number, number][] = [];
  for (const side of QR_SIDES) {
    const s = Math.min(1, side / longest);
    const wh: [number, number] = [Math.max(1, Math.round(width * s)), Math.max(1, Math.round(height * s))];
    if (!out.some(([w, h]) => w === wh[0] && h === wh[1])) out.push(wh);
  }
  return out;
}

/** 识别一个图片文件。open：解码文件（失败就抛出）；decoder：拿到识别函数（按需加载）。浏览器里用 decodeQr */
export async function decodeWith(file: Blob, open: (f: Blob) => Promise<Picture>, decoder: () => Promise<Decoder>): Promise<QrResult> {
  if (file.size > QR_MAX_BYTES) return { ok: false, error: 'too_large' };
  if (file.size === 0) return { ok: false, error: 'unreadable' };
  let pic: Picture;
  try {
    pic = await open(file);
  } catch {
    return { ok: false, error: 'unreadable' };
  }
  try {
    if (!(pic.width > 0 && pic.height > 0) || pic.width * pic.height > QR_MAX_PIXELS) {
      return { ok: false, error: 'unreadable' };
    }
    const find = await decoder();
    for (const [w, h] of sizes(pic.width, pic.height)) {
      let px: Pixels;
      try {
        px = await pic.render(w, h);
      } catch {
        return { ok: false, error: 'unreadable' };
      }
      let text: string | null;
      try {
        text = find(px.data, px.width, px.height);
      } catch {
        return { ok: false, error: 'unreadable' };
      }
      if (text) return { ok: true, text };
    }
    return { ok: false, error: 'none' };
  } finally {
    pic.close?.();
  }
}

/** 浏览器里解码图片：createImageBitmap 直接读文件（不经 <img>、blob: 地址），画到不挂在页面上的画布上取像素 */
async function openImage(file: Blob): Promise<Picture> {
  const bmp = await createImageBitmap(file);
  return {
    width: bmp.width,
    height: bmp.height,
    render(width, height) {
      const canvas = document.createElement('canvas');
      canvas.width = width;
      canvas.height = height;
      const g = canvas.getContext('2d', { willReadFrequently: true });
      if (!g) throw new Error('canvas');
      g.imageSmoothingEnabled = true;
      g.imageSmoothingQuality = 'high';
      g.drawImage(bmp, 0, 0, width, height);
      return { data: g.getImageData(0, 0, width, height).data, width, height };
    },
    close: () => bmp.close(),
  };
}

/** jsQR，第一次用到时才加载（单独的文件） */
export async function loadJsQR(): Promise<Decoder> {
  const { default: jsQR } = await import('jsqr');
  return (data, width, height) => jsQR(data, width, height, { inversionAttempts: 'attemptBoth' })?.data || null;
}

/** 识别用户选的图片 */
export function decodeQr(file: Blob): Promise<QrResult> {
  return decodeWith(file, openImage, loadJsQR);
}
