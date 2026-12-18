// 配置备份（S-2，D133，DESIGN.md §12.2"配置备份的做法"）：浏览器这边只搬运文件。加密、解密都在路由器上，
// 这里拿到的、发出去的都是已经用管理员密码加密的文件（base64）

/** 备份文件的上限（和 privd 的 backup::MAX_BYTES 一样）：大了不发，直接提示 */
export const MAX_BACKUP = 2 * 1024 * 1024;

export function toBase64(b: Uint8Array): string {
  let s = '';
  // 分段转：一次展开太多参数会超出调用栈
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
}

export function fromBase64(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** 下载的文件名：lynhold-backup-年-月-日.bin（浏览器的本地日期） */
export function backupName(d: Date): string {
  const p = (n: number) => String(n).padStart(2, '0');
  return `lynhold-backup-${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}.bin`;
}

/** 把路由器给的备份存成文件：内存里的 Blob，经一个临时链接下载，不经过网络 */
export function saveBackup(b64: string, now = new Date()): void {
  const url = URL.createObjectURL(new Blob([fromBase64(b64) as BlobPart], { type: 'application/octet-stream' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = backupName(now);
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}
