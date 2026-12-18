// 设置用 WiFi 是公开的（D93，§6.5）：官方发布的镜像带一组固定、公开写明的设置用 WiFi，视图里 setup_wifi_public 为真
// （构建时 SETUP_WIFI_PUBLIC=1）。设备还在用它时，向导第 2 步必须换掉 WiFi：不提供"保留当前设置"，写明原因；改过以后
// 5 分钟里没人从新 WiFi 连回来、设备改回了设置用 WiFi，向导回到这一步，规则不变。这是界面上的默认做法，不是安全边界：
// privd 不因此拒绝任何请求。WifiForm、Wizard 用，setupwifi.test.ts 测
import type { WifiView } from './types';

type W = WifiView | null | undefined;

/** 有射频、现在还是设置用 WiFi，而且这个镜像的设置用 WiFi 是公开的：隐藏"保留当前设置"，提示换掉 */
export function onPublicSetup(w: W): boolean {
  return !!w && w.radio && w.setup && w.setup_wifi_public;
}

/** 同上，而且没有正在生效、等确认的修改：必须换掉。刚发出修改的两秒（applying）和等确认的时候不算 */
export function mustChange(w: W): boolean {
  return onPublicSetup(w) && !w!.applying && !w!.awaiting_confirm;
}

/** 发出的修改没有留下：设备改回了原来的 WiFi（wifi_reverted），或者没能生效（wifi_apply_failed）。
 *  提示一直留到下一次修改，所以只能用发出修改以后才问到的视图来判断（app.viewAskedAt） */
export function changeUndone(w: W): boolean {
  return !!w && !w.applying && !w.awaiting_confirm && (w.notice === 'wifi_reverted' || w.notice === 'wifi_apply_failed');
}
