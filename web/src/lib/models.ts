// 平台名（firmware/platforms/ 的文件名）→ 给人看的型号名，手动刷写固件的说明用（D153）。
// 只列不能在线安装固件的平台；没列的显示平台名
const MODELS: Record<string, string> = {
  'mediatek-filogic-glinet_gl-mt6000': 'GL.iNet Flint 2 (GL-MT6000)',
};

export const modelName = (platform: string): string => MODELS[platform] ?? platform;
