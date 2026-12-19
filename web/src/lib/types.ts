// privweb 的 /api/ 回复的样子（privd 的 Response，privweb 只留给界面的字段，DESIGN.md §12.4）

export type State = 'unconfigured' | 'locked' | 'starting' | 'protected' | 'fail_closed' | 'switching' | 'emergency';
export type Method = 'device' | 'passphrase';
export type Lang = 'zh' | 'en';

/** 网页登录（D114，§6.9）。state：checking 正在检测、required 需要登录、none 不需要、unknown 没有回应 */
export interface PortalStatus {
  state: 'checking' | 'required' | 'none' | 'unknown';
  /** 需要登录时查出来的检测地址（"打开登录页"指向它） */
  host?: string;
  /** 登录窗口开着：还剩几秒、给的是哪台设备 */
  window_secs?: number;
  window_ip?: string;
}

/** 经隧道收发的累计字节数（D129，引擎所有连接合计）：down 是下载的，up 是上传的；at_ms 是 privd 取数时的单调时钟 */
export interface TunBytes {
  down: number;
  up: number;
  at_ms: number;
}

export interface Status {
  state: State;
  reason: string;
  line: string | null;
  exit_ip: string | null;
  /** 出口 IP 所属的国家（ISO 3166-1 两个字母，设备上的离线库查的，D127）；查不到是 null */
  exit_country?: string | null;
  /** 经隧道收发的累计字节数（D129）：只在登录以后的状态里，引擎没在跑时没有 */
  tun_bytes?: TunBytes;
  engine_pid: number | null;
  engine_restarts: number;
  /** 紧急断网开着 */
  locked: boolean;
  audit_paused: boolean;
  unlock_method: Method | null;
  uplink_up: boolean;
  /** 上联此刻的地址族（D115，§6.10）：只给 IPv6 时是 ipv6；知道网络的 NAT64 前缀时是 ipv6_nat64 */
  uplink_family?: 'ipv4' | 'ipv6' | 'ipv6_nat64';
  bootstrap: boolean;
  language: Lang | null;
  /** 能不能用设备绑定（要有能用的 TPM 2.0，D81）；不能用的原因（码） */
  device_unlock_available: boolean;
  device_unlock_reason?: string;
  device_key_backend: string;
  /** 最近一次紧急清除没能删掉 TPM 里的设备密钥 */
  device_key_remaining?: boolean;
  /** 正在用的引擎（§14.1）：版本、发布序号、是不是固件自带的 */
  engine?: EngineInfo | null;
  /** 最近一次引擎更新的进度和结果 */
  engine_upgrade?: EngineUpgrade;
  /** 正在运行的固件（§14.2）：版本、发布序号、平台 */
  firmware?: FirmwareInfo | null;
  /** 固件升级的进度和结果；重启以后刚升级过时 state 是 done */
  firmware_upgrade?: FirmwareUpgrade | null;
  /** 设备的时钟（§6.6、D85）：只在登录以后的状态里 */
  clock?: ClockInfo;
  /** 分流规则用到、现在连接失败的线路（D99）：命中这些规则的网站暂时无法访问，别的流量照常 */
  split_down?: string[];
  /** 网段走快速通道的线路（D137）：总览在这条线路旁边显示"快速通道"，只在登录以后的状态里 */
  fast_lines?: string[];
  /** 需要网页登录的上联（D114）：检测的结论和登录窗口，只在登录以后的状态里 */
  portal?: PortalStatus | null;
  /** 检查到的新版本（D97：每天的检查和手动检查写同一份）。没有新版本的那一项不发 */
  updates?: {
    engine?: EngineAvailable;
    firmware?: FirmwareAvailable;
    /** 每一项（engine、firmware）最近一次检查：多久以前（秒）、没成功时的错误码 */
    checks?: Record<string, { ago_secs: number; error?: string }>;
  };
}

/** 一条分流规则（D99，§8.6）：命中任何一个条目的客户端连接走规则的线路 */
export interface SplitRule {
  id: string;
  name: string;
  chain: string;
  domains: string[];
  suffixes: string[];
  keywords: string[];
  cidrs: string[];
}

/** unsynced：开机以来未校准；browser：已按管理员浏览器的时间校准；synced：已经隧道校准 */
export interface ClockInfo {
  state: 'unsynced' | 'browser' | 'synced';
  /** 设备的时间（Unix 毫秒） */
  now: number;
  /** 上次经隧道校准的时间（Unix 毫秒） */
  last_sync: number | null;
  /** 最近一次对时，几个时间来源的结果不一致 */
  disagree: boolean;
  /** 最近一次经隧道对上用的时间源（D136）：自己的服务器（回显地址）还是公共的对时主机。只在 synced 时有 */
  source?: 'echo' | 'hosts';
}

export interface EngineInfo {
  version: string;
  counter: number;
  bundled: boolean;
}

/** downloading、verifying、installing、switching 是进行中；done、rolled_back、failed 是结果 */
export interface EngineUpgrade {
  state: string;
  version: string;
  counter: number;
  error?: string;
  /** 按"安全更新自动安装"的设置自动进行的（D97） */
  auto?: boolean;
}

export interface EngineAvailable {
  version: string;
  counter: number;
  size: number;
  /** 安全更新（D97） */
  security: boolean;
}

export interface FirmwareInfo {
  version: string;
  counter: number;
  platform: string;
  /** 不能在线安装固件的型号（没有备用分区）：有新版本时只提示，由用户手动刷写 */
  manual?: boolean;
}

/** downloading、verifying、checking、installing 是进行中；failed 是结果；done：重启以后，已升级到 version */
export interface FirmwareUpgrade {
  state: string;
  version: string;
  counter: number;
  error?: string;
}

export interface FirmwareAvailable {
  version: string;
  counter: number;
  size: number;
  /** 安全更新（D97） */
  security: boolean;
}

export interface PublicStatus {
  state: State;
  reason: string;
  initialized: boolean;
  unlock_method: Method | null;
  uplink_up: boolean;
  bootstrap: boolean;
  locked: boolean;
  language: Lang | null;
  device_unlock_available: boolean;
  device_unlock_reason: string;
  device_key_remaining: boolean;
}

export interface NodeRef {
  id: string;
  name: string;
  protocol: string;
}

export interface IssueView {
  level: 'error' | 'warning' | 'notice';
  code: string;
}

export interface HopView {
  group: string;
  group_name: string;
  selected: NodeRef | null;
}

export interface ChainView {
  id: string;
  name: string;
  hops: HopView[];
  issues: IssueView[];
  /** 指定使用这条线路的设备数（D148），没有时不带 */
  devices?: number;
}

export interface NodeView {
  id: string;
  name: string;
  protocol: string;
  host: string;
  port: number;
  alive: boolean | null;
  latency_ms: number | null;
  /** 开着 ECH 时的公共名称（D117）；配置无效时是空串 */
  ech?: string | null;
  /** 实测出口（D127）：最近一次测通时的出口 IP、国家（两个字母）、时间（Unix 秒）；没测过是 null */
  exit_ip: string | null;
  exit_country: string | null;
  measured_at: number | null;
  /** 最近一次没测通（之前测通过的话上面三项还是那一次的） */
  exit_failed: boolean;
}

export interface UserInfo {
  upload: number | null;
  download: number | null;
  total: number | null;
  expire: number | null;
}

/** 订阅上次定时检查的结果（D89，只在设备内存里） */
export type SubOutcome = 'unchanged' | 'applied' | 'unpinned' | 'rolled_back' | 'kept' | 'held' | 'conflict' | 'aborted';

export interface SubCheck {
  /** 多少秒以前 */
  ago_secs: number;
  outcome: SubOutcome;
  /** 失败、等待确认的原因（码） */
  codes?: string[];
  /** 有变更等待确认：用户点开后走手动更新的预览和确认 */
  held: boolean;
}

export interface SubscriptionView {
  id: string;
  name: string;
  host: string;
  updated: number | null;
  userinfo: UserInfo | null;
  /** 定时更新开着（D89） */
  auto_update: boolean;
  check: SubCheck | null;
}

export type Policy = 'manual' | 'failover' | 'latency' | 'rotate';

export interface GroupView {
  id: string;
  name: string;
  policy: Policy;
  pinned: NodeRef | null;
  in_use: NodeRef | null;
  nodes: NodeView[];
  subscription: SubscriptionView | null;
  /** 只用实测从这些国家出去的节点（D127）；手动固定了节点时不生效 */
  exit_countries: string[];
}

export interface UplinkView {
  dev: string;
  mode: 'dhcp' | 'static' | 'pppoe';
  address: string | null;
  gateway: string | null;
  username: string | null;
  up: boolean;
}

export interface WifiView {
  radio: boolean;
  ssid: string | null;
  setup: boolean;
  /** 这个镜像的设置用 WiFi 是公开的（D93）：setup 也为真时，向导必须换掉 WiFi */
  setup_wifi_public: boolean;
  compat: boolean;
  applying: boolean;
  awaiting_confirm: boolean;
  notice: string | null;
  /** 射频上的国家代码（W1，D125） */
  country: string | null;
  /** 可以选的国家代码（设备里无线监管数据库的清单） */
  countries: string[];
  /** 每个射频（W2） */
  radios: WifiRadio[];
}

/** 一个射频（D125）：channel 为 null 是自动 */
export interface WifiRadio {
  name: string;
  band: '2g' | '5g' | '6g';
  on: boolean;
  channel: number | null;
  width: number;
  widths: number[];
  channels: number[];
  /** 其中开始发射之前要先检测雷达的 */
  dfs: number[];
}

/** wifi_join 的回复（W4）：加入 WiFi 的二维码要的 */
export interface WifiJoin {
  ssid: string;
  password: string;
  encryption: string;
}

/** WiFi 上联（§6.8）：记住的网络（不带密码）、客户端接口此刻要连的网络、最近一次"连接"的结果 */
export interface WlupView {
  /** 这台设备能做 WiFi 上联（两个射频） */
  available: boolean;
  in_use: boolean;
  networks: { ssid: string; hidden: boolean; open: boolean }[];
  current: string | null;
  band: string | null;
  connected: boolean;
  /** dBm */
  signal: number | null;
  connecting: string | null;
  /** error 为 null：连上了；否则是原因码 */
  last: { ssid: string; error: string | null } | null;
}

/** 被动扫描列出的网络：按名称和加密方式合并，按信号从强到弱 */
export interface ScanNet {
  ssid: string;
  security: 'open' | 'psk' | 'sae' | 'psk-sae' | 'wpa1' | 'wep' | 'enterprise';
  supported: boolean;
  signal: number;
  bands: string[];
}

/** 物理口的隔离状态（§7.3，D107）：held 时口上接着另一台路由器或光猫，signal 是看到的报文 */
export interface PortView {
  dev: string;
  state: 'idle' | 'uplink' | 'checking' | 'open' | 'held';
  signal?: 'dhcp_server' | 'dhcpv6_server' | 'router_advert' | 'pppoe';
}

export interface View {
  status: Status;
  unlock_method: Method | null;
  configured: boolean;
  mode: 'global' | 'per-segment' | null;
  active_chain: string | null;
  /** 本机流量（订阅、对时、升级）现在走的线路：全局模式下就是当前线路（§8.2） */
  system_chain: string | null;
  chains: ChainView[];
  groups: GroupView[];
  uplinks: UplinkView[];
  segments: { id: string; index: number; name: string; chain: string | null; mgmt: boolean }[];
  wifi: WifiView | null;
  /** 物理口（上联口和有线客户端口）此刻的状态 */
  ports?: PortView[];
  /** WiFi 上联；平台没有 WiFi 上联接口时是 null */
  wlup?: WlupView | null;
  /** 分流规则，按匹配的顺序（D99）。空的条目类别不发（用 split.ts 的 rulesOf 补齐） */
  split_rules?: Partial<SplitRule>[];
  /** 隧道程序的安全更新自动安装（D97，默认关） */
  auto_update?: { security: boolean };
  /** 能不能重新生成上联 MAC（D130，真固件上才能）。MAC 本身不给 */
  mac_renew?: boolean;
  /** 在线设备的台数（D131）：最近 5 分钟往路由器或者经网桥发过帧的 MAC，不算拉黑了的 */
  devices_online?: number;
  /** 设了自己服务器的回显地址没有（D136）。地址本身不给（可能带令牌） */
  echo?: boolean;
}

export interface Ref {
  kind: string;
  id: string;
}

export interface Issue {
  level: 'error' | 'warning' | 'notice';
  code: string;
  object: string;
  detail?: string;
}

export interface PreviewNode {
  id: string;
  name: string;
  protocol: string;
  host: string;
  port: number;
  /** 开着 ECH 时的公共名称（D117） */
  ech?: string;
}

export interface Skipped {
  name: string;
  reason: string;
}

export interface ImportPreview {
  format: string;
  group: string;
  chain: string | null;
  subscription: string | null;
  added: PreviewNode[];
  removed: PreviewNode[];
  unchanged: number;
  skipped: Skipped[];
  userinfo: UserInfo | null;
  issues: Issue[];
  applied: boolean;
  unpinned?: boolean;
  /** 更新订阅时：地址换了的节点（带域名的节点重新解析出的地址和原来的没有交集） */
  readdressed?: PreviewNode[];
  /** 更新订阅时：节点有变化，应用才有意义 */
  changed?: boolean;
  /** 更新订阅时：订阅里还有、用户删掉了的节点个数（保持删除） */
  still_deleted?: number;
  /** 按"应用"时预览已经失效：重新获取了订阅，这是新的预览，没有应用，要再确认一次 */
  refetched?: boolean;
  /** 给用户的一句说明（码）：例如只导入了只做内层的节点，要加到某条线路后面（inner_only_added，D121） */
  notice?: string | null;
}

export interface BootstrapPlan {
  names: string[];
  fetch: { host: string; port: number } | null;
  resolve_subscription_hosts: boolean;
  /** 开着 ECH、没给配置的节点：只经加密解析查这些名字的 ECH 配置（D117） */
  ech_names?: string[];
  doh: string[];
  plain_dns: string[];
  /** 上联只给 IPv6：不知道 NAT64 前缀时 doh 是空的，直接用 plain_dns */
  ipv6_only?: boolean;
  window_secs: number;
}

export interface Reply {
  ok: boolean;
  /** HTTP 状态；0 是根本没连上 */
  http: number;
  error?: string;
  status?: Status;
  public_status?: PublicStatus;
  view?: View;
  id?: string;
  refs?: Ref[];
  issues?: Issue[];
  rolled_back?: boolean;
  import?: ImportPreview;
  skipped?: Skipped[];
  bootstrap?: BootstrapPlan;
  wifi?: { applies_in_secs: number; confirm_within_secs: number };
  /** wifi_join：加入 WiFi 的二维码要的名称和密码（W4） */
  wifi_join?: WifiJoin;
  sha256?: string;
  /** engine_check：有新版本时是它，已是最新时是 null */
  engine_check?: { available: EngineAvailable | null };
  /** firmware_check：有新固件时是它，已是最新时是 null */
  firmware_check?: { available: FirmwareAvailable | null };
  wlup_scan?: ScanNet[];
  /** devices：在线设备和拉黑名单（D131） */
  devices?: DevicesView;
  /** backup_export：用管理员密码加密的备份文件，base64（D133） */
  backup?: string;
  /** backup_restore：备份里有多少节点、线路……（D133） */
  backup_summary?: BackupSummary;
}

/** 恢复前的摘要（D133）：只有数量 */
export interface BackupSummary {
  nodes: number;
  chains: number;
  subscriptions: number;
  split_rules: number;
  devices: number;
}

/** 设备页上的一台在线设备（D131）。up、down：这次在线以来经路由器的字节数 */
export interface OnlineDevice {
  mac: string;
  name?: string;
  link: 'wifi' | 'wired';
  ipv4?: string;
  up: number;
  down: number;
  /** 管理界面就是经这台设备打开的 */
  this?: boolean;
  /** 指定的线路（D148）；没有就跟随当前线路 */
  chain?: string;
}

export interface BlockedDevice {
  mac: string;
  name?: string;
}

/** 指定了线路、现在离线的设备（D148） */
export interface AssignedDevice {
  mac: string;
  name?: string;
  chain: string;
}

export interface DevicesView {
  online: OnlineDevice[];
  blocked: BlockedDevice[];
  assigned: AssignedDevice[];
}
