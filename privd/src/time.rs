//! 时间（DESIGN.md §6.6、D85）里不碰系统的部分：构建时间和对时主机、时钟的下限、HTTP 的 Date 头、
//! 对时结果的多数规则。privd（daemon/clock.rs）和 privparse（parse/time.rs）都用。
//!
//! 时间都是 Unix 毫秒（i64），Date 头只精确到秒。

include!(concat!(env!("OUT_DIR"), "/time_info.rs"));

/// 构建时间（毫秒）
pub const BUILD_TIME_MS: i64 = BUILD_TIME * 1000;
/// "构建时间 + 10 年"：保存的时间超过它算损坏；浏览器给的时间、经隧道对时的结果也不能超过它
pub const MAX_AHEAD_MS: i64 = 10 * 366 * 86_400_000;
/// 几个样本的时间相差在这个范围以内算一致
pub const AGREE_MS: i64 = 10_000;
/// 相差这么多以上才调时钟（Date 头只精确到秒）
pub const STEP_MIN_MS: i64 = 2_000;

/// 保存的时间（上次对时成功以后写下的）还能不能用：超过"构建时间 + 10 年"的算损坏
pub fn saved_ok(saved_ms: i64, build_ms: i64) -> bool {
    saved_ms <= build_ms + MAX_AHEAD_MS
}

/// 构建时间和保存的时间（能用的话）里大的那个
pub fn floor_ms(build_ms: i64, saved_ms: Option<i64>) -> i64 {
    saved_ms.filter(|s| saved_ok(*s, build_ms)).map_or(build_ms, |s| s.max(build_ms))
}

/// 保存的时间（固件里是 /etc/mask/time，D85）。两个值，来源不同，用处不同：
/// - `latest`：最近一次保存的时间，不论是经隧道对上的还是按浏览器校准的。只用作开机时时钟的起点
/// - `tunnel`：最近一次在"经隧道对上"的状态下保存的时间。只有它能当核对经隧道样本的下限
///   （按服务器说的时间核对证书时，服务器说的时间不能早于它）。浏览器给的时间不进这里：
///   浏览器的钟快了几年，按它校准以后，诚实的对时主机说的真实时间也不会因为"早于下限"被拒绝
///
/// 文件格式：第一行是 `latest`（Unix 秒），第二行是 `tunnel <Unix 秒>`（从来没经隧道对上过就没有这一行）。
/// 旧的文件只有一个值、不知道来源：只当 `latest`（开机的起点），不当核对样本的下限
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Saved {
    pub latest_ms: Option<i64>,
    pub tunnel_ms: Option<i64>,
}

impl Saved {
    pub fn parse(text: &str) -> Saved {
        let secs = |v: &str| v.trim().parse::<i64>().ok().and_then(|s| s.checked_mul(1000));
        let mut lines = text.lines();
        let latest_ms = lines.next().and_then(secs);
        let tunnel_ms = lines.find_map(|l| l.strip_prefix("tunnel ")).and_then(secs);
        Saved { latest_ms, tunnel_ms }
    }

    pub fn format(&self) -> String {
        let mut out = String::new();
        if let Some(l) = self.latest_ms {
            out.push_str(&format!("{}\n", l.div_euclid(1000)));
            if let Some(t) = self.tunnel_ms {
                out.push_str(&format!("tunnel {}\n", t.div_euclid(1000)));
            }
        }
        out
    }

    /// 开机时时钟的起点：max(构建时间, 最近一次保存的时间)
    pub fn start_floor(&self, build_ms: i64) -> i64 {
        floor_ms(build_ms, self.latest_ms)
    }

    /// 核对经隧道样本的下限：max(构建时间, 最近一次经隧道对上时保存的时间)
    pub fn tunnel_floor(&self, build_ms: i64) -> i64 {
        floor_ms(build_ms, self.tunnel_ms)
    }

    /// 现在保存：经隧道对上的（tunnel 为真）两个值都更新（tunnel 单调不减，防止回拨）；按浏览器校准的只更新 latest
    pub fn saved_now(&self, now_ms: i64, tunnel: bool) -> Saved {
        Saved {
            latest_ms: Some(now_ms),
            tunnel_ms: if tunnel { Some(self.tunnel_ms.map_or(now_ms, |t| t.max(now_ms))) } else { self.tunnel_ms },
        }
    }
}

/// 浏览器给的时间能不能用：[构建时间, 构建时间 + 10 年]
pub fn browser_ok(unix_ms: i64, build_ms: i64) -> bool {
    (build_ms..=build_ms + MAX_AHEAD_MS).contains(&unix_ms)
}

/// 公历日期到 Unix 天数（Howard Hinnant 的 days_from_civil）
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn month(name: &str) -> Option<i64> {
    const M: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    M.iter().position(|m| m.eq_ignore_ascii_case(name)).map(|i| i as i64 + 1)
}

fn hms(s: &str) -> Option<i64> {
    let mut it = s.split(':');
    let (h, m, sec) =
        (it.next()?.parse::<u32>().ok()?, it.next()?.parse::<u32>().ok()?, it.next()?.parse::<u32>().ok()?);
    if it.next().is_some() || h > 23 || m > 59 || sec > 60 {
        return None;
    }
    Some(h as i64 * 3600 + m as i64 * 60 + sec as i64)
}

fn civil(y: i64, mon: i64, d: i64, secs: i64) -> Option<i64> {
    if !(1970..=9999).contains(&y) || !(1..=31).contains(&d) {
        return None;
    }
    Some(days_from_civil(y, mon, d) * 86_400 + secs)
}

/// HTTP 的 Date 头（RFC 9110 §5.6.7）：IMF-fixdate（`Sun, 06 Nov 1994 08:49:37 GMT`），
/// 以及接收方也要认的两种旧写法（RFC 850：`Sunday, 06-Nov-94 08:49:37 GMT`；asctime：`Sun Nov  6 08:49:37 1994`）。
/// 返回 Unix 秒
pub fn parse_http_date(s: &str) -> Option<i64> {
    let p: Vec<&str> = s.split_whitespace().collect();
    match p.as_slice() {
        [_wd, d, mon, y, t, "GMT"] if _wd.ends_with(',') => {
            civil(y.parse::<u32>().ok()? as i64, month(mon)?, d.parse::<u32>().ok()? as i64, hms(t)?)
        }
        [_wd, dmy, t, "GMT"] if _wd.ends_with(',') => {
            let mut it = dmy.split('-');
            let (d, mon, y) =
                (it.next()?.parse::<u32>().ok()? as i64, month(it.next()?)?, it.next()?.parse::<u32>().ok()? as i64);
            if it.next().is_some() {
                return None;
            }
            // 两位的年份：按 RFC 9110，比现在晚 50 年以上的算上个世纪；这里只会是 1970 以后
            let y = if y < 70 {
                2000 + y
            } else if y < 100 {
                1900 + y
            } else {
                y
            };
            civil(y, mon, d, hms(t)?)
        }
        [_wd, mon, d, t, y] => {
            civil(y.parse::<u32>().ok()? as i64, month(mon)?, d.parse::<u32>().ok()? as i64, hms(t)?)
        }
        _ => None,
    }
}

/// 一个对时样本：这台主机的时间比本机快多少（毫秒），证书是不是按服务器自己说的时间才核对得过（self_dated）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sample {
    pub offset_ms: i64,
    pub self_dated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// 调整这么多；用了几个一致的样本，是不是 self_dated 的样本
    Accept { offset_ms: i64, agreeing: usize, self_dated: bool },
    /// 有两个以上的回答，但凑不出一致的多数
    Disagree,
    /// 能用的回答不到两个
    TooFew,
    /// 一致的结果早于构建时间：不接受
    BeforeBuild,
    /// 一致的结果晚于"构建时间 + 10 年"：不接受（和浏览器给的时间、保存的时间同一个上限）
    AfterLimit,
}

/// 多数规则（D85）：
/// - 只要有一个样本按本机时钟核对证书通过，就只看这样的样本；都没有时才用 self_dated 的
/// - 至少两个样本相差在 10 秒以内，而且它们占这些样本的多数，才接受；结果取这几个的中位数
/// - 结果（本机时间加上调整）早于构建时间、晚于"构建时间 + 10 年"的不接受
pub fn quorum(samples: &[Sample], now_ms: i64, build_ms: i64) -> Verdict {
    quorum_with_floor(samples, now_ms, build_ms, build_ms)
}

/// 同 `quorum`，并强制结果不早于 `floor_ms`（如最近一次经隧道对上时保存的下限），防止被回拨至旧日期
pub fn quorum_with_floor(samples: &[Sample], now_ms: i64, build_ms: i64, floor_ms: i64) -> Verdict {
    let at_now: Vec<i64> = samples.iter().filter(|s| !s.self_dated).map(|s| s.offset_ms).collect();
    let (mut pool, self_dated) = if at_now.is_empty() {
        (samples.iter().map(|s| s.offset_ms).collect::<Vec<_>>(), true)
    } else {
        (at_now, false)
    };
    if pool.len() < 2 {
        return Verdict::TooFew;
    }
    pool.sort_unstable();
    // 排好序以后找相差不超过 AGREE_MS、样本最多的一段（用 i128 差值避免 i64 极端值溢出）
    let (mut best, mut start) = ((0usize, 0usize), 0usize);
    for end in 0..pool.len() {
        while (pool[end] as i128) - (pool[start] as i128) > AGREE_MS as i128 {
            start += 1;
        }
        if end + 1 - start > best.1 - best.0 {
            best = (start, end + 1);
        }
    }
    let group = &pool[best.0..best.1];
    if group.len() < 2 || group.len() * 2 <= pool.len() {
        return Verdict::Disagree;
    }
    let n = group.len();
    let offset_ms = if n % 2 == 1 {
        group[n / 2]
    } else {
        let (a, b) = (group[n / 2 - 1], group[n / 2]);
        a + (b - a) / 2
    };
    let result = now_ms.saturating_add(offset_ms);
    if result < build_ms.max(floor_ms) {
        return Verdict::BeforeBuild;
    }
    if result > build_ms.saturating_add(MAX_AHEAD_MS) {
        return Verdict::AfterLimit;
    }
    Verdict::Accept { offset_ms, agreeing: n, self_dated }
}

/// 自己的回显地址给的时间（D136）：只有这一个样本，不用凑多数；范围和多数规则采用的结果一样
/// （不早于构建时间和 `floor_ms`，不晚于"构建时间 + 10 年"）
pub fn single(offset_ms: i64, now_ms: i64, build_ms: i64, floor_ms: i64) -> Verdict {
    let result = now_ms.saturating_add(offset_ms);
    if result < build_ms.max(floor_ms) {
        return Verdict::BeforeBuild;
    }
    if result > build_ms.saturating_add(MAX_AHEAD_MS) {
        return Verdict::AfterLimit;
    }
    Verdict::Accept { offset_ms, agreeing: 1, self_dated: false }
}

/// 一个 Date 头说的时间（那一秒的中间）比本机快多少：服务器生成响应的时刻按发出请求和收到回答的中点算
pub fn date_offset(date_unix_s: i64, sent_ms: i64, received_ms: i64) -> i64 {
    let mid = sent_ms + (received_ms - sent_ms) / 2;
    date_unix_s.saturating_mul(1000).saturating_add(500).saturating_sub(mid)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUILD: i64 = 1_790_000_000_000;

    #[test]
    fn single_sample_bounds() {
        let now = BUILD + 86_400_000;
        assert_eq!(
            single(3_000, now, BUILD, BUILD),
            Verdict::Accept { offset_ms: 3_000, agreeing: 1, self_dated: false }
        );
        // 往回调也行，只要不早于下限
        assert!(matches!(single(-80_000_000, now, BUILD, BUILD), Verdict::Accept { .. }));
        assert_eq!(single(-86_400_001, now, BUILD, BUILD), Verdict::BeforeBuild);
        assert_eq!(single(-1_000, now, BUILD, now), Verdict::BeforeBuild);
        assert_eq!(single(MAX_AHEAD_MS, now, BUILD, BUILD), Verdict::AfterLimit);
        assert_eq!(single(i64::MAX, now, BUILD, BUILD), Verdict::AfterLimit);
        assert_eq!(single(i64::MIN, now, BUILD, BUILD), Verdict::BeforeBuild);
    }

    #[test]
    fn date_offset_uses_the_middle() {
        // 本机 1000.000 发出、1000.400 收到，Date 说 1003 秒：服务器那一秒的中间 1003.5，本机的中点 1000.2
        assert_eq!(date_offset(1003, 1_000_000, 1_000_400), 3_300);
        assert_eq!(date_offset(1000, 1_000_000, 1_000_000), 500);
        assert_eq!(date_offset(i64::MAX, 0, 0), i64::MAX);
    }
    const NOW: i64 = BUILD + 86_400_000;

    fn s(offset_ms: i64) -> Sample {
        Sample { offset_ms, self_dated: false }
    }

    fn sd(offset_ms: i64) -> Sample {
        Sample { offset_ms, self_dated: true }
    }

    #[test]
    fn three_agree() {
        assert_eq!(
            quorum(&[s(5_000), s(5_400), s(4_800)], NOW, BUILD),
            Verdict::Accept { offset_ms: 5_000, agreeing: 3, self_dated: false }
        );
    }

    #[test]
    fn one_liar_among_three() {
        assert_eq!(
            quorum(&[s(-3_600_000), s(1_000), s(1_500)], NOW, BUILD),
            Verdict::Accept { offset_ms: 1_250, agreeing: 2, self_dated: false }
        );
    }

    #[test]
    fn two_disagreeing_or_too_few() {
        assert_eq!(quorum(&[s(0), s(3_600_000)], NOW, BUILD), Verdict::Disagree);
        assert_eq!(quorum(&[s(0), s(60_000), s(120_000)], NOW, BUILD), Verdict::Disagree);
        assert_eq!(quorum(&[s(0)], NOW, BUILD), Verdict::TooFew);
        assert_eq!(quorum(&[], NOW, BUILD), Verdict::TooFew);
        // 两个一致、两个不一致：2 不是 4 的多数
        assert_eq!(quorum(&[s(0), s(1_000), s(500_000), s(900_000)], NOW, BUILD), Verdict::Disagree);
        // 正好 10 秒算一致，多 1 毫秒不算
        assert!(matches!(quorum(&[s(0), s(10_000)], NOW, BUILD), Verdict::Accept { .. }));
        assert_eq!(quorum(&[s(0), s(10_001)], NOW, BUILD), Verdict::Disagree);
    }

    #[test]
    fn self_dated_only_when_nothing_verifies_at_the_local_clock() {
        // 有按本机时钟核对通过的：只看它们（一个不够），self_dated 的不算
        assert_eq!(quorum(&[s(0), sd(5 * 365 * 86_400_000), sd(5 * 365 * 86_400_000)], NOW, BUILD), Verdict::TooFew);
        assert!(matches!(
            quorum(&[s(100), s(200), sd(-9_000_000)], NOW, BUILD),
            Verdict::Accept { offset_ms: 150, self_dated: false, .. }
        ));
        // 都是 self_dated 的（时钟差了几年，证书都对不上）：用它们，结果照样要多数
        let years = 3 * 365 * 86_400_000;
        assert_eq!(
            quorum(&[sd(years), sd(years + 900), sd(years - 3_600_000)], NOW - years, BUILD - years),
            Verdict::Accept { offset_ms: years + 450, agreeing: 2, self_dated: true }
        );
        assert_eq!(quorum(&[sd(0), sd(3_600_000)], NOW, BUILD), Verdict::Disagree);
    }

    #[test]
    fn result_before_build_time_is_refused() {
        let back = -5 * 365 * 86_400_000;
        assert_eq!(quorum(&[s(back), s(back + 1_000), s(back - 1_000)], NOW, BUILD), Verdict::BeforeBuild);
        // 往回调整、但不早于构建时间：可以（D63：错的未来时间不能把设备锁死）
        let ahead = NOW + 4 * 365 * 86_400_000;
        assert!(matches!(
            quorum(&[s(NOW - ahead), s(NOW - ahead + 300)], ahead, BUILD),
            Verdict::Accept { offset_ms, .. } if ahead + offset_ms >= BUILD && offset_ms < 0
        ));
    }

    #[test]
    fn result_after_the_upper_bound_is_refused() {
        // 结果晚于"构建时间 + 10 年"：不接受；正好在上限上可以
        let far = BUILD + MAX_AHEAD_MS - NOW;
        assert_eq!(quorum(&[s(far + 1), s(far + 2), s(far + 3)], NOW, BUILD), Verdict::AfterLimit);
        assert!(matches!(quorum(&[s(far), s(far)], NOW, BUILD), Verdict::Accept { .. }));
        assert_eq!(quorum(&[sd(far + 60_000), sd(far + 61_000)], NOW, BUILD), Verdict::AfterLimit);
    }

    #[test]
    fn saved_file_and_the_two_floors() {
        let day = 86_400_000;
        // 经隧道对上以后保存：两个值都是现在
        let s0 = Saved::default().saved_now(BUILD + day, true);
        assert_eq!(s0, Saved { latest_ms: Some(BUILD + day), tunnel_ms: Some(BUILD + day) });
        assert_eq!(Saved::parse(&s0.format()), s0);
        // 之后按快了 5 年的浏览器校准、保存：开机的起点跟着浏览器，核对样本的下限还是上次经隧道对上的时间
        let s1 = s0.saved_now(BUILD + 5 * 365 * day, false);
        assert_eq!(s1.start_floor(BUILD), BUILD + 5 * 365 * day);
        assert_eq!(s1.tunnel_floor(BUILD), BUILD + day);
        assert_eq!(Saved::parse(&s1.format()), s1);
        assert_eq!(s1.format(), format!("{}\ntunnel {}\n", (BUILD + 5 * 365 * day) / 1000, (BUILD + day) / 1000));
        // 从来没经隧道对上过：核对样本的下限就是构建时间
        let s2 = Saved::default().saved_now(BUILD + 3 * day, false);
        assert_eq!((s2.start_floor(BUILD), s2.tunnel_floor(BUILD)), (BUILD + 3 * day, BUILD));
        // 旧的单值文件：不知道来源，只当开机的起点
        let old = Saved::parse("1790086400\n");
        assert_eq!(old, Saved { latest_ms: Some(1_790_086_400_000), tunnel_ms: None });
        assert_eq!(old.tunnel_floor(BUILD), BUILD);
        // 损坏的值（超过构建时间 + 10 年、不是数字）不用
        let bad = Saved::parse(&format!(
            "{}\ntunnel {}\n",
            (BUILD + MAX_AHEAD_MS) / 1000 + 1,
            (BUILD + MAX_AHEAD_MS) / 1000 + 1
        ));
        assert_eq!((bad.start_floor(BUILD), bad.tunnel_floor(BUILD)), (BUILD, BUILD));
        assert_eq!(Saved::parse("garbage\ntunnel x\n"), Saved::default());
        assert_eq!(Saved::parse(""), Saved::default());
        assert_eq!(Saved::default().format(), "");
    }

    #[test]
    fn floor_and_saved_bounds() {
        assert_eq!(floor_ms(BUILD, None), BUILD);
        assert_eq!(floor_ms(BUILD, Some(BUILD - 1)), BUILD, "比构建时间早的保存值不降低下限");
        assert_eq!(floor_ms(BUILD, Some(BUILD + 86_400_000)), BUILD + 86_400_000);
        assert_eq!(floor_ms(BUILD, Some(BUILD + MAX_AHEAD_MS)), BUILD + MAX_AHEAD_MS);
        assert_eq!(floor_ms(BUILD, Some(BUILD + MAX_AHEAD_MS + 1)), BUILD, "超过构建时间 + 10 年的保存值算损坏");
        assert!(saved_ok(BUILD + MAX_AHEAD_MS, BUILD) && !saved_ok(BUILD + MAX_AHEAD_MS + 1, BUILD));
        assert!(browser_ok(BUILD, BUILD) && browser_ok(BUILD + MAX_AHEAD_MS, BUILD));
        assert!(!browser_ok(BUILD - 1, BUILD) && !browser_ok(BUILD + MAX_AHEAD_MS + 1, BUILD));
        const { assert!(MAX_AHEAD_MS >= 10 * 365 * 86_400_000) };
    }

    #[test]
    fn http_dates() {
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784_111_777));
        assert_eq!(parse_http_date("Sunday, 06-Nov-94 08:49:37 GMT"), Some(784_111_777));
        assert_eq!(parse_http_date("Sun Nov  6 08:49:37 1994"), Some(784_111_777));
        assert_eq!(parse_http_date("Sat, 21 Nov 2026 12:00:00 GMT"), Some(1_795_262_400));
        assert_eq!(parse_http_date("Thu, 29 Feb 2024 23:59:59 GMT"), Some(1_709_251_199));
        for bad in [
            "",
            "Sun, 06 Nov 1994 08:49:37 UTC",
            "Sun, 06 Foo 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 25:00:00 GMT",
            "Sun, 32 Nov 1994 08:49:37 GMT",
            "1700000000",
            "Sun, 06 Nov 1994 08:49 GMT",
        ] {
            assert_eq!(parse_http_date(bad), None, "{bad}");
        }
    }

    #[test]
    fn built_in_hosts() {
        assert!(TIME_HOSTS.len() >= 4);
        const { assert!(BUILD_TIME > 1_700_000_000) };
    }
}
