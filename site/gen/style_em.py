"""E · 手机版（390 宽）。和桌面版 E 同一套颜色、文案和图形语言，两张动态图改成竖向：
首屏：上面一排设备，明文往下汇成一条进 mask；机身底下出来一条加密隧道，走进入口服务器。
断网保护：明文从上往下排队进 mask，断开时停在门口。所有动画都是 CSS 关键帧（和状态卡片同一个时钟）。
渲染图 e_phone：1170×960，近正面略俯视；下面的坐标（源图像素）是从透明通道量出来的。"""
import json
from pathlib import Path
from common import C, svg, gicon, page, IMG
from style_e import (tl_node, tl_seg, tl_chip, TL_CSS, SOFT, INK, DM, DF, AC, ACS, LN, FONTS, DEVS, TEAL, TEAL2, LTEAL, LTEAL_B, LTEAL_T,
                     _bez, _hex, _pill, sh, T_B, T_R, PG, _blocked, party_views, WHO_LABEL)

W = 390
HERO_ORDER = [0, 4, 2, 1, 3]                         # 出现的顺序（已穷举检查：这个顺序互不重叠，左右交替）
H = 8215

CSS = """body{margin:0;background:#FFFFFF}
.E{min-height:%(H)spx;display:flex;flex-direction:column;background:#FFFFFF;color:#1F2937;font-family:Inter,'Noto Sans SC',system-ui,sans-serif;font-size:16px;line-height:26px;overflow-x:hidden}
.E a{color:inherit}
.w{width:100%%;box-sizing:border-box;padding:0 16px}
.dm{color:#4B5563}
.sec{padding:64px 0}
.soft{background:#F3F4F6}
.eb{margin:0;display:inline-flex;align-items:center;gap:8px;padding:5px 12px;border-radius:999px;background:#E6F4F1;color:#0F766E;font-size:13px;line-height:18px;font-weight:600}
.h2{margin:14px 0 0;font-size:32px;line-height:40px;font-weight:700;letter-spacing:-.015em}
.sub{margin:10px 0 0;font-size:17px;line-height:27px;color:#4B5563}
.card{background:#FFFFFF;border-radius:20px;box-shadow:0 1px 2px rgba(17,24,39,.06),0 8px 24px -12px rgba(17,24,39,.12)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:44px;padding:0 18px;box-sizing:border-box;border-radius:999px;background:#0F766E;color:#fff !important;font-weight:600;text-decoration:none}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
summary{cursor:pointer;list-style:none}summary::-webkit-details-marker{display:none}
details[open] summary .pl{transform:rotate(45deg)}
input::placeholder{color:#6B7280}
.st{display:none}
.ks{animation:10s step-end infinite}.ks1{animation-name:ks1}.ks2{animation-name:ks2}.ks3{animation-name:ks3}
@keyframes ks1{0%%{opacity:1}40%%{opacity:.5}100%%{opacity:.5}}
@keyframes ks2{0%%{opacity:.5}40%%{opacity:1}70%%{opacity:.5}100%%{opacity:.5}}
@keyframes ks3{0%%{opacity:.5}70%%{opacity:1}100%%{opacity:1}}
@media (prefers-reduced-motion:reduce){.mv{display:none}.st{display:inline}.ks{animation:none}}"""

KF = []                                                # 本页所有动画的关键帧


def _kf(name, frames, dur, delay=0.0, timing="linear"):
    KF.append(f"@keyframes {name}{{" + "".join(f"{p:.3f}%{{{d}}}" for p, d in frames) + "}")
    return f"animation:{name} {dur}s {timing} {delay:.2f}s infinite"


def _tr(x, y):
    return f"transform:translate({x:.1f}px,{y:.1f}px)"


FF = 'font-family="Inter, system-ui, sans-serif"'
MONO = 'font-family="\'JetBrains Mono\', ui-monospace, monospace"'


def _chip(txt, bg, fg, w):
    return (f'<rect x="{-w / 2:.0f}" y="-14" width="{w}" height="28" rx="14" fill="{bg}"/>'
            f'<text x="0" y="4.5" text-anchor="middle" {FF} font-size="13" font-weight="600" fill="{fg}">{txt}</text>')


def _block(w, seed):
    n = max(4, round((w - 22) / 7.4))
    return (f'<rect x="{-w / 2:.0f}" y="-14" width="{w}" height="28" rx="7" fill="{TEAL}"/>'
            f'<text x="0" y="4.5" text-anchor="middle" {MONO} font-size="12" fill="#E6FFFA">{_hex(n, seed)[:n]}</text>')


def _cw(txt):
    return round(len(txt) * 7.2 + 26)


# ---------------- 渲染图的几何 ----------------
SRC_W, SRC_H = 1170, 960
LANE_SRC, BACK_SRC, BOT_SRC = 556, 457, 793            # 两根天线正中的竖线；这条线上顶面后缘、机身底边的位置
ANT_IN, ANT_OUT, TIPS = (329, 782), (260, 846), (69, 58)  # 天线内侧、外侧，两根天线顶端
AN = json.loads((Path(__file__).parent.parent / "assets" / "img" / "mask-render-e-phone2.json").read_text())


def geo(s, lx, iy):
    ix = lx - LANE_SRC * s
    return dict(
        s=s, ix=ix, iy=iy, w=SRC_W * s, h=SRC_H * s,
        back=iy + BACK_SRC * s, bot=iy + BOT_SRC * s, tip=iy + min(TIPS) * s,
        ant=(ix + ANT_IN[0] * s, ix + ANT_IN[1] * s), ant_out=(ix + ANT_OUT[0] * s, ix + ANT_OUT[1] * s),
        led=[(AN[n][0] * SRC_W * s + ix, AN[n][1] * SRC_H * s + iy) for n in ("ledL", "ledR")],
        # 机身底边略斜：源图 (366, 802) 到 (746, 785)
        bot_at=lambda x: iy + s * (802 + ((x - ix) / s - 366) * (-17 / 380)))


def _img(g):
    return f'<image href="{IMG["e_phone"]}" x="{g["ix"]:.1f}" y="{g["iy"]:.1f}" width="{g["w"]:.1f}" height="{g["h"]:.1f}"/>'


def _below_body(g, cid, lx, half, y_end):
    """机身底边以下、服务器方块以上的区域：密文画在渲染图上面，用它裁剪，就像从机身底下出来。"""
    x0, x1 = lx - half, lx + half
    return (f'<clipPath id="{cid}"><polygon points="{x0:.1f},{g["bot_at"](x0) - 1:.1f} {x1:.1f},{g["bot_at"](x1) - 1:.1f} '
            f'{x1:.1f},{y_end:.1f} {x0:.1f},{y_end:.1f}"/></clipPath>')


def _overlap(rects, m=4, top=-1e9):
    """rects: (中心 x, 中心 y, 宽)，高都是 28。top 以上被裁掉的部分不算。"""
    box = [(x - w / 2, x + w / 2, max(y - 14, top), y + 14) for x, y, w in rects]
    box = [b for b in box if b[3] - b[2] > 2]
    for i in range(len(box)):
        for j in range(i + 1, len(box)):
            a, b = box[i], box[j]
            if a[0] < b[1] + m and b[0] < a[1] + m and a[2] < b[3] + m and b[2] < a[3] + m:
                return a, b
    return None


# ---------------- 首屏 ----------------
def hero_svg():
    """首屏的动态图（只有 SVG）；关键帧收在 KF 里。"""
    HH, P, V = 588, 7.5, 65.0
    TY, TX = 34, [67, 131, 195, 259, 323]
    LX, MY, Y_END, Y_IN = 195, 140, 345, 305           # 汇合点、明文终点（机身里）、密文出发点（明文中心过这条线）
    g = geo(0.36, LX, 116)
    CLIP_Y = TY + 26                                   # 明文从设备方块下沿露出来
    SC = 548                                           # 服务器方块中心
    BY0, BY1 = g["bot"] - 20, SC - 28 + 18           # 终点整块在服务器方块的裁剪线以下（否则留一条细线）
    order = HERO_ORDER

    def path(d, w):
        xs = min(max(TX[d], w / 2 + 6), W - 6 - w / 2)
        pts = [_bez((xs, TY), (xs, TY + 66), (LX, MY - 60), (LX, MY), i / 40) for i in range(41)] + [(LX, Y_END)]
        cum = [0.0]
        for (x0, y0), (x1, y1) in zip(pts, pts[1:]):
            cum.append(cum[-1] + ((x1 - x0) ** 2 + (y1 - y0) ** 2) ** .5)
        return pts, cum

    def at(pts, cum, s_):
        if s_ <= 0:
            return pts[0]
        for k in range(1, len(pts)):
            if cum[k] >= s_:
                f = (s_ - cum[k - 1]) / (cum[k] - cum[k - 1])
                return (pts[k - 1][0] + f * (pts[k][0] - pts[k - 1][0]), pts[k - 1][1] + f * (pts[k][1] - pts[k - 1][1]))
        return pts[-1]

    chips = []
    for i, d in enumerate(order):
        txt = DEVS[d][1]
        w = _cw(txt)
        pts, cum = path(d, w)
        l_curve = cum[40]
        m = 0.4 + i * P / len(order)                   # 到汇合点的时刻
        e = m - l_curve / V
        dur = cum[-1] / V
        assert dur < P - 0.1, dur
        tb = m + (Y_IN - MY) / V
        chips.append(dict(d=d, w=w, pts=pts, cum=cum, e=e, dur=dur, tb=tb))
    dur_b = (BY1 - BY0) / V

    def chip_pos(c, t):
        tau = (t - c["e"]) % P
        return at(c["pts"], c["cum"], tau * V) if tau < c["dur"] else None

    def block_pos(c, t):
        tau = (t - c["tb"]) % P
        return BY0 + V * tau if tau < dur_b else None

    # 检查一整轮：明文之间、密文之间互不重叠；看得见的明文不出画面，过天线的时候在两根天线中间
    for k in range(int(P / 0.02)):
        t = k * 0.02
        vis = []
        for c in chips:
            p = chip_pos(c, t)
            if p and p[1] + 14 > CLIP_Y and p[1] - 14 < g["back"] + 8:
                x, y = p
                assert x - c["w"] / 2 >= 2 and x + c["w"] / 2 <= W - 2, ("出画面", t, c["d"])
                if y + 14 > g["tip"]:
                    assert g["ant"][0] + 3 <= x - c["w"] / 2 and x + c["w"] / 2 <= g["ant"][1] - 3, ("碰到天线", t, c["d"], x, y)
                vis.append((x, y, c["w"]))
        assert not _overlap(vis, top=CLIP_Y), ("首屏明文重叠", t, _overlap(vis, top=CLIP_Y))
        bl = [(LX, block_pos(c, t), c["w"]) for c in chips if block_pos(c, t) is not None]
        assert not _overlap(bl), ("首屏密文重叠", t)

    o = ['<defs><filter id="msh" x="-40%" y="-40%" width="180%" height="190%"><feDropShadow dx="0" dy="4" stdDeviation="6" '
         'flood-color="#111827" flood-opacity=".10"/></filter>'
         '<filter id="mglow" x="-50%" y="-400%" width="200%" height="900%"><feGaussianBlur stdDeviation="3"/></filter>'
         f'<clipPath id="mcin"><rect x="0" y="{CLIP_Y}" width="{W}" height="{HH}"/></clipPath>'
         + _below_body(g, "mcout", LX, 80, SC - 28) + '</defs>']
    # 隧道（在机身下面开始）
    o.append(f'<rect x="{LX - 78}" y="{g["bot"] - 34:.0f}" width="156" height="{SC - g["bot"] + 34:.0f}" rx="22" fill="{TEAL2}" fill-opacity=".2"/>')
    # 虚线：每台设备到汇合点
    for d in range(5):
        pts, _ = path(d, 0)
        dd = "M" + " L".join(f"{x:.1f},{y:.1f}" for x, y in pts[:41:4] + [pts[40]])
        o.append(f'<path d="{dd}" fill="none" stroke="{DEVS[d][3]}" stroke-opacity=".35" stroke-width="1.5" stroke-dasharray="3 5"/>')
    # 明文（动画）
    mv = []
    for c in chips:
        keep = [0, 5, 10, 15, 20, 25, 30, 35, 40, 41]
        fr = [(c["cum"][k] / V / P * 100, _tr(*c["pts"][k])) for k in keep] + [(100, _tr(*c["pts"][-1]))]
        dev = DEVS[c["d"]]
        mv.append(f'<g style="{_kf(f"mhc{c["d"]}", fr, P, c["e"] % P - P)}">{_chip(dev[1], dev[2], dev[3], c["w"])}</g>')
    o.append(f'<g class="mv" clip-path="url(#mcin)">{"".join(mv)}</g>')
    # 不放动画时：画一个干净的时刻（没有半截卡在设备方块下沿或服务器方块上沿的块，看得见的块尽量多）
    def score(t):
        n = 0
        for c in chips:
            p = chip_pos(c, t)
            if p and p[1] + 14 > CLIP_Y and p[1] - 14 < g["back"]:
                if p[1] - 14 < CLIP_Y + 4:
                    return -1
                n += 1
            y = block_pos(c, t)
            if y is not None and y - 14 < SC - 28 and y + 14 > g["bot"]:
                if y + 14 > SC - 28 - 4 or y - 14 < g["bot"] + 2:
                    return -1
                n += 1
        return n
    TS = max((k * 0.05 for k in range(int(P / 0.05))), key=lambda t: (score(t), -abs(t - 2)))
    st = []
    for c in chips:
        p = chip_pos(c, TS)
        if p:
            dev = DEVS[c["d"]]
            st.append(f'<g transform="translate({p[0]:.1f} {p[1]:.1f})">{_chip(dev[1], dev[2], dev[3], c["w"])}</g>')
    o.append(f'<g class="st" clip-path="url(#mcin)">{"".join(st)}</g>')
    o.append(_img(g))
    # 指示灯
    (a1, a2), (b1, b2) = g["led"]
    o.append(f'<line x1="{a1:.1f}" y1="{a2:.1f}" x2="{b1:.1f}" y2="{b2:.1f}" stroke="{TEAL2}" stroke-width="4" stroke-linecap="round" '
             f'filter="url(#mglow)" opacity=".8"/>')
    # 密文（画在渲染图上面，从机身底边露出来）
    mvb, stb = [], []
    for c in chips:
        blk = _block(c["w"], c["d"] * 7 + 3)
        fr = [(0, _tr(LX, BY0)), (dur_b / P * 100, _tr(LX, BY1)), (100, _tr(LX, BY1))]
        mvb.append(f'<g style="{_kf(f"mhb{c["d"]}", fr, P, c["tb"] % P - P)}">{blk}</g>')
        y = block_pos(c, TS)
        if y is not None:
            stb.append(f'<g transform="translate({LX} {y:.1f})">{blk}</g>')
    o.append(f'<g clip-path="url(#mcout)"><g class="mv">{"".join(mvb)}</g><g class="st">{"".join(stb)}</g></g>')
    # 设备方块（盖在明文出发的地方）
    for d, (ic, _, bg, fg) in enumerate(DEVS):
        x = TX[d]
        o.append(f'<rect x="{x - 22}" y="{TY - 22}" width="44" height="44" rx="14" fill="#FFFFFF" filter="url(#msh)"/>'
                 + gicon(ic, x - 11, TY - 11, 22, INK, 1.9)
                 + f'<circle cx="{x + 17}" cy="{TY - 17}" r="4.5" fill="{bg}" stroke="{fg}" stroke-width="1.3"/>')
    # 服务器
    o.append(f'<rect x="{LX - 28}" y="{SC - 28}" width="56" height="56" rx="18" fill="#FFFFFF" filter="url(#msh)"/>'
             + gicon("server", LX - 13, SC - 13, 26, INK, 2.1)
             + f'<circle cx="{LX + 23}" cy="{SC - 23}" r="8" fill="{TEAL}"/>' + gicon("lock", LX + 17.5, SC - 28.5, 11, "#FFFFFF", 1.8))
    # 标签（右边一列，图标在上、字在下）
    rx_, ry_ = (W + g["ant_out"][1]) / 2, (g["tip"] + g["back"]) / 2 - 10
    o.append(f'<circle cx="{rx_:.1f}" cy="{ry_:.1f}" r="11" fill="#FFFFFF" stroke="#D1D5DB" stroke-width="1.2"/>'
             + gicon("eye", rx_ - 7, ry_ - 7, 14, DM, 1.9)
             + f'<text x="{rx_:.1f}" y="{ry_ + 28:.1f}" text-anchor="middle" {FF} font-size="12" font-weight="600" fill="{DM}">Readable</text>')
    ex_, ey_ = (W + LX + 78) / 2, (g["bot"] + SC - 28) / 2 - 8
    o.append(f'<circle cx="{ex_:.1f}" cy="{ey_:.1f}" r="11" fill="{TEAL}"/>' + gicon("lock", ex_ - 7, ey_ - 7, 14, "#FFFFFF", 1.9)
             + f'<text x="{ex_:.1f}" y="{ey_ + 28:.1f}" text-anchor="middle" {FF} font-size="12" font-weight="600" fill="{TEAL}">Encrypted</text>')
    label = ("Animation: a phone, laptop, TV, tablet and game console send readable traffic into Lynhold. It leaves as one "
             "encrypted stream to a single server: the content is unreadable; the size of each piece stays the same.")
    return f'<svg viewBox="0 0 {W} {HH}" width="100%" style="display:block;height:auto" role="img" aria-label="{label}">{"".join(o)}</svg>'


def hero():
    return (f'<section aria-labelledby="hero-title" style="background:linear-gradient(180deg,#FFFFFF 0%,#EEF0F3 70%,#F3F4F6 100%)">'
            f'<h1 id="hero-title" class="sr">{C["h1a"]} {C["h1b"]}</h1>{hero_svg()}</section>')


# ---------------- 01 谁能看到什么：左边一条竖着的分层带子，右边每一方一张卡片 ----------------
RW = 36                                                # 带子那一列的宽度


def who_rails():
    """竖着的分层带子：第一行（图标和"两层加密"）、每一方那一行的带子、带子旁边的小标题。官网的响应式页面也用它。"""
    NODE, CAP = 38, 26                                 # 卡片标题行中心离卡片顶的距离；小标题占的高度                         # 带子那一列的宽度；卡片标题行中心离卡片顶的距离；小标题占的高度
    cx = RW / 2

    def band(kind, y0, y1=None):
        h = "bottom:0" if y1 is None else f"height:{y1 - y0}px"
        if kind == "outer":
            return (f'<span style="position:absolute;left:{cx - 13}px;width:26px;top:{y0}px;{h};box-sizing:border-box;background:{LTEAL};'
                    f'border-left:1.5px solid {LTEAL_B};border-right:1.5px solid {LTEAL_B}"></span>')
        if kind == "inner":
            return f'<span style="position:absolute;left:{cx - 5}px;width:10px;top:{y0}px;{h};background:{TEAL}"></span>'
        return f'<span style="position:absolute;left:{cx - 1}px;width:2px;top:{y0}px;{h};background:#9CA3AF"></span>'

    def node(y):
        return (f'<span style="position:absolute;left:{cx - 9}px;top:{y - 9}px;width:18px;height:18px;box-sizing:border-box;border-radius:999px;'
                f'background:#FFFFFF;border:2px solid {INK}"></span>')

    cap = lambda txt, col: f'<p style="margin:0 0 8px;font-size:13px;line-height:18px;font-weight:600;color:{col}">{txt}</p>'
    rails = [band("outer", 0) + band("inner", 0) + node(NODE),
             band("outer", 0) + band("inner", 0) + node(NODE),
             band("outer", 0, NODE) + band("inner", 0) + node(NODE),
             band("inner", 0, NODE + CAP) + band("gray", NODE + CAP) + node(NODE + CAP),
             band("gray", 0, NODE + CAP) + node(NODE + CAP)]
    caps = ["", "", "", cap("One layer", TEAL), cap("Ordinary connection", DM)]
    tile = (f'<span style="position:absolute;left:0;top:0;width:{RW}px;height:{RW}px;border-radius:12px;background:{TEAL};display:flex;'
            f'align-items:center;justify-content:center">{svg("shieldlock", 20, "#FFFFFF", 2)}</span>')
    first = (band("outer", RW / 2) + band("inner", RW / 2) + tile,
             f'<p style="margin:0;min-height:{RW}px;display:flex;align-items:center;font-size:13px;line-height:18px;font-weight:600;'
             f'color:{LTEAL_T}">Two layers of encryption</p>')
    return first, rails, caps


def who_sees():
    def row(rail, body):
        return (f'<div style="display:flex;gap:12px"><div aria-hidden="true" style="position:relative;flex:none;width:{RW}px">{rail}</div>'
                f'<div style="flex:1;min-width:0;padding-bottom:12px">{body}</div></div>')

    first, rails, caps = who_rails()
    views = party_views()
    o = [f'<p class="sr">{WHO_LABEL}</p><div style="margin-top:32px">']
    o.append(row(*first))
    for i, (ic, name, sees, hid) in enumerate(C["parties"]):
        card = (f'<div class="card" style="padding:18px"><div style="display:flex;align-items:center;gap:10px">'
                f'<span style="width:40px;height:40px;border-radius:14px;background:{SOFT};display:flex;align-items:center;justify-content:center;'
                f'color:{INK}">{svg(ic, 20, "currentColor", 1.8)}</span><p style="margin:0;font-size:17px;line-height:24px;font-weight:700">{name}</p></div>'
                f'<div aria-hidden="true" style="margin-top:14px;padding:10px;border-radius:14px;background:{SOFT};display:flex;'
                f'flex-wrap:wrap;gap:6px">{views[i]}</div>'
                f'<p style="margin:12px 0 0;display:flex;gap:8px;font-size:15px;line-height:23px">{svg("check", 18, AC, 2.2)}'
                f'<span>Sees {sees[0].lower() + sees[1:]}</span></p>'
                f'<p style="margin:8px 0 0;display:flex;gap:8px;font-size:15px;line-height:23px;color:{DM}">{svg("lock", 18, DF, 2)}'
                f'<span>Can’t see {hid[0].lower() + hid[1:]}</span></p></div>')
        o.append(row(rails[i], caps[i] + card))
    o.append('</div>')
    return "".join(o)


# ---------------- 02 断网保护：竖着画，明文从上往下排队进 mask ----------------
def guard_svg():
    """断网保护的动态图（只有 SVG）；关键帧收在 KF 里。"""
    PW, KH = 358, 520
    LX = PW / 2
    g = geo(0.36, LX, 60)
    Y0, YEND, V, Y_IN = -24.0, 300.0, 45.0, 280.0
    GATE = g["back"] - 3
    SC = 466
    BY0, BY1, VB = g["bot"] - 18, SC - 28 + 18, 55.0
    CUT = (g["bot"] + SC - 28) / 2 + 4
    seq = [0, 1, 2, 3, 4, 1]
    VF, DT, NCYC = VB, 0.02, 6
    chips = []
    for n in range(len(seq) * NCYC):
        dev = DEVS[seq[n % len(seq)]]
        chips.append({"e": 0.3 + PG / len(seq) * n, "dev": dev, "w": _cw(dev[1]), "y": None, "tr": []})
    for step in range(int((NCYC * PG + PG) / DT) + 1):
        t = step * DT
        prev = None
        for c in chips:
            if t + 1e-9 < c["e"]:
                break
            lim = prev["y"] - 36 if prev and prev["y"] < YEND else 1e9
            if c["y"] is None:
                c["y"] = min(Y0, lim)
            elif c["y"] < YEND:
                sched = Y0 + V * (t - c["e"])
                ny = min(c["y"] + (VF if c["y"] < sched - 0.5 else V) * DT, max(sched, c["y"]), lim)
                if _blocked(t) and c["y"] + 14 <= GATE - 4 + 0.01:
                    ny = min(ny, GATE - 4 - 14)
                c["y"] = min(max(ny, c["y"]), YEND)
            c["tr"].append((t, c["y"]))
            prev = c

    def at_abs(c, t):
        if t < c["tr"][0][0]:
            return None
        for (t0, y0), (t1, y1) in zip(c["tr"], c["tr"][1:]):
            if t0 <= t <= t1:
                return y0 + (y1 - y0) * (t - t0) / (t1 - t0)
        return YEND

    def trace(c):
        pts = [(t - c["e"], max(y, Y0)) for t, y in c["tr"]]
        pts[0] = (0.0, pts[0][1])
        end = next(i for i, (_, y) in enumerate(pts) if y >= YEND)
        pts = pts[: end + 1]
        keep = [pts[0]]
        for i in range(1, len(pts) - 1):
            (t0, y0), (t1, y1), (t2, y2) = keep[-1], pts[i], pts[i + 1]
            if abs((y1 - y0) / (t1 - t0) - (y2 - y1) / (t2 - t1)) > 1:
                keep.append(pts[i])
        keep.append(pts[-1])
        return keep

    def t_cross(c, yc):
        for (t0, y0), (t1, y1) in zip(c["tr"], c["tr"][1:]):
            if y0 < yc <= y1:
                return t0 + (yc - y0) / (y1 - y0) * (t1 - t0)

    cyc = lambda m: [c for c in chips if m * PG <= c["e"] < (m + 1) * PG]
    for a_, b_ in zip(cyc(NCYC - 3), cyc(NCYC - 2)):
        for i in range(100):
            ya, yb = at_abs(a_, a_["e"] + i / 10), at_abs(b_, b_["e"] + i / 10)
            assert abs(max(ya or Y0, Y0) - max(yb or Y0, Y0)) < 1, "断网保护的动画还没到稳定状态"
    mid = cyc(NCYC - 2)
    t_base = (NCYC - 2) * PG
    for c in mid:
        c["ev"], c["t_in"] = trace(c), t_cross(c, Y_IN)
        assert c["ev"][-1][0] < PG - 0.05, ("一块明文一轮之内走不完", c["ev"][-1])
    # 看得见的明文（顶面后缘以上）在两根天线中间、互不重叠
    for k in range(int(PG / 0.02)):
        t = t_base + k * 0.02
        vis = [(LX, y, c["w"]) for c in chips if (y := at_abs(c, t)) is not None and -14 < y < g["back"] + 14]
        assert not _overlap(vis), ("断网保护明文重叠", t - t_base)
        for x, y, w in vis:
            if y + 14 > g["tip"]:
                assert g["ant"][0] + 3 <= x - w / 2 and x + w / 2 <= g["ant"][1] - 3, "碰到天线"

    dur_b = (BY1 - BY0) / VB
    o = ['<defs><filter id="ggl" x="-50%" y="-400%" width="200%" height="900%"><feGaussianBlur stdDeviation="3"/></filter>'
         '<filter id="gs2" x="-40%" y="-40%" width="180%" height="190%"><feDropShadow dx="0" dy="4" stdDeviation="6" flood-color="#111827" flood-opacity=".10"/></filter>'
         + _below_body(g, "gco", LX, 80, SC - 28) + '</defs>']
    o.append(f'<rect x="{LX - 78}" y="{g["bot"] - 34:.0f}" width="156" height="{SC - g["bot"] + 34:.0f}" rx="22" fill="{TEAL2}" fill-opacity=".2"/>')
    mv_in, mv_out, blocks = [], [], []
    for j, c in enumerate(mid):
        txt, bg, fg = c["dev"][1], c["dev"][2], c["dev"][3]
        fr = [(t / PG * 100, _tr(LX, y)) for t, y in c["ev"]] + [(100, _tr(LX, YEND))]
        assert all(b[0] > a[0] for a, b in zip(fr, fr[1:])), fr
        mv_in.append(f'<g style="{_kf(f"mgc{j}", fr, PG, c["e"] % PG - PG)}">{_chip(txt, bg, fg, c["w"])}</g>')
        tb = c["t_in"]
        if _blocked(tb):
            continue
        nb = (tb // PG) * PG + T_B
        nb += PG if nb <= tb else 0
        fr = [(0, _tr(LX, BY0)), (dur_b / PG * 100, _tr(LX, BY1)), (100, _tr(LX, BY1))]
        if nb < tb + dur_b and BY0 + VB * (nb - tb) < CUT:
            td = (nb - tb) / PG * 100
            fr += [(0, "opacity:1"), (td, "opacity:1"), (td + 0.01, "opacity:0"), (100, "opacity:0")]
        fr.sort(key=lambda f: f[0])
        mv_out.append(f'<g style="{_kf(f"mgb{j}", fr, PG, tb % PG - PG)}">{_block(c["w"], int(c["e"] * 10))}</g>')
        blocks.append((tb, c["w"]))
    # 密文互不重叠
    for k in range(int(PG / 0.02)):
        t = k * 0.02
        bl = [(LX, BY0 + VB * ((t - tb) % PG), w) for tb, w in blocks if (t - tb) % PG < dur_b]
        assert not _overlap(bl), "断网保护密文重叠"
    o.append(f'<g class="mv">{"".join(mv_in)}</g>')
    # 不放动画时：断开那一刻之后（t=5.5），明文排在门口
    TS = t_base + 5.5
    st = []
    for c in chips:
        y = at_abs(c, TS)
        if y is not None and -14 < y < g["back"] + 14:
            st.append(f'<g transform="translate({LX} {y:.1f})">{_chip(c["dev"][1], c["dev"][2], c["dev"][3], c["w"])}</g>')
    o.append(f'<g class="st">{"".join(st)}</g>')
    o.append(_img(g))
    o.append(f'<g clip-path="url(#gco)"><g class="mv">{"".join(mv_out)}</g></g>')
    (a1, a2), (b1, b2) = g["led"]
    ln = f'x1="{a1:.1f}" y1="{a2:.1f}" x2="{b1:.1f}" y2="{b2:.1f}" stroke-width="4" stroke-linecap="round" filter="url(#ggl)"'
    pb, pr = T_B / PG * 100, T_R / PG * 100
    o.append(f'<line class="mv" {ln} stroke="{TEAL2}" style="opacity:.8;{_kf("mgled", [(0, "opacity:.8"), (pb, "opacity:0"), (pr, "opacity:.8"), (100, "opacity:.8")], PG, 0, "step-end")}"/>')
    blink = _kf("mgblink", [(0, "opacity:.35"), (50, "opacity:1"), (100, "opacity:.35")], 1)
    red = lambda moving: (f'<line {ln} stroke="#EF4444"' + (f' style="{blink}"' if moving else '') + '/>'
                          f'<rect x="{LX - 78}" y="{GATE - 2:.1f}" width="156" height="4" rx="2" fill="#DC2626"/>'
                          f'<rect x="{LX - 80}" y="{CUT - 11:.1f}" width="160" height="22" fill="{SOFT}"/>'
                          f'<circle cx="{LX}" cy="{CUT:.1f}" r="13" fill="#FFFFFF" stroke="#DC2626" stroke-width="2"/>'
                          + gicon("x", LX - 7.5, CUT - 7.5, 15, "#DC2626", 2.4))
    gred = _kf("mgred", [(0, "opacity:0"), (pb, "opacity:1"), (pr, "opacity:0"), (100, "opacity:0")], PG, 0, "step-end")
    o.append(f'<g class="mv" style="opacity:0;{gred}">{red(True)}</g>')
    o.append(f'<g class="st">{red(False)}</g>')
    o.append(f'<rect x="{LX - 28}" y="{SC - 28}" width="56" height="56" rx="18" fill="#FFFFFF" filter="url(#gs2)"/>'
             + gicon("server", LX - 13, SC - 13, 26, INK, 2.1))
    label = ("Animation: while the tunnel is up, traffic enters Lynhold and leaves encrypted. When the tunnel goes down, the connection "
             "is cut, the indicator turns red and traffic waits at Lynhold; nothing leaves. When the line is back, traffic flows again.")
    return f'<svg viewBox="0 0 {PW} {KH}" width="100%" style="display:block;height:auto" role="img" aria-label="{label}">{"".join(o)}</svg>'


def guard():
    return f'<div style="margin-top:32px;border-radius:24px;background:{SOFT};overflow:hidden">{guard_svg()}</div>'


def timeline():
    items = C["tl_items"]
    o = ['<ol style="list-style:none;margin:32px 0 0;padding:0">']
    for i, (st, name, desc) in enumerate(items):
        last = i == len(items) - 1
        seg = ("" if last else
               f'<span aria-hidden="true" style="position:absolute;left:15px;top:40px;bottom:4px;width:2px;{tl_seg(st, items[i + 1][0], True)}"></span>')
        o.append(f'<li style="position:relative;display:flex;gap:16px;padding-bottom:{0 if last else 28}px">{seg}{tl_node(st)}'
                 f'<div style="min-width:0"><p style="margin:5px 0 0">{tl_chip(st)}</p>'
                 f'<p style="margin:8px 0 0;font-size:19px;line-height:28px;font-weight:700">{name}</p>'
                 f'<p class="dm" style="margin:4px 0 0">{desc}</p></div></li>')
    o.append('</ol>')
    return "".join(o)


def build():
    KF.clear()
    o = []
    w = o.append
    w('<div class="E">')
    w('<header><nav aria-label="Main" class="w" style="display:flex;align-items:center;justify-content:space-between;gap:12px;height:60px">')
    w(f'<a href="#top" style="display:inline-flex;align-items:center;gap:9px;min-height:44px;text-decoration:none">'
      f'<span aria-hidden="true" style="width:26px;height:26px;border-radius:8px;background:{AC};display:flex;align-items:center;'
      f'justify-content:center;color:#fff">{svg("shieldlock", 16, "#fff", 2)}</span>'
      f'<span style="font-size:20px;line-height:26px;font-weight:700;letter-spacing:-.02em">Lynhold</span></a>')
    w(f'<a class="btn" href="#notify" style="font-size:15px">{C["cta1"]}</a></nav></header>')
    w('<main id="top" style="flex:1;display:flex;flex-direction:column">')

    w(hero())

    # 01 工作原理
    w('<section id="how" class="sec soft" aria-labelledby="how-title"><div class="w">')
    w(sh(C["how"], "how-title"))
    w(who_sees())
    w(f'<div class="card" style="margin-top:4px;padding:22px 20px"><span style="width:48px;height:48px;border-radius:16px;background:{ACS};'
      f'display:flex;align-items:center;justify-content:center">{svg("layers", 24, AC, 1.8)}</span>'
      f'<p style="margin:14px 0 0;font-size:18px;line-height:27px;font-weight:700">{C["hop_a"]}{C["hop_b"]}</p>'
      f'<p class="dm" style="margin:6px 0 0;font-size:15px;line-height:24px">{C["hop_c"]} '
      f'{C["out_title"]}: {"; ".join(x[0].lower() + x[1:] for x in C["out_items"])}.</p></div>')
    w('</div></section>')

    # 02 断网保护
    w('<section id="guard" class="sec" aria-labelledby="guard-title"><div class="w">')
    w(sh(C["guard"], "guard-title"))
    w(guard())
    w('<ol style="list-style:none;margin:12px 0 0;padding:0;display:flex;flex-direction:column;gap:10px">')
    looks = [(ACS, AC, "shieldcheck"), ("#FEF2F2", "#B91C1C", "x"), (ACS, AC, "refresh")]
    for j, ((name, desc), (bg, fg, ic)) in enumerate(zip(C["states"], looks)):
        w(f'<li class="ks ks{j + 1}" style="border-radius:20px;background:{bg};padding:16px 18px;display:flex;align-items:center;gap:14px">'
          f'<span style="flex:none;width:44px;height:44px;border-radius:999px;background:#fff;display:flex;align-items:center;'
          f'justify-content:center">{svg(ic, 22, fg, 2.2)}</span><div><p style="margin:0;font-size:18px;line-height:26px;font-weight:700;'
          f'color:{fg}">{name}</p><p style="margin:2px 0 0;font-size:15px;line-height:22px;color:{INK}">{desc}</p></div></li>')
    w('</ol></div></section>')

    # 03 设备安全
    w('<section id="device" class="sec soft" aria-labelledby="device-title"><div class="w">')
    w(sh(C["device"], "device-title"))
    w('<ul style="list-style:none;margin:32px 0 0;padding:0;display:flex;flex-direction:column;gap:12px">')
    for ic, name, desc in C["dev"]:
        w(f'<li class="card" style="padding:22px 20px"><span style="width:44px;height:44px;border-radius:14px;background:{ACS};display:flex;'
          f'align-items:center;justify-content:center">{svg(ic, 22, AC, 1.9)}</span><p style="margin:14px 0 0;font-size:19px;line-height:28px;'
          f'font-weight:700">{name}</p><p class="dm" style="margin:4px 0 0">{desc}</p></li>')
    w('</ul></div></section>')

    # 04 设置
    w('<section id="setup" class="sec" aria-labelledby="setup-title"><div class="w">')
    w(sh(C["setup"], "setup-title"))
    w('<ol style="list-style:none;margin:32px 0 0;padding:0;display:flex;flex-direction:column;gap:22px">')
    for i, (name, desc) in enumerate(C["steps"]):
        w(f'<li style="display:flex;gap:16px"><span style="flex:none;width:44px;height:44px;border-radius:999px;background:{AC};color:#fff;'
          f'display:flex;align-items:center;justify-content:center;font-size:19px;font-weight:700">{i + 1}</span>'
          f'<div><p style="margin:8px 0 0;font-size:18px;line-height:28px;font-weight:700">{name}</p><p class="dm" style="margin:2px 0 0">{desc}</p></div></li>')
    w('</ol></div></section>')

    # 05 规格
    w('<section id="spec" class="sec soft" aria-labelledby="spec-title"><div class="w">')
    w(sh(C["spec"], "spec-title"))
    w('<dl class="card" style="margin:32px 0 0;padding:4px 20px">')
    for i, (k, v) in enumerate(C["specs"]):
        if isinstance(v, list):
            v = '<span style="display:flex;flex-wrap:wrap;gap:6px;margin-top:4px">' + "".join(
                f'<span style="font-size:14px;line-height:20px;padding:4px 10px;border-radius:999px;background:{SOFT}">{x}</span>' for x in v) + '</span>'
        bb = f"border-bottom:1px solid {LN};" if i < len(C["specs"]) - 1 else ""
        w(f'<div style="padding:16px 0;{bb}"><dt style="font-size:15px;line-height:22px;font-weight:700">{k}</dt>'
          f'<dd class="dm" style="margin:4px 0 0;font-size:15px;line-height:24px">{v}</dd></div>')
    w(f'</dl><p style="margin:14px 0 0;font-size:13px;line-height:20px;color:{DF}">{C["spec_note"]}</p></div></section>')

    # 06 时间线
    w('<section id="timeline" class="sec" aria-labelledby="tl-title"><div class="w">')
    w(sh(C["tl"], "tl-title"))
    w(timeline())
    w('</div></section>')

    # 07 常见问题
    w('<section id="faq" class="sec soft" aria-labelledby="faq-title"><div class="w">')
    w(sh(C["faq_h"], "faq-title"))
    w('<div style="margin-top:32px;display:flex;flex-direction:column;gap:10px">')
    for i, (q, a_) in enumerate(C["faq"]):
        op = " open" if i == 0 else ""
        w(f'<details{op} class="card" style="padding:0 18px"><summary style="display:flex;justify-content:space-between;align-items:center;'
          f'gap:12px;min-height:64px;font-size:17px;line-height:25px;font-weight:700">{q}<span style="flex:none;width:32px;height:32px;'
          f'border-radius:999px;background:{SOFT};display:flex;align-items:center;justify-content:center">{svg("plus", 16, AC, 2.4, "pl")}</span>'
          f'</summary><p class="dm" style="margin:0;padding:0 0 20px">{a_}</p></details>')
    w('</div></div></section>')

    # 通知
    w('<section id="notify" aria-labelledby="nt-title" style="padding:64px 0"><div class="w">')
    w(f'<div style="border-radius:28px;background:{AC};color:#fff;padding:32px 22px">'
      f'<h2 id="nt-title" class="h2" style="margin:0;color:#fff">{C["nt_h2"]}</h2>'
      f'<p style="margin:10px 0 0;font-size:16px;line-height:26px;color:#CCFBF1">{C["nt_p"]}</p>'
      f'<form onsubmit="return false" style="margin-top:24px"><label for="em" style="display:block;font-size:15px;line-height:22px;font-weight:600">{C["email"]}</label>'
      f'<input id="em" type="email" autocomplete="email" placeholder="name@example.com" style="display:block;width:100%;margin-top:8px;height:52px;'
      f'box-sizing:border-box;padding:0 20px;border-radius:999px;border:0;background:#fff;color:{INK};font:inherit;font-size:16px">'
      f'<button type="submit" style="display:block;width:100%;margin-top:10px;height:52px;border-radius:999px;border:0;background:{INK};color:#fff;'
      f'font:inherit;font-weight:600;cursor:pointer">{C["nt_btn"]}</button><p style="margin:12px 0 0;font-size:13px;line-height:20px;color:#CCFBF1">'
      f'{C["nt_note"]}</p></form></div>')
    w('</div></section>')
    w('</main>')
    w(f'<footer style="border-top:1px solid {LN}"><div class="w" style="padding-top:20px;padding-bottom:28px;font-size:13px;line-height:20px;'
      f'color:{DF}">{C["footer"]}</div></footer>')
    w('</div>')
    return page("mask teaser · E Phone", FONTS, (CSS % {"H": H}) + "\n" + "".join(KF) + TL_CSS, "\n".join(o), H, width=W)
