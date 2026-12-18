"""E · 家居：给不想研究网络的家庭用户。白底与浅灰 #F3F4F6 交替，墨色 #1F2937，强调色深青 #0F766E（白字 5.47:1）；
大圆角、较大的正文、家里各种设备的图标。首屏没有标题，是一张动态流向图：设备发出明文，进 mask，出来一条加密隧道。"""
import json
from pathlib import Path
from common import C, svg, gicon, page, IMG, RENDER_ALT, RENDER_NOTE

BG, SOFT, INK, DM, DF, AC, ACS, LN = "#FFFFFF", "#F3F4F6", "#1F2937", "#4B5563", "#6B7280", "#0F766E", "#E6F4F1", "#E5E7EB"
FONTS = ("https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500"
         "&display=swap")
H = 7050

CSS = """body{margin:0;background:#FFFFFF}
.E{min-height:%dpx;display:flex;flex-direction:column;background:#FFFFFF;color:#1F2937;font-family:Inter,'Noto Sans SC',system-ui,sans-serif;font-size:18px;line-height:30px}
.E a{color:inherit}
.w{width:100%%;max-width:1200px;margin:0 auto;box-sizing:border-box;padding:0 32px}
.dm{color:#4B5563}
.sec{padding:112px 0}
.soft{background:#F3F4F6}
.eb{margin:0;display:inline-flex;align-items:center;gap:8px;padding:6px 14px;border-radius:999px;background:#E6F4F1;color:#0F766E;font-size:14px;line-height:20px;font-weight:600}
.h2{margin:18px 0 0;font-size:48px;line-height:58px;font-weight:700;letter-spacing:-.015em}
.sub{margin:14px 0 0;max-width:640px;font-size:19px;line-height:31px;color:#4B5563}
.card{background:#FFFFFF;border-radius:24px;box-shadow:0 1px 2px rgba(17,24,39,.06),0 8px 24px -12px rgba(17,24,39,.12)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:56px;padding:0 28px;box-sizing:border-box;border-radius:999px;background:#0F766E;color:#fff !important;font-weight:600;text-decoration:none}
.btn2{display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:56px;padding:0 24px;box-sizing:border-box;border-radius:999px;background:#FFFFFF;border:1px solid #D1D5DB;color:#1F2937;font-weight:600;text-decoration:none}
summary{cursor:pointer;list-style:none}summary::-webkit-details-marker{display:none}
details[open] summary .pl{transform:rotate(45deg)}
input::placeholder{color:#6B7280}
.st{display:none}
.ks{animation:10s step-end infinite}.ks1{animation-name:ks1}.ks2{animation-name:ks2}.ks3{animation-name:ks3}
@keyframes ks1{0%%{opacity:1}40%%{opacity:.5}100%%{opacity:.5}}
@keyframes ks2{0%%{opacity:.5}40%%{opacity:1}70%%{opacity:.5}100%%{opacity:.5}}
@keyframes ks3{0%%{opacity:.5}70%%{opacity:1}100%%{opacity:1}}
@media (prefers-reduced-motion:reduce){.mv{display:none}.st{display:inline}.ks{animation:none}}""" % H


def sh(meta, hid, center=False):
    num, name, h2, sub = meta
    al = "text-align:center;" if center else ""
    s = f'<p class="sub" style="{"margin-left:auto;margin-right:auto" if center else ""}">{sub}</p>' if sub else ""
    return f'<div style="{al}"><p class="eb">{name}</p><h2 id="{hid}" class="h2">{h2}</h2>{s}</div>'

# ---------------- 首屏：动态流向图 ----------------
# 左边五台设备发出看得懂的明文（各自的颜色），从方块右边滑出来，进到路由器里被机身挡住；右边出来一条青色的加密隧道，
# 里面是看不懂的十六进制，一直走进右边的入口服务器。块的长度和进去时一样：外面仍能看到流量的大小和时间，图上照实画。
# 坐标是 1440×720；路由器居中，机身左轮廓在 x≈438–470、右轮廓在 x≈1000–1016（y 440–540），
# 指示灯的位置来自渲染时投影出来的点（assets/img/mask-render-e-flow2.json）。
DEVS = [("phone", "home → clinic", "#FEF3C7", "#92400E"),
        ("laptop", "bank.example", "#E0F2FE", "#075985"),
        ("tv", "stream.example", "#FCE7F3", "#9D174D"),
        ("tablet", "flu symptoms", "#EDE9FE", "#5B21B6"),
        ("gamepad", "voice chat", "#ECFCCB", "#3F6212")]
TEAL, TEAL2, LTEAL, LTEAL_B, LTEAL_T = "#0F766E", "#14B8A6", "#CCFBF1", "#5EEAD4", "#115E59"


def _bez(p0, p1, p2, p3, t):
    u = 1 - t
    return tuple(u ** 3 * p0[i] + 3 * u * u * t * p1[i] + 3 * u * t * t * p2[i] + t ** 3 * p3[i] for i in (0, 1))


def _hex(n, seed):
    x, out = seed * 2654435761 % 2 ** 32, []
    for _ in range(n):
        x = (1103515245 * x + 12345) % 2 ** 31
        out.append("0123456789abcdef"[(x >> 16) % 16])
    s = "".join(out)
    return " ".join(s[i:i + 4] for i in range(0, len(s), 4))


def hero_svg():
    """首屏的动态图（只有 SVG）。"""
    an = json.loads((Path(__file__).parent.parent / "assets" / "img" / "mask-render-e-flow2.json").read_text())
    W, Hh, P = 1440, 720, 7.0
    devs = DEVS
    TX, YS = 112, [144, 252, 360, 468, 576]          # 设备方块的中心
    YE = [452, 470, 488, 506, 524]                   # 进机身的高度
    SX, SY = 1328, 486                               # 右边入口服务器方块的中心（和左边对称）
    order = [0, 3, 2, 4, 1]                          # 到达的先后：上下交替（已穷举检查：这个顺序一整轮互不重叠，见下面的检查）
    K_IN, K_OUT = 0.62, 0.55                         # 明文在前 62% 的时间里走完；密文接着在 55% 的时间里走完
    out_path = f"M900,486 L1010,484 C1120,482 1180,{SY} 1290,{SY} L1420,{SY}"
    o = []
    o.append('<defs><filter id="tsh" x="-30%" y="-30%" width="160%" height="170%"><feDropShadow dx="0" dy="6" stdDeviation="9" '
             'flood-color="#111827" flood-opacity=".10"/></filter>'
             '<filter id="glow" x="-50%" y="-400%" width="200%" height="900%"><feGaussianBlur stdDeviation="5"/></filter>'
             f'<radialGradient id="halo" cx="50%" cy="50%" r="50%"><stop offset="0" stop-color="{TEAL2}" stop-opacity=".16"/>'
             f'<stop offset="1" stop-color="{TEAL2}" stop-opacity="0"/></radialGradient>'
             f'<linearGradient id="tube" x1="1000" y1="0" x2="1290" y2="0" gradientUnits="userSpaceOnUse">'
             f'<stop offset="0" stop-color="{TEAL2}" stop-opacity=".24"/><stop offset="1" stop-color="{TEAL2}" stop-opacity=".12"/></linearGradient>'
             f'<clipPath id="cin"><rect x="{TX + 38}" y="0" width="{W}" height="{Hh}"/></clipPath>'
             f'<clipPath id="cout"><rect x="0" y="0" width="{SX - 38}" height="{Hh}"/></clipPath></defs>')
    o.append(f'<ellipse cx="720" cy="500" rx="420" ry="210" fill="url(#halo)">'
             f'<animate attributeName="opacity" values=".55;1;.55" dur="{P}s" repeatCount="indefinite"/></ellipse>')
    paths = []
    for i, (ic, txt, bg, fg) in enumerate(devs):
        y0, ye = YS[i], YE[i]
        paths.append(((TX, y0), (290, y0), (300, ye), (420, ye)))
        o.append(f'<path d="M{TX + 38},{y0} C290,{y0} 300,{ye} 420,{ye} L470,{ye}" fill="none" stroke="{fg}" stroke-opacity=".3" '
                 f'stroke-width="1.5" stroke-dasharray="2 6" stroke-linecap="round"/>')
    o.append(f'<path d="{out_path}" fill="none" stroke="url(#tube)" stroke-width="50" stroke-linecap="round" clip-path="url(#cout)"/>')

    mv_in, mv_out, st_in, st_out, st_box = [], [], [], [], []
    for i, (ic, txt, bg, fg) in enumerate(devs):
        w = round(len(txt) * 7.7 + 28)
        n = max(4, round((w - 24) / 7.8))
        hx = _hex(n, i + 7)[:n]
        b = -(order.index(i) * P / 5) - 0.35
        bo = b - (1 - K_IN) * P                       # 密文在明文走完的那一刻从机身里出发
        ye = YE[i]
        chip = (f'<rect x="{-w / 2:.0f}" y="-16" width="{w}" height="32" rx="16" fill="{bg}"/>'
                f'<text x="0" y="5" text-anchor="middle" font-family="Inter, system-ui, sans-serif" font-size="14" '
                f'font-weight="600" fill="{fg}">{txt}</text>')
        blk = (f'<rect x="{-w / 2:.0f}" y="-16" width="{w}" height="32" rx="8" fill="{TEAL}"/>'
               f'<text x="0" y="5" text-anchor="middle" font-family="\'JetBrains Mono\', ui-monospace, monospace" font-size="13" '
               f'fill="#E6FFFA">{hx}</text>')
        mv_in.append(f'<g>{chip}<animateMotion dur="{P}s" begin="{b:.2f}s" repeatCount="indefinite" calcMode="linear" '
                     f'keyPoints="0;1;1" keyTimes="0;{K_IN};1" path="M{TX},{YS[i]} C290,{YS[i]} 300,{ye} 420,{ye} L560,{ye}"/></g>')
        mv_out.append(f'<g>{blk}<animateMotion dur="{P}s" begin="{bo:.2f}s" repeatCount="indefinite" calcMode="linear" '
                      f'keyPoints="0;1;1" keyTimes="0;{K_OUT};1" path="{out_path}"/></g>')
        # 不放动画时明文停的位置（沿各自路径的比例）：互不重叠，也不压住设备方块、机身和"看得懂"标签
        px, py = _bez(*paths[i], [0.42, 0.74, 0.30, 0.54, 0.38][i])
        sx = max(px, TX + 38 + w / 2 + 8)
        st_box.append((sx - w / 2, py - 16, sx + w / 2, py + 16))
        st_in.append(f'<g transform="translate({sx:.0f} {py:.0f})">{chip}</g>')
        if i in (1, 3):  # 隧道里看得见的一段约 270 px，放两块
            st_out.append(f'<g transform="translate({1085 if i == 1 else 1225} {SY - 1 if i == 1 else SY})">{blk}</g>')
    boxes = st_box + [(288, 592, 386, 616)]            # 最后一个是"看得懂"标签
    for a in range(len(boxes)):
        assert boxes[a][2] <= 430, ("静态的明文压到机身", a)
        for b_ in range(a + 1, len(boxes)):
            p_, q_ = boxes[a], boxes[b_]
            assert max(q_[0] - p_[2], p_[0] - q_[2], q_[1] - p_[3], p_[1] - q_[3]) >= 8, ("首屏静态的明文重叠", a, b_)
    # 检查一整轮：动起来的明文在看得见的一段（设备方块右边到机身左轮廓）里两两至少隔 8 像素。
    # animateMotion 的 keyPoints 按路径长度走，这里同样按长度取位置
    tracks = []
    for i, (ic, txt, bg, fg) in enumerate(devs):
        pts = [_bez(*paths[i], k / 200) for k in range(201)] + [(420 + 140 * k / 20, YE[i]) for k in range(1, 21)]
        cum = [0.0]
        for (x0, y0), (x1, y1) in zip(pts, pts[1:]):
            cum.append(cum[-1] + ((x1 - x0) ** 2 + (y1 - y0) ** 2) ** .5)
        tracks.append((pts, cum, round(len(txt) * 7.7 + 28), -(order.index(i) * P / 5) - 0.35))
    for k in range(int(P / 0.01)):
        t, live = k * 0.01, []
        for pts, cum, w, b in tracks:
            ph = (t - b) % P
            if ph < K_IN * P:
                s_ = ph / (K_IN * P) * cum[-1]
                x, y = pts[next(j for j in range(len(cum)) if cum[j] >= s_)]
                live.append((x - w / 2, y - 16, x + w / 2, y + 16))
        for a in range(len(live)):
            for b_ in range(a + 1, len(live)):
                p_, q_ = live[a], live[b_]
                seen = min(p_[2], q_[2], 430) > max(p_[0], q_[0], TX + 38)
                assert not seen or max(q_[0] - p_[2], p_[0] - q_[2], q_[1] - p_[3], p_[1] - q_[3]) >= 8, ("首屏明文重叠", t)
    o.append(f'<g class="mv"><g clip-path="url(#cin)">{"".join(mv_in)}</g><g clip-path="url(#cout)">{"".join(mv_out)}</g></g>'
             f'<g class="st">{"".join(st_in)}{"".join(st_out)}</g>')
    o.append(f'<image href="{IMG["e_flow2"]}" x="0" y="0" width="{W}" height="{Hh}"/>')
    (l1, l2), (r1, r2) = [(an[k][0] * W, an[k][1] * Hh) for k in ("ledL", "ledR")]
    o.append(f'<line x1="{l1:.0f}" y1="{l2:.0f}" x2="{r1:.0f}" y2="{r2:.0f}" stroke="{TEAL2}" stroke-width="7" stroke-linecap="round" '
             f'filter="url(#glow)" opacity=".3"><animate attributeName="opacity" values=".25;.95;.25" keyTimes="0;.18;1" '
             f'dur="{P / 5}s" begin="{-0.35 - (1 - K_IN) * P:.2f}s" repeatCount="indefinite"/></line>')
    for i, (ic, txt, bg, fg) in enumerate(devs):
        y0 = YS[i]
        o.append(f'<rect x="{TX - 38}" y="{y0 - 38}" width="76" height="76" rx="24" fill="#FFFFFF" filter="url(#tsh)"/>'
                 + gicon(ic, TX - 16, y0 - 16, 32, INK, 2.2)
                 + f'<circle cx="{TX + 30}" cy="{y0 - 30}" r="6" fill="{bg}" stroke="{fg}" stroke-width="1.5"/>')
    # 右边：入口服务器（加密隧道的另一端）
    o.append(f'<rect x="{SX - 38}" y="{SY - 38}" width="76" height="76" rx="24" fill="#FFFFFF" filter="url(#tsh)"/>'
             + gicon("server", SX - 16, SY - 16, 32, INK, 2.2)
             + f'<circle cx="{SX + 30}" cy="{SY - 30}" r="9" fill="{TEAL}"/>' + gicon("lock", SX + 23.5, SY - 36.5, 13, "#FFFFFF", 1.8))
    # 两个小标签：左边“看得懂”，右边“已加密”
    o.append(f'<circle cx="300" cy="604" r="10" fill="#FFFFFF" stroke="#D1D5DB" stroke-width="1.2"/>' + gicon("eye", 293, 597, 14, DM, 1.9)
             + f'<text x="318" y="609" font-family="Inter, system-ui, sans-serif" font-size="14" font-weight="600" fill="{DM}">Readable</text>')
    o.append(f'<circle cx="1108" cy="{SY + 62}" r="10" fill="{TEAL}"/>' + gicon("lock", 1101, SY + 55, 14, "#FFFFFF", 1.9)
             + f'<text x="1126" y="{SY + 67}" font-family="Inter, system-ui, sans-serif" font-size="14" font-weight="600" '
               f'fill="{TEAL}">Encrypted</text>')
    label = ("Animation: a phone, laptop, TV, tablet and game console send readable traffic into Lynhold. It leaves as one "
             "encrypted stream to a single server: the content is unreadable; the size of each piece stays the same.")
    return f'<svg viewBox="0 0 {W} {Hh}" width="100%" style="display:block;height:auto" role="img" aria-label="{label}">{"".join(o)}</svg>'


def hero_flow():
    return (f'<section aria-labelledby="hero-title" style="background:linear-gradient(180deg,#FFFFFF 0%,#EEF0F3 62%,#F3F4F6 100%)">'
            f'<h1 id="hero-title" style="position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap">'
            f'{C["h1a"]} {C["h1b"]}</h1>{hero_svg()}</section>')


# ---------------- 01 工作原理：沿途各方看到的“块” ----------------
# 上面一条带子：mask 到入口服务器是两层加密（外层浅青、内层深青），入口剥掉外层，出口剥掉内层，出口到网站是普通连接。
# 下面每一方一张卡片，卡片顶上画出它能看到的东西，颜色和带子对应：调制解调器、运营商只看到浅青的外层；
# 入口看到你的公网 IP 和深青的内层；出口看到要访问的网站（彩色）；网站看到出口的 IP 和对它自己的访问。
def _pill(txt, bg, fg, mono=False, border=None, icon=None):
    ff = "font-family:'JetBrains Mono',ui-monospace,monospace;font-size:12px;" if mono else "font-size:13px;font-weight:600;"
    bd = f"border:1px solid {border};" if border else ""
    ic = svg(icon, 14, fg, 2) if icon else ""
    return (f'<span style="display:inline-flex;align-items:center;gap:5px;{ff}line-height:18px;padding:4px 9px;border-radius:8px;'
            f'background:{bg};color:{fg};{bd}white-space:nowrap">{ic}{txt}</span>')


WHO_LABEL = ("From Lynhold to the entry server the traffic carries two layers of encryption. The entry server removes the outer "
             "layer; the exit server removes the inner layer and connects to the website as usual.")


def party_views():
    """每一方能看到的东西（卡片顶上那一格），颜色和加密带子对应。"""
    outer = lambda h: _pill(h, LTEAL, LTEAL_T, mono=True, border=LTEAL_B)
    inner = lambda h: _pill(h, TEAL, "#E6FFFA", mono=True)
    ip = lambda a: _pill(a, "#FFFFFF", INK, mono=True, border="#D1D5DB")
    site = lambda i: _pill(DEVS[i][1], DEVS[i][2], DEVS[i][3])
    return [_pill("Lynhold", "#FFFFFF", INK, border="#D1D5DB", icon="shieldlock") + outer("7f3a 9c1e"),
            outer("e04b 77") + outer("3d91 a2c0 5f") + outer("b8"),
            ip("198.51.100.23") + inner("c6a1 0e94"),
            site(1) + site(2),
            ip("192.0.2.41") + site(1)]


def who_strip(style="margin-top:48px", aria=True):
    """桌面版卡片上面那条分层的带子（只有 SVG）。"""
    W, Hh = 1136, 112
    cw = (W - 4 * 16) / 5
    cx = [i * (cw + 16) + cw / 2 for i in range(5)]
    y = 46
    o = []
    o.append(f'<rect x="0" y="{y - 22}" width="44" height="44" rx="14" fill="{TEAL}"/>' + gicon("shieldlock", 10, y - 12, 24, "#FFFFFF", 2))
    o.append(f'<rect x="38" y="{y - 15}" width="{cx[2] - 38}" height="30" rx="15" fill="{LTEAL}" stroke="{LTEAL_B}" stroke-width="1.5"/>')
    o.append(f'<rect x="38" y="{y - 6}" width="{cx[3] - 38}" height="12" rx="6" fill="{TEAL}"/>')
    o.append(f'<line x1="{cx[3]}" y1="{y}" x2="{cx[4]}" y2="{y}" stroke="#9CA3AF" stroke-width="2"/>')
    for x in cx:
        o.append(f'<circle cx="{x:.1f}" cy="{y}" r="9" fill="#FFFFFF" stroke="{INK}" stroke-width="2"/>')
    t = 'font-family="Inter, system-ui, sans-serif" font-size="13" font-weight="600" text-anchor="middle"'
    o.append(f'<text x="{(38 + cx[2]) / 2:.0f}" y="{y + 44}" {t} fill="{LTEAL_T}">Two layers of encryption</text>')
    o.append(f'<text x="{(cx[2] + cx[3]) / 2:.0f}" y="{y + 44}" {t} fill="{TEAL}">One layer</text>')
    o.append(f'<text x="{(cx[3] + cx[4]) / 2:.0f}" y="{y + 44}" {t} fill="{DM}">Ordinary connection</text>')
    a11y = f'role="img" aria-label="{WHO_LABEL}"' if aria else 'aria-hidden="true"'
    return f'<svg viewBox="0 0 {W} {Hh}" width="100%" style="display:block;height:auto;{style}" {a11y}>{"".join(o)}</svg>'


def who_sees():
    strip = who_strip()
    views = party_views()
    cards = []
    for i, (ic, name, sees, hid) in enumerate(C["parties"]):
        cards.append(
            f'<div class="card" style="padding:24px 20px"><div style="display:flex;align-items:center;gap:10px">'
            f'<span style="width:40px;height:40px;border-radius:14px;background:{SOFT};display:flex;align-items:center;justify-content:center;'
            f'color:{INK}">{svg(ic, 20, "currentColor", 1.8)}</span><p style="margin:0;font-size:17px;line-height:24px;font-weight:700">{name}</p></div>'
            f'<div aria-hidden="true" style="margin-top:16px;min-height:64px;padding:10px;border-radius:14px;background:{SOFT};display:flex;'
            f'flex-wrap:wrap;align-content:flex-start;gap:6px">{views[i]}</div>'
            f'<p style="margin:14px 0 0;display:flex;gap:8px;font-size:15px;line-height:23px">{svg("check", 18, AC, 2.2)}'
            f'<span>Sees {sees[0].lower() + sees[1:]}</span></p>'
            f'<p style="margin:10px 0 0;display:flex;gap:8px;font-size:15px;line-height:23px;color:{DM}">{svg("lock", 18, DF, 2)}'
            f'<span>Can’t see {hid[0].lower() + hid[1:]}</span></p></div>')
    return strip + ('<div style="margin-top:8px;display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:16px">'
                    + "".join(cards) + '</div>')


# ---------------- 02 断网保护：隧道断开时，明文停在路由器门口 ----------------
# 10 秒一轮：0–4 秒已保护（明文进去、密文出去）；4–7 秒隧道断了（隧道上一道红色缺口，指示灯变红，门口一道红线，
# 明文排队停在门口，一个都不出去，还在隧道里没过缺口的密文丢掉）；7 秒线路恢复，排队的明文依次进去，又有密文出去。
# 下面三张状态卡片用同样 10 秒的 CSS 动画轮流点亮。
T_B, T_R, PG = 4.0, 7.0, 10.0


def _blocked(t):
    return T_B <= t % PG < T_R


GUARD_KF = []                                          # 断网保护动画的 CSS 关键帧（和下面三张状态卡片用同一个时钟）


def _kf(name, frames, dur, delay=0.0, timing="linear"):
    GUARD_KF.append(f"@keyframes {name}{{" + "".join(f"{p:.3f}%{{{d}}}" for p, d in frames) + "}")
    return f"animation:{name} {dur}s {timing} {delay:.2f}s infinite"


def guard_svg():
    """断网保护的动态图（只有 SVG）；关键帧收在 GUARD_KF 里。"""
    GUARD_KF.clear()
    W, Hh = 1136, 330
    k = 0.52
    ix, iy = 568 - 720 * k, 200 - 490 * k            # 渲染图的位置：机身中心放在 (568, 200)
    LANE, X0, XEND, V = 200, -90, 600, 110.0
    BODY_L, BODY_R = 438 * k + ix, 1015 * k + ix      # 机身左右轮廓
    GATE = BODY_L - 8                                  # 断开时门口的红线
    SX = 1064                                          # 右边服务器方块的中心
    BX0, BX1, VB = 640, 1120, 150.0                    # 密文：从机身里出发，走进服务器方块
    CUT = 880
    an = json.loads((Path(__file__).parent.parent / "assets" / "img" / "mask-render-e-flow2.json").read_text())
    led = [(an[n][0] * 1440 * k + ix, an[n][1] * 720 * k + iy) for n in ("ledL", "ledR")]

    # 按时间一步一步模拟（每步 0.02 秒）。每 PG/6 秒在画面左边外出一块，一轮 6 块。
    # 规则：块按出现顺序排队，和前一块至少隔 8 px；断开期间，还没碰到门口的块停在门口；
    # 比原定时间落后的块用快速度追（追上就恢复正常速度），快速度不超过密文速度，所以出来的密文不会叠在一起。
    seq = [0, 1, 2, 3, 4, 1]                           # 一轮 6 块，相邻两块不重样（含一轮的首尾）
    VF, DT, NCYC = VB, 0.02, 6
    chips = []
    for n in range(len(seq) * NCYC):
        dev = DEVS[seq[n % len(seq)]]
        chips.append({"e": 0.3 + PG / len(seq) * n, "dev": dev, "w": round(len(dev[1]) * 7.2 + 26), "x": None, "tr": []})
    for step in range(int((NCYC * PG + PG) / DT) + 1):
        t = step * DT
        prev = None
        for c in chips:
            if t + 1e-9 < c["e"]:
                break
            w = c["w"]
            lim = prev["x"] - (prev["w"] / 2 + 8 + w / 2) if prev and prev["x"] < XEND else 1e9
            if c["x"] is None:
                c["x"] = min(X0, lim)                    # 前面的还没走远：在画面外等
            elif c["x"] < XEND:
                sched = X0 + V * (t - c["e"])
                nx = min(c["x"] + (VF if c["x"] < sched - 0.5 else V) * DT, max(sched, c["x"]), lim)
                if _blocked(t) and c["x"] + w / 2 <= GATE - 4 + 0.01:
                    nx = min(nx, GATE - 4 - w / 2)
                c["x"] = min(max(nx, c["x"]), XEND)
            c["tr"].append((t, c["x"]))
            prev = c
    def trace(c):
        # 片段线性压缩：只留速度变化的点
        pts = [(t - c["e"], max(x, X0)) for t, x in c["tr"]]
        pts[0] = (0.0, pts[0][1])                      # keyTimes 必须从 0 开始，否则整个动画无效
        end = next(i for i, (_, x) in enumerate(pts) if x >= XEND)
        pts = pts[: end + 1]
        keep = [pts[0]]
        for i in range(1, len(pts) - 1):
            (t0, x0), (t1, x1), (t2, x2) = keep[-1], pts[i], pts[i + 1]
            if abs((x1 - x0) / (t1 - t0) - (x2 - x1) / (t2 - t1)) > 1:
                keep.append(pts[i])
        keep.append(pts[-1])
        return keep
    def t_cross(c, xc):
        for (t0, x0), (t1, x1) in zip(c["tr"], c["tr"][1:]):
            if x0 < xc <= x1:
                return t0 + (xc - x0) / (x1 - x0) * (t1 - t0)
    cyc = lambda m: [c for c in chips if m * PG <= c["e"] < (m + 1) * PG]
    def at(c, tau):                                    # 出现以后 tau 秒的位置
        t = max(c["e"] + tau, c["tr"][0][0])
        return next((x0 + (x1 - x0) * (t - t0) / (t1 - t0) for (t0, x0), (t1, x1) in zip(c["tr"], c["tr"][1:]) if t0 <= t <= t1), XEND)
    for a_, b_ in zip(cyc(NCYC - 3), cyc(NCYC - 2)):
        assert all(abs(max(at(a_, i / 10), X0) - max(at(b_, i / 10), X0)) < 1 for i in range(100)), "断网保护的动画还没到稳定状态"
    mid = cyc(NCYC - 2)
    for c in mid:
        c["ev"], c["t_in"] = trace(c), t_cross(c, 520)
        assert c["ev"][-1][0] < PG - 0.05, ("一块明文一轮之内走不完", c["ev"][-1])
    o = []
    o.append('<defs><filter id="gglow" x="-50%" y="-400%" width="200%" height="900%"><feGaussianBlur stdDeviation="4"/></filter>'
             f'<filter id="gsh" x="-30%" y="-30%" width="160%" height="170%"><feDropShadow dx="0" dy="5" stdDeviation="8" flood-color="#111827" flood-opacity=".10"/></filter>'
             f'<clipPath id="gout"><rect x="0" y="0" width="{SX - 32}" height="{Hh}"/></clipPath></defs>')
    # 隧道
    o.append(f'<rect x="{BODY_R - 20:.0f}" y="{LANE - 20}" width="{SX - BODY_R + 20:.0f}" height="40" rx="20" fill="{TEAL2}" fill-opacity=".2"/>')
    mv_in, mv_out = [], []
    for j, c in enumerate(mid):
        txt, bg, fg = c["dev"][1], c["dev"][2], c["dev"][3]
        w = c["w"]
        chip = (f'<rect x="{-w / 2:.0f}" y="-14" width="{w}" height="28" rx="14" fill="{bg}"/>'
                f'<text x="0" y="4.5" text-anchor="middle" font-family="Inter, system-ui, sans-serif" font-size="13" font-weight="600" fill="{fg}">{txt}</text>')
        fr = [(t / PG * 100, f"transform:translate({x:.1f}px,{LANE}px)") for t, x in c["ev"]] + [(100, f"transform:translate({XEND}px,{LANE}px)")]
        assert all(b[0] > a[0] for a, b in zip(fr, fr[1:])), fr
        mv_in.append(f'<g style="{_kf(f"gc{j}", fr, PG, c["e"] % PG - PG)}">{chip}</g>')
        # 密文：明文进到机身里（中心过 x=520）的时候出发；断开期间不出发；断开那一刻还没过缺口的丢掉
        tb = c["t_in"]
        if _blocked(tb):
            continue
        hx = _hex(max(4, round((w - 22) / 7.4)), int(c["e"] * 10))[: max(4, round((w - 22) / 7.4))]
        blk = (f'<rect x="{-w / 2:.0f}" y="-14" width="{w}" height="28" rx="7" fill="{TEAL}"/>'
               f'<text x="0" y="4.5" text-anchor="middle" font-family="\'JetBrains Mono\', ui-monospace, monospace" font-size="12" fill="#E6FFFA">{hx}</text>')
        dur_b = (BX1 - BX0) / VB
        nb = (tb // PG) * PG + T_B                     # 这块出发以后的下一次断开
        nb += PG if nb <= tb else 0
        fr = [(0, f"transform:translate({BX0}px,{LANE}px)"), (dur_b / PG * 100, f"transform:translate({BX1}px,{LANE}px)"),
              (100, f"transform:translate({BX1}px,{LANE}px)")]
        if nb < tb + dur_b and BX0 + VB * (nb - tb) < CUT:
            # 断开那一刻还没过缺口：丢掉，一直不见到走完（终点在服务器方块后面，clip 之外）
            td = (nb - tb) / PG * 100
            fr += [(0, "opacity:1"), (td, "opacity:1"), (td + 0.01, "opacity:0"), (100, "opacity:0")]
        fr.sort(key=lambda f: f[0])
        mv_out.append(f'<g style="{_kf(f"gb{j}", fr, PG, tb % PG - PG)}">{blk}</g>')
    o.append(f'<g class="mv"><g>{"".join(mv_in)}</g><g clip-path="url(#gout)">{"".join(mv_out)}</g></g>')
    # 不放动画时：画断开的那一刻（三块明文排在门口）
    st, left = [], GATE - 4
    for i in (1, 3, 0):
        txt, bg, fg = DEVS[i][1], DEVS[i][2], DEVS[i][3]
        w = round(len(txt) * 7.2 + 26)
        st.append(f'<g transform="translate({left - w / 2:.0f} {LANE})"><rect x="{-w / 2:.0f}" y="-14" width="{w}" height="28" rx="14" fill="{bg}"/>'
                  f'<text x="0" y="4.5" text-anchor="middle" font-family="Inter, system-ui, sans-serif" font-size="13" font-weight="600" fill="{fg}">{txt}</text></g>')
        left -= w + 8
    o.append(f'<g class="st">{"".join(st)}</g>')
    o.append(f'<image href="{IMG["e_flow2"]}" x="{ix:.1f}" y="{iy:.1f}" width="{1440 * k:.1f}" height="{720 * k:.1f}"/>')
    # 指示灯：平时青色，断开时红色闪
    (a1, a2), (b1, b2) = led
    ln = f'x1="{a1:.0f}" y1="{a2:.0f}" x2="{b1:.0f}" y2="{b2:.0f}" stroke-width="6" stroke-linecap="round" filter="url(#gglow)"'
    pb, pr = T_B / PG * 100, T_R / PG * 100
    o.append(f'<line class="mv" {ln} stroke="{TEAL2}" style="opacity:.7;{_kf("gled", [(0, "opacity:.7"), (pb, "opacity:0"), (pr, "opacity:.7"), (100, "opacity:.7")], PG, 0, "step-end")}"/>')
    blink = _kf("gblink", [(0, "opacity:.35"), (50, "opacity:1"), (100, "opacity:.35")], 1)
    red = lambda moving: (f'<line {ln} stroke="#EF4444"' + (f' style="{blink}"' if moving else '') + '/>'
           f'<rect x="{GATE - 2:.0f}" y="{LANE - 24}" width="4" height="48" rx="2" fill="#DC2626"/>'
           f'<rect x="{CUT - 14}" y="{LANE - 22}" width="28" height="44" fill="#F3F4F6"/>'
           f'<circle cx="{CUT}" cy="{LANE}" r="14" fill="#FFFFFF" stroke="#DC2626" stroke-width="2"/>' + gicon("x", CUT - 8, LANE - 8, 16, "#DC2626", 2.4))
    gred = _kf("gred", [(0, "opacity:0"), (pb, "opacity:1"), (pr, "opacity:0"), (100, "opacity:0")], PG, 0, "step-end")
    o.append(f'<g class="mv" style="opacity:0;{gred}">{red(True)}</g>')
    o.append(f'<g class="st">{red(False)}</g>')
    # 右边：入口服务器
    o.append(f'<rect x="{SX - 32}" y="{LANE - 32}" width="64" height="64" rx="20" fill="#FFFFFF" filter="url(#gsh)"/>'
             + gicon("server", SX - 14, LANE - 14, 28, INK, 2.1))
    label = ("Animation: while the tunnel is up, traffic enters Lynhold and leaves encrypted. When the tunnel goes down, the connection "
             "is cut, the indicator turns red and traffic waits at Lynhold; nothing leaves. When the line is back, traffic flows again.")
    return f'<svg viewBox="0 0 {W} {Hh}" width="100%" style="display:block;height:auto" role="img" aria-label="{label}">{"".join(o)}</svg>'


def guard_anim():
    return f'<div style="margin-top:48px;border-radius:28px;background:{SOFT};overflow:hidden">{guard_svg()}</div>'


# ---------------- 06 时间线：已完成 / 下一步 / 计划中 / 以后，没有日期 ----------------
TL_CSS = ("@keyframes tlp{0%{transform:scale(.75);opacity:.55}100%{transform:scale(1.3);opacity:0}}"
          ".tlp{animation:tlp 2.4s ease-out infinite}@media (prefers-reduced-motion:reduce){.tlp{display:none}}")
TL_CHIP = {"Done": (ACS, AC), "Next": (AC, "#FFFFFF"), "Planned": (SOFT, DM), "Later": (SOFT, DF)}


def tl_node(st):
    base = "position:relative;flex:none;display:flex;width:32px;height:32px;box-sizing:border-box;border-radius:999px;align-items:center;justify-content:center;"
    if st == "Done":
        return f'<span style="{base}background:{AC}">{svg("check", 16, "#FFFFFF", 2.8)}</span>'
    if st == "Next":
        return (f'<span style="{base}background:#FFFFFF;border:3px solid {AC}"><span class="tlp" style="position:absolute;inset:-8px;'
                f'border-radius:999px;border:2px solid {AC};opacity:0"></span><span style="width:10px;height:10px;border-radius:999px;background:{AC}"></span></span>')
    return f'<span style="{base}background:#FFFFFF;border:2px {"dashed" if st == "Later" else "solid"} #D1D5DB"></span>'


def tl_seg(st, nxt, vertical=False):
    d = "180deg" if vertical else "90deg"
    if st == "Done":
        return f"background:linear-gradient({d},{AC},#D1D5DB)"
    if nxt == "Later":
        return f"background:repeating-linear-gradient({d},#D1D5DB 0 6px,transparent 6px 12px)"
    return "background:#D1D5DB"


def tl_chip(st):
    bg, fg = TL_CHIP[st]
    return (f'<span style="display:inline-block;font-size:13px;line-height:18px;font-weight:600;padding:3px 10px;border-radius:999px;'
            f'background:{bg};color:{fg}">{st}</span>')


def timeline():
    items = C["tl_items"]
    o = [f'<ol style="list-style:none;margin:56px 0 0;padding:0;display:grid;grid-template-columns:repeat({len(items)},minmax(0,1fr));gap:24px">']
    for i, (st, name, desc) in enumerate(items):
        seg = (f'<span aria-hidden="true" style="position:absolute;top:15px;left:40px;right:-16px;height:2px;{tl_seg(st, items[i + 1][0])}"></span>'
               if i < len(items) - 1 else "")
        o.append(f'<li style="position:relative">{seg}{tl_node(st)}<p style="margin:22px 0 0">{tl_chip(st)}</p>'
                 f'<p style="margin:12px 0 0;font-size:21px;line-height:30px;font-weight:700">{name}</p>'
                 f'<p class="dm" style="margin:6px 0 0;font-size:16px;line-height:26px">{desc}</p></li>')
    o.append('</ol>')
    return "".join(o)


def build():
    o = []
    w = o.append
    w('<div class="E">')
    w('<header><nav aria-label="Main" class="w" style="display:flex;align-items:center;justify-content:space-between;gap:16px;height:80px">')
    w(f'<a href="#top" style="display:inline-flex;align-items:center;gap:10px;min-height:44px;text-decoration:none">'
      f'<span aria-hidden="true" style="width:28px;height:28px;border-radius:9px;background:{AC};display:flex;align-items:center;'
      f'justify-content:center;color:#fff">{svg("shieldlock", 17, "#fff", 2)}</span>'
      f'<span style="font-size:22px;line-height:28px;font-weight:700;letter-spacing:-.02em">Lynhold</span></a>')
    w('<div style="display:flex;align-items:center;gap:28px;font-size:15px;line-height:20px;font-weight:500">')
    for href, name in C["nav"][:4] + [("#timeline", "Timeline")] + C["nav"][4:]:
        w(f'<a href="{href}" style="color:{DM};text-decoration:none;display:inline-flex;align-items:center;min-height:44px">{name}</a>')
    w(f'<a class="btn" href="#notify" style="min-height:44px;padding:0 20px;font-size:15px">{C["cta1"]}</a></div></nav></header>')
    w('<main id="top" style="flex:1;display:flex;flex-direction:column">')

    w(hero_flow())

    # 01 工作原理
    w('<section id="how" class="sec soft" aria-labelledby="how-title"><div class="w">')
    w(sh(C["how"], "how-title"))
    w(who_sees())
    w(f'<div class="card" style="margin-top:16px;padding:28px 32px;display:flex;align-items:center;gap:24px">'
      f'<span style="flex:none;width:56px;height:56px;border-radius:18px;background:{ACS};display:flex;align-items:center;'
      f'justify-content:center">{svg("layers", 28, AC, 1.8)}</span><div><p style="margin:0;font-size:20px;line-height:30px;font-weight:700">'
      f'{C["hop_a"]}{C["hop_b"]}</p><p class="dm" style="margin:2px 0 0;font-size:16px;line-height:26px">{C["hop_c"]} '
      f'{C["out_title"]}: {"; ".join(x[0].lower() + x[1:] for x in C["out_items"])}.</p></div></div>')
    w('</div></section>')

    # 02 断网保护
    w('<section id="guard" class="sec" aria-labelledby="guard-title"><div class="w">')
    w(sh(C["guard"], "guard-title"))
    w(guard_anim())
    w('<ol style="list-style:none;margin:16px 0 0;padding:0;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px">')
    looks = [(ACS, AC, "shieldcheck"), ("#FEF2F2", "#B91C1C", "x"), (ACS, AC, "refresh")]
    for j, ((name, desc), (bg, fg, ic)) in enumerate(zip(C["states"], looks)):
        w(f'<li class="ks ks{j + 1}" style="border-radius:24px;background:{bg};padding:32px"><span style="width:52px;height:52px;border-radius:999px;background:#fff;'
          f'display:flex;align-items:center;justify-content:center">{svg(ic, 26, fg, 2.2)}</span>'
          f'<p style="margin:20px 0 0;font-size:24px;line-height:32px;font-weight:700;color:{fg}">{name}</p>'
          f'<p style="margin:6px 0 0;color:{INK}">{desc}</p></li>')
    w('</ol></div></section>')

    # 03 设备安全
    w('<section id="device" class="sec soft" aria-labelledby="device-title"><div class="w">')
    w(sh(C["device"], "device-title"))
    w('<ul style="list-style:none;margin:48px 0 0;padding:0;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px">')
    for ic, name, desc in C["dev"]:
        w(f'<li class="card" style="padding:32px"><span style="width:52px;height:52px;border-radius:16px;background:{ACS};display:flex;'
          f'align-items:center;justify-content:center">{svg(ic, 26, AC, 1.9)}</span><p style="margin:20px 0 0;font-size:21px;line-height:30px;'
          f'font-weight:700">{name}</p><p class="dm" style="margin:6px 0 0">{desc}</p></li>')
    w('</ul></div></section>')

    # 04 设置
    w('<section id="setup" class="sec" aria-labelledby="setup-title"><div class="w">')
    w(sh(C["setup"], "setup-title", center=True))
    w('<ol style="list-style:none;margin:56px 0 0;padding:0;display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:24px;text-align:center">')
    for i, (name, desc) in enumerate(C["steps"]):
        w(f'<li><span style="width:72px;height:72px;margin:0 auto;border-radius:999px;background:{AC};color:#fff;display:flex;'
          f'align-items:center;justify-content:center;font-size:28px;font-weight:700">{i + 1}</span>'
          f'<p style="margin:20px 0 0;font-size:20px;line-height:30px;font-weight:700">{name}</p><p class="dm" style="margin:4px 0 0">{desc}</p></li>')
    w('</ol></div></section>')

    # 05 规格
    w('<section id="spec" class="sec soft" aria-labelledby="spec-title"><div class="w">')
    w(sh(C["spec"], "spec-title"))
    w('<dl class="card" style="margin:48px 0 0;padding:8px 40px">')
    for i, (k, v) in enumerate(C["specs"]):
        if isinstance(v, list):
            v = '<span style="display:flex;flex-wrap:wrap;gap:8px">' + "".join(
                f'<span style="font-size:15px;line-height:22px;padding:4px 12px;border-radius:999px;background:{SOFT}">{x}</span>' for x in v) + '</span>'
        bb = f"border-bottom:1px solid {LN};" if i < len(C["specs"]) - 1 else ""
        w(f'<div style="display:grid;grid-template-columns:200px minmax(0,1fr);gap:24px;padding:22px 0;{bb}"><dt style="font-weight:700">{k}</dt>'
          f'<dd class="dm" style="margin:0">{v}</dd></div>')
    w(f'</dl><p style="margin:16px 0 0;font-size:14px;line-height:22px;color:{DF}">{C["spec_note"]}</p></div></section>')

    # 06 时间线
    w('<section id="timeline" class="sec" aria-labelledby="tl-title"><div class="w">')
    w(sh(C["tl"], "tl-title"))
    w(timeline())
    w('</div></section>')

    # 07 常见问题
    w('<section id="faq" class="sec soft" aria-labelledby="faq-title"><div class="w" style="max-width:920px">')
    w(sh(C["faq_h"], "faq-title", center=True))
    w('<div style="margin-top:48px;display:flex;flex-direction:column;gap:12px">')
    for i, (q, a_) in enumerate(C["faq"]):
        op = " open" if i == 0 else ""
        w(f'<details{op} class="card" style="padding:0 28px"><summary style="display:flex;justify-content:space-between;align-items:center;'
          f'gap:16px;min-height:76px;font-size:19px;line-height:28px;font-weight:700">{q}<span style="flex:none;width:36px;height:36px;'
          f'border-radius:999px;background:{SOFT};display:flex;align-items:center;justify-content:center">{svg("plus", 18, AC, 2.4, "pl")}</span>'
          f'</summary><p class="dm" style="margin:0;padding:0 56px 26px 0">{a_}</p></details>')
    w('</div></div></section>')

    # 通知
    w('<section id="notify" aria-labelledby="nt-title" style="padding:112px 0"><div class="w">')
    w(f'<div style="border-radius:40px;background:{AC};color:#fff;padding:72px 64px;display:grid;grid-template-columns:1fr 1fr;gap:48px;'
      f'align-items:center"><div><h2 id="nt-title" class="h2" style="margin:0;color:#fff">{C["nt_h2"]}</h2>'
      f'<p style="margin:12px 0 0;font-size:19px;line-height:31px;color:#CCFBF1">{C["nt_p"]}</p></div>'
      f'<form onsubmit="return false"><label for="em" style="display:block;font-size:15px;line-height:22px;font-weight:600">{C["email"]}</label>'
      f'<div style="margin-top:10px;display:flex;gap:10px"><input id="em" type="email" autocomplete="email" placeholder="name@example.com" '
      f'style="flex:1;min-width:0;height:56px;box-sizing:border-box;padding:0 22px;border-radius:999px;border:0;background:#fff;color:{INK};font:inherit">'
      f'<button type="submit" style="height:56px;padding:0 26px;border-radius:999px;border:0;background:{INK};color:#fff;font:inherit;'
      f'font-weight:600;cursor:pointer">{C["nt_btn"]}</button></div><p style="margin:12px 0 0;font-size:14px;line-height:22px;color:#CCFBF1">'
      f'{C["nt_note"]}</p></form></div>')
    w('</div></section>')
    w('</main>')
    w(f'<footer style="border-top:1px solid {LN}"><div class="w" style="padding-top:24px;padding-bottom:32px;font-size:14px;line-height:22px;'
      f'color:{DF}">{C["footer"]}</div></footer>')
    w('</div>')
    return page("mask teaser · E Home", FONTS, CSS + "\n" + "".join(GUARD_KF) + TL_CSS, "\n".join(o), H)
