"""首屏的两个版本（D104），设计稿在设计画布"mask 官网首屏 · 新设计稿"：

  B（密文海报，b.html）：深色底上是字符雨（assets/site.js 画在 canvas 上），巨大的 "Encrypted" 压在路由器后面，
     一条带子横穿机身：左边明文，右边密文；
  A（分界线，首页 index.html）：左半边浅色、右半边深色，路由器压在分界线上，左边明文进，右边密文出。窄屏上改成上下分界。

首屏是按画板排好的一张"海报"，整体等比缩放，保证在任何屏幕上都是同一张图：
  - 宽度 1120 以上用横版画板（1440×760，内容左右各留 64）。缩放比例 --u 取"宽度 / 1440"和"(屏幕高 - 导航栏 80) / 760"里小的那个，
    所以海报总是整个放得下，导航栏加首屏正好一屏；屏幕太矮时比例不再缩小（下限 .74），首屏变高，可以往下滚；
  - 1120 以下用竖版画板（390 宽），比例取"宽度 / 390"和"(屏幕高 - 导航栏 60) / 海报高"里小的那个，海报下面是正常排版的文字。
画板里的位置、大字都乘 --u；正文、按钮、等宽小字乘 --t（不超过 --u，比例大于 1 时只放大一半，最多 1.2 倍），
字只会比它的位置小，不会挤到别的东西上。宽度用容器单位 cqw（容器是包住整页的 .pg，不含滚动条）。
"""
from common import C, svg, RENDER_ALT, RENDER_NOTE
from style_e import DEVS, _hex

# 正面渲染图：mask-render-e-phone2.webp 按不透明区域裁出来（1x），2x 是同一视角（render/：v=white&led=1&az=-5&el=23.875&
# d=617.1875&fov=22.75&ty=59.875，w=2340&h=1920）按同一个框放大两倍裁的。sizes 按画板里路由器最宽时占屏幕宽度的比例写
IMG, IMG2 = "assets/img/mask-render-front.webp", "assets/img/mask-render-front-2x.webp"
IMG_W, IMG_H = 1065, 860
IMG_TAG = (f'<img class="{{cls}}" src="{IMG}" srcset="{IMG} {IMG_W}w, {IMG2} {IMG_W * 2}w" '
           f'sizes="(min-width:1120px) 36vw, 77vw" width="{IMG_W}" height="{IMG_H}" alt="{RENDER_ALT}">')
TEAL, TEAL_L, AMBER, AMBER_L = "#2DD4BF", "#5EEAD4", "#FDE68A", "#FCD34D"
B_BG, A_LIGHT, A_DARK = "#0A0F0E", "#E9ECEA", "#0A100F"
FIELD_ROWS, FIELD_CHARS = 48, 300                    # 没有脚本时的静态密文：行数、每行的字符数
ARROW = ('<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
         'stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14M13 6l6 6-6 6"/></svg>')
MONO = '"JetBrains Mono",monospace'
DISPLAY = '"Space Grotesk",Inter,sans-serif'

LW, LH = 1440, 760          # 横版画板（导航栏下面的部分）
PW, PB, PA = 390, 550, 720  # 竖版画板的宽度，B、A 两张海报的高度
BP = 1120


def u(n):
    """画板上的 n 像素"""
    return f"calc({n:g} * var(--u))"


def t(n):
    """正文、按钮、小字的 n 像素"""
    return f"calc({n:g} * var(--t))"


BLEED = f"left:calc({LW / 2:g} * var(--u) - 50cqw);width:100cqw"          # 横版：从画板里伸到屏幕两边
BLEED_P = f"left:calc({PW / 2:g} * var(--u) - 50cqw);width:100cqw"        # 竖版
BLEED_R = f"right:calc({LW / 2:g} * var(--u) - 50cqw)"                    # 横版：右边伸到屏幕边上
BLEED_RP = f"right:calc({PW / 2:g} * var(--u) - 50cqw)"


def btn(h, fs, px):
    return (f"display:inline-flex;align-items:center;gap:{t(8)};min-height:{t(h)};padding:0 {t(px)};box-sizing:border-box;"
            f"border-radius:999px;font-size:{t(fs)};line-height:1.2;font-weight:600;text-decoration:none")


def unit(w, h, hdr, floor):
    return f"--u:min(100cqw / {w}, max((100svh - {hdr}px) / {h}, {floor}px))"


CSS = f"""
.pg{{container-type:inline-size}}
.xb,.xa,body.vb header,body.va header{{--t:min(var(--u), .5px + var(--u) / 2, 1.2px)}}
.xb,body.vb header{{{unit(PW, PB, 60, .8)}}}
.xa,body.va header{{{unit(PW, PA, 60, .8)}}}
.xst{{position:relative;width:{u(PW)};height:{u(PB)};margin:0 auto}}
.xa .xst{{height:{u(PA)}}}
.xst>*{{position:absolute;margin:0}}
.xh{{left:0;top:0;width:100%;height:100%}}
.xh span{{position:absolute;white-space:nowrap;font-family:{DISPLAY};font-weight:700}}
.xr{{display:block;height:auto}}
.xa-a,.xb-a{{display:flex;flex-wrap:wrap;gap:{t(12)}}}
.xa-a a,.xb-a a{{{btn(52, 16, 24)}}}
.xa-a svg,.xb-a svg{{width:{t(17)};height:{t(17)}}}

.xb{{position:relative;overflow:hidden;background:{B_BG};color:#F2F5F4}}
.xb-rain,.xb-f{{position:absolute;left:0;top:0;width:100%;height:{u(430)};pointer-events:none;
-webkit-mask-image:linear-gradient(180deg,#000 calc(100% - {u(80)}),transparent);mask-image:linear-gradient(180deg,#000 calc(100% - {u(80)}),transparent)}}
.xb-f{{overflow:hidden;font:{t(13)}/{t(22)} {MONO};color:rgba(45,212,191,.16);white-space:pre;user-select:none}}
.xb.rain .xb-f{{display:none}}
.xb-band{{top:{u(418)};height:{u(PB - 418)};{BLEED_P};background:{B_BG}}}
.xb-h1{{left:{u(16)};top:{u(14)};font-size:{u(30)};line-height:{u(36)};letter-spacing:-.03em}}
.xb-h2{{left:0;width:100%;top:{u(40)};text-align:center;font-size:{u(80)};line-height:{u(80)};letter-spacing:-.055em;color:{TEAL}}}
.xb-h3{{right:{u(16)};top:{u(124)};font-size:{u(30)};line-height:{u(36)};letter-spacing:-.03em}}
.xb-h span{{text-shadow:0 0 {u(18)} {B_BG},0 0 {u(6)} {B_BG}}}
.xb-r{{left:{u(45)};top:{u(166)};width:{u(300)}}}
.xb-p{{left:{u(16)};top:{u(428)};width:{u(358)}}}
.xb-c{{left:{u(16)};top:{u(478)};{BLEED_RP};overflow:hidden}}
.xb-lb{{margin:0;font:{t(12)}/{t(16)} {MONO};letter-spacing:.1em;text-transform:uppercase;color:{AMBER_L}}}
.xb-c .xb-lb{{color:{TEAL}}}
.xb-row{{margin:{t(4)} 0 0;display:flex;align-items:center;gap:{t(10)};font:{t(15)}/{t(22)} {MONO};white-space:nowrap;overflow:hidden}}
.xb-p .xb-row{{color:{AMBER}}}
.xb-c .xb-row{{color:{TEAL}}}
.xb-dev{{font-size:{t(12)};letter-spacing:.08em;text-transform:uppercase;color:{AMBER_L}}}
.xb-dash{{flex:1;min-width:{t(24)};border-top:1px dashed rgba(253,230,138,.5)}}
.xb-n{{margin:{t(4)} 0 0;font-size:{t(13)};line-height:{t(18)};color:#8E9A97}}
.xb-b{{position:relative;background:{B_BG};padding-top:20px;padding-bottom:56px}}
.xb-lead{{margin:0;font-size:17px;line-height:27px;color:#C3CBC8}}
.xb-a{{margin-top:20px}}
.xb-b2{{box-shadow:inset 0 0 0 1px #3A4744;color:#F2F5F4}}
.xb-b .xb-a a{{min-height:48px;padding:0 22px;font-size:15px;gap:8px}}
.xb-b .xb-a svg{{width:16px;height:16px}}
.xb-sp{{margin:32px 0 0}}
.xb-sp div{{display:grid;grid-template-columns:140px minmax(0,1fr);gap:16px;padding:9px 0;border-top:1px solid #1F2A28}}
.xb-sp dt{{font:12px/20px {MONO};letter-spacing:.08em;text-transform:uppercase;color:#8E9A97}}
.xb-sp dd{{margin:0;font-size:15px;line-height:20px;color:#E6EBE9}}
.xb-note{{margin:12px 0 0;font-size:12px;line-height:18px;color:#8E9A97}}
.xb :focus-visible,.xa-dk :focus-visible{{outline-color:{TEAL_L}}}

.xa{{position:relative;overflow:hidden;color:#0B1110;
background:linear-gradient(180deg,{A_LIGHT} {u(352)},{A_DARK} {u(352)})}}
.xa-h1{{left:{u(16)};top:{u(14)};font-size:{u(44)};line-height:{u(48)};letter-spacing:-.035em}}
.xh .xa-h2{{left:{u(16)};top:{u(434)};width:{u(358)};white-space:normal;font-size:{u(44)};line-height:{u(48)};letter-spacing:-.035em;color:#F2F5F4}}
.xa-lb{{margin:0;display:flex;align-items:center;gap:{t(8)};font:{t(12)}/{t(16)} {MONO};letter-spacing:.1em;text-transform:uppercase;color:#4A5451}}
.xa-lb svg{{width:{t(16)};height:{t(16)}}}
.xa-p{{left:{u(16)};top:{u(80)};width:{u(358)}}}
.xa-rows{{list-style:none;margin:{t(10)} 0 0;padding:0;display:flex;flex-wrap:wrap;gap:{t(8)} {t(14)};font:{t(14)}/{t(24)} {MONO}}}
.xa-p li{{display:flex;align-items:center;gap:{t(8)};white-space:nowrap}}
.xa-dev{{font-size:{t(12)};letter-spacing:.08em;text-transform:uppercase;color:#5B6461}}
.xa-mk{{padding:{t(1)} {t(6)};border-radius:3px;background:{AMBER};color:#1F2725}}
.xa-r{{left:{u(55)};top:{u(198)};width:{u(280)};filter:drop-shadow(0 0 1px rgba(11,17,16,.5)) drop-shadow(0 {u(18)} {u(24)} rgba(11,17,16,.18))}}
.xa-c{{left:{u(16)};top:{u(548)};{BLEED_RP};overflow:hidden;color:#F2F5F4}}
.xa-c .xa-lb{{color:{TEAL}}}
.xa-hx{{margin-top:{t(8)};font:{t(14)}/{t(24)} {MONO};color:{TEAL};white-space:nowrap}}
.xa-n{{margin:{t(6)} 0 0;font-size:{t(13)};line-height:{t(18)};color:#8E9A97}}
.xa-dk{{position:relative;background:{A_DARK};color:#F2F5F4;padding-top:20px;padding-bottom:56px}}
.xa-lead{{margin:0;font-size:17px;line-height:27px;color:#C3CBC8}}
.xa-l .xa-a{{margin-top:20px}}
.xa-b2{{box-shadow:inset 0 0 0 1px #3A4744;color:#F2F5F4}}
.xa-dk .xa-a a{{min-height:48px;padding:0 22px;font-size:15px;gap:8px}}
.xa-dk .xa-a svg{{width:16px;height:16px}}
.xa-f{{list-style:none;margin:32px 0 0;padding:20px 0 0;border-top:1px solid #1F2A28;display:grid;gap:18px}}
.xa-ft{{margin:0;font-family:{DISPLAY};font-size:20px;line-height:26px;font-weight:700;color:#F2F5F4}}
.xa-fd{{margin:4px 0 0;font-size:14px;line-height:21px;color:#9AA4A1}}
.xa-note{{margin:24px 0 0;font-size:12px;line-height:18px;color:#8E9A97}}

body.vb header{{background:{B_BG}}}
body.vb .lt{{color:#F2F5F4}}
body.vb .nl a{{color:#C3CBC8}}
body.vb header .btn{{background:transparent;box-shadow:inset 0 0 0 1px #3A4744}}
body.vb header :focus-visible{{outline-color:{TEAL_L}}}
body.va header{{background:{A_LIGHT}}}

@media (min-width:{BP}px){{
.xb,.xa,body.vb header,body.va header{{{unit(LW, LH, 80, .74)}}}
body.vb header .w,body.va header .w{{max-width:calc(1312 * var(--u) + 64px)}}
.xb,.xa{{height:max({u(LH)},min(calc(100svh - 80px),{u(1000)}))}}
.xst,.xa .xst{{position:absolute;left:calc(50% - {u(LW / 2)});top:calc(50% - {u(LH / 2)});width:{u(LW)};height:{u(LH)};margin:0}}

.xb-rain,.xb-f{{height:100%;--fade:linear-gradient(180deg,#000 calc(50% + {u(30)}),rgba(0,0,0,.12) calc(50% + {u(170)}));-webkit-mask-image:var(--fade);mask-image:var(--fade)}}
.xb-band{{top:{u(330)};height:{u(88)};{BLEED}}}
.xb-h1{{left:{u(64)};top:{u(10)};font-size:{u(50)};line-height:{u(56)}}}
.xb-h2{{top:{u(30)};font-size:{u(262)};line-height:{u(262)}}}
.xb-h3{{right:{u(64)};top:{u(262)};font-size:{u(50)};line-height:{u(56)}}}
.xb-r{{left:{u(460)};top:{u(97)};width:{u(520)}}}
.xb-p{{left:{u(64)};top:{u(342)};width:{u(440)}}}
.xb-c{{left:{u(966)};top:{u(342)};{BLEED_R}}}
.xb-b{{position:static;background:none;padding:0}}
.xb-b>.w{{display:contents}}
.xb-l,.xb-s{{position:absolute;top:calc(50% + {u(556 - LH / 2)});padding:{u(14)} {u(18)};margin:{u(-14)} {u(-18)};
background:{B_BG};box-shadow:0 0 {u(36)} {u(24)} {B_BG};border-radius:{u(24)}}}
.xb-l{{left:calc(50% + {u(64 - LW / 2)});width:{u(540)}}}
.xb-s{{left:calc(50% + {u(840 - LW / 2)});width:{u(536)};top:calc(50% + {u(548 - LH / 2)})}}
.xb-lead{{font-size:{t(20)};line-height:{t(31)}}}
.xb-a{{margin-top:{t(24)}}}
.xb-b .xb-a a{{min-height:{t(52)};padding:0 {t(24)};font-size:{t(16)};gap:{t(8)}}}
.xb-b .xb-a svg{{width:{t(17)};height:{t(17)}}}
.xb-sp{{margin:0}}
.xb-sp div{{grid-template-columns:{t(160)} minmax(0,1fr);gap:{t(16)};padding:{t(10)} 0}}
.xb-sp dt{{font-size:{t(13)};line-height:{t(20)}}}
.xb-sp dd{{font-size:{t(16)};line-height:{t(20)}}}
.xb-note{{margin-top:{t(10)};font-size:{t(13)};line-height:{t(18)}}}

.xa,body.va header{{background:linear-gradient(90deg,{A_LIGHT} 50%,{A_DARK} 50%)}}
body.va .nl{{mix-blend-mode:difference}}
body.va .nl a{{color:#FFFFFF}}
body.va header .btn{{background:{TEAL};color:{A_DARK} !important}}
body.va .nr :focus-visible{{outline-color:{TEAL_L}}}
.xa-h1{{left:{u(64)};top:{u(40)};font-size:{u(80)};line-height:{u(84)}}}
.xh .xa-h2{{left:{u(760)};top:{u(40)};width:{u(616)};font-size:{u(80)};line-height:{u(84)}}}
.xa-p{{left:auto;right:{u(LW - 515)};top:{u(398)};width:{u(420)}}}
.xa-p .xa-lb{{justify-content:flex-end}}
.xa-rows{{flex-direction:column;align-items:flex-end;gap:{t(8)};margin-top:{t(14)};font-size:{t(15)};line-height:{t(26)}}}
.xa-p li{{gap:{t(12)}}}
.xa-dev{{font-size:{t(13)}}}
.xa-r{{left:{u(480)};top:{u(252)};width:{u(480)}}}
.xa-c{{left:{u(952)};top:{u(398)};{BLEED_R}}}
.xa-hx{{margin-top:{t(14)};font-size:{t(15)};line-height:{t(34)}}}
.xa-dk{{position:static;background:none;padding:0}}
.xa-dk>.w{{display:contents}}
.xa-l{{position:absolute;left:calc(50% + {u(64 - LW / 2)});top:calc(50% + {u(146 - LH / 2)});width:{u(470)}}}
.xa-lead{{font-size:{t(20)};line-height:{t(31)};color:#3F4A47}}
.xa-l .xa-a{{margin-top:{t(26)}}}
.xa-b2{{box-shadow:inset 0 0 0 1px #B9C1BD;color:#0B1110}}
.xa-dk .xa-a a{{min-height:{t(52)};padding:0 {t(24)};font-size:{t(16)};gap:{t(8)}}}
.xa-dk .xa-a svg{{width:{t(17)};height:{t(17)}}}
.xa-l :focus-visible{{outline-color:#0F766E}}
.xa-f{{position:absolute;left:calc(50% + {u(760 - LW / 2)});width:{u(616)};top:calc(50% + {u(650 - LH / 2)});margin:0;padding-top:{t(16)};
grid-template-columns:repeat(3,minmax(0,1fr));gap:{t(24)}}}
.xa-ft{{font-size:{t(21)};line-height:{t(26)}}}
.xa-fd{{font-size:{t(14)};line-height:{t(20)}}}
.xa-note{{position:absolute;left:calc(50% + {u(64 - LW / 2)});top:calc(50% + {u(724 - LH / 2)});margin:0;font-size:{t(13)};line-height:{t(18)};color:#5B6461}}
}}"""


def field():
    """没有脚本时的背景：构建时用固定的种子生成的一帧密文。"""
    return "".join(f"<div>{_hex(FIELD_CHARS, 1000 + i)}</div>" for i in range(FIELD_ROWS))


def specs():
    return "".join(f"<div><dt>{k}</dt><dd>{v}</dd></div>" for k, v in C["hero_specs"])


def img(cls):
    return IMG_TAG.format(cls=f"xr {cls}")


def hero_b():
    first, rest = C["h1b"].split(" ", 1)
    dev, label = DEVS[1][0], DEVS[1][1]
    return (f'<section class="xb" aria-labelledby="hero-title">'
            f'<canvas class="xb-rain" aria-hidden="true"></canvas><div class="xb-f" aria-hidden="true">{field()}</div>'
            f'<div class="xst"><div class="xb-band" aria-hidden="true"></div>'
            f'<h1 id="hero-title" class="xh xb-h"><span class="xb-h1">{C["h1a"]}</span> <span class="xb-h2">{first}</span> '
            f'<span class="xb-h3">{rest}</span></h1>'
            + img("xb-r") +
            f'<div class="xb-p"><p class="xb-lb">{C["hero_plain"]}</p>'
            f'<p class="xb-row"><span class="xb-dev">{C["hero_dev"][dev]}</span>{label}<span class="xb-dash"></span></p></div>'
            f'<div class="xb-c"><p class="xb-lb">{C["hero_cipher_b"]}</p><p class="xb-row" aria-hidden="true">{_hex(120, 99)}</p>'
            f'<p class="xb-n">{C["hero_size_b"]}</p></div></div>'
            f'<div class="xb-b"><div class="w"><div class="xb-l"><p class="xb-lead">{C["lead"]}</p><div class="xb-a">'
            f'<a class="xb-b2" href="#how">{C["cta2"]}{ARROW}</a></div></div>'
            f'<div class="xb-s"><dl class="xb-sp">{specs()}</dl><p class="xb-note">{RENDER_NOTE}</p></div></div></div>'
            f'</section>')


def hero_a():
    rows = "".join(f'<li><span class="xa-dev">{C["hero_dev"][d]}</span><span class="xa-mk">{label}</span></li>'
                   for d, label, _, _ in DEVS)
    ops = [0.95, 0.7, 0.85, 0.6, 0.8]
    hexes = "".join(f'<div style="opacity:{o}">{_hex(160, 40 + i)}</div>' for i, o in enumerate(ops))
    facts = "".join(f'<li><p class="xa-ft">{t}</p><p class="xa-fd">{d}</p></li>' for t, d in C["hero_facts"])
    return (f'<section class="xa" aria-labelledby="hero-title"><div class="xst">'
            f'<h1 id="hero-title" class="xh xa-h"><span class="xa-h1">{C["h1a"]}</span> <span class="xa-h2">{C["h1b"]}</span></h1>'
            f'<div class="xa-p"><p class="xa-lb">{svg("eye", 16, "currentColor", 2)}{C["hero_plain"]}</p>'
            f'<ul class="xa-rows">{rows}</ul></div>'
            + img("xa-r") +
            f'<div class="xa-c"><p class="xa-lb">{svg("lock", 16, "currentColor", 2)}{C["hero_cipher"]}</p>'
            f'<div class="xa-hx" aria-hidden="true">{hexes}</div><p class="xa-n">{C["hero_size"]}</p></div></div>'
            f'<div class="xa-dk"><div class="w"><div class="xa-l"><p class="xa-lead">{C["lead"]}</p><div class="xa-a">'
            f'<a class="xa-b2" href="#how">{C["cta2"]}{ARROW}</a></div></div>'
            f'<ul class="xa-f">{facts}</ul><p class="xa-note">{RENDER_NOTE}</p></div></div>'
            f'</section>')
