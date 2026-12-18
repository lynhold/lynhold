"""官网（英文版）：一个响应式页面，有两个版本，只有首屏不同（D104）：index.html 用 A（分界线），b.html 用 B（密文海报）。
首屏见 hero.py。

首屏以下的各节来自设计画布里 E 的两个画板：宽度 1120 以上用桌面版（style_e），以下用手机版（style_em）。
断网保护的动态图和"谁能看到什么"上面那条带子各有横、竖两版，按宽度只显示一版；其余各节是同一份标记，
由 CSS 按宽度换排版。文字、颜色、动画的时钟和画板相同。
"""
import hero
import style_e
import style_em
from common import C, svg, ICON
from style_e import AC, ACS, SOFT, INK, DM, DF, LN, TL_CSS, tl_node, tl_seg, tl_chip, party_views, WHO_LABEL

BP = 1120                                              # 桌面版的最小宽度
INTER = "assets/fonts/inter-latin-wght-normal.woff2"
MONO = "assets/fonts/jetbrains-mono-latin-400-normal.woff2"
GROTESK = "assets/fonts/space-grotesk-latin-wght-normal.woff2"

# 先写手机版（基础样式），再在 min-width:BP 里改成桌面版的尺寸和排版
CSS = f"""@font-face{{font-family:Inter;font-style:normal;font-weight:100 900;font-display:swap;src:url({INTER}) format("woff2")}}
@font-face{{font-family:"JetBrains Mono";font-style:normal;font-weight:400;font-display:swap;src:url({MONO}) format("woff2")}}
@font-face{{font-family:"Space Grotesk";font-style:normal;font-weight:300 700;font-display:swap;src:url({GROTESK}) format("woff2")}}
html{{-webkit-text-size-adjust:100%;text-size-adjust:100%}}
html,body{{overscroll-behavior:none}}
body{{margin:0;background:#FFFFFF;color:{INK};font-family:Inter,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;font-size:16px;line-height:26px}}
a{{color:inherit}}
:focus-visible{{outline:3px solid {AC};outline-offset:2px}}
.sr{{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}}
.skip{{position:absolute;left:16px;top:-80px;z-index:10;padding:10px 18px;border-radius:999px;background:{INK};color:#FFFFFF;font-weight:600;text-decoration:none}}
.skip:focus{{top:10px}}
.w{{width:100%;max-width:720px;margin:0 auto;box-sizing:border-box;padding:0 16px}}
.dm{{color:{DM}}}
.sec{{padding:64px 0}}
.soft{{background:{SOFT}}}
.dk{{display:none}}
.eb{{margin:0;display:inline-flex;align-items:center;gap:8px;padding:5px 12px;border-radius:999px;background:{ACS};color:{AC};font-size:13px;line-height:18px;font-weight:600}}
.h2{{margin:14px 0 0;font-size:32px;line-height:40px;font-weight:700;letter-spacing:-.015em}}
.sub{{margin:10px 0 0;font-size:17px;line-height:27px;color:{DM}}}
.card{{background:#FFFFFF;border-radius:20px;box-shadow:0 1px 2px rgba(17,24,39,.06),0 8px 24px -12px rgba(17,24,39,.12)}}
.btn{{display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:44px;padding:0 18px;box-sizing:border-box;border-radius:999px;background:{AC};color:#FFFFFF !important;font-size:15px;font-weight:600;text-decoration:none}}
.ib{{flex:none;display:flex;align-items:center;justify-content:center}}
summary{{cursor:pointer;list-style:none}}summary::-webkit-details-marker{{display:none}}
details[open] summary .pl{{transform:rotate(45deg)}}
input::placeholder{{color:{DF}}}
.st{{display:none}}
.ks{{animation:10s step-end infinite}}.ks1{{animation-name:ks1}}.ks2{{animation-name:ks2}}.ks3{{animation-name:ks3}}
@keyframes ks1{{0%{{opacity:1}}40%{{opacity:.5}}100%{{opacity:.5}}}}
@keyframes ks2{{0%{{opacity:.5}}40%{{opacity:1}}70%{{opacity:.5}}100%{{opacity:.5}}}}
@keyframes ks3{{0%{{opacity:.5}}70%{{opacity:1}}100%{{opacity:1}}}}

.nav{{display:flex;align-items:center;justify-content:space-between;gap:12px;height:60px}}
.logo{{display:inline-flex;align-items:center;gap:9px;min-height:44px;text-decoration:none}}
.lm{{width:26px;height:26px;border-radius:8px;background:{AC}}}
.lm svg{{width:16px;height:16px}}
.lt{{font-size:20px;line-height:26px;font-weight:700;letter-spacing:-.02em}}
.nr{{display:flex;align-items:center;gap:28px}}
.nl{{display:none;align-items:center;gap:28px;font-size:15px;line-height:20px;font-weight:500}}
.nl a{{color:{DM};text-decoration:none;display:inline-flex;align-items:center;min-height:44px}}

.hero{{background:linear-gradient(180deg,#FFFFFF 0%,#EEF0F3 70%,{SOFT} 100%)}}
.hm{{max-width:480px;margin:0 auto}}
.hd{{max-width:1680px;margin:0 auto}}

.ws{{margin-top:32px}}
.wr{{display:flex;gap:12px}}
.rl{{position:relative;flex:none;width:{style_em.RW}px}}
.wb{{flex:1;min-width:0;padding-bottom:12px}}
.pc{{padding:18px}}
.ph{{display:flex;align-items:center;gap:10px}}
.pi{{width:40px;height:40px;border-radius:14px;background:{SOFT};color:{INK}}}
.pn{{margin:0;font-size:17px;line-height:24px;font-weight:700}}
.pv{{margin-top:14px;padding:10px;border-radius:14px;background:{SOFT};display:flex;flex-wrap:wrap;align-content:flex-start;gap:6px}}
.ps{{margin:12px 0 0;display:flex;gap:8px;font-size:15px;line-height:23px}}
.ps+.ps{{margin-top:8px;color:{DM}}}
.hc{{margin-top:4px;padding:22px 20px}}
.hi{{width:48px;height:48px;border-radius:16px;background:{ACS}}}
.hi svg{{width:24px;height:24px}}
.ht{{margin:14px 0 0;font-size:18px;line-height:27px;font-weight:700}}
.hx{{margin:6px 0 0;font-size:15px;line-height:24px}}

.gf{{margin-top:32px;border-radius:24px;background:{SOFT};overflow:hidden}}
.gm{{max-width:440px;margin:0 auto}}
.kl{{list-style:none;margin:12px 0 0;padding:0;display:flex;flex-direction:column;gap:10px}}
.kc{{border-radius:20px;padding:16px 18px;display:flex;align-items:center;gap:14px}}
.ki{{width:44px;height:44px;border-radius:999px;background:#FFFFFF}}
.ki svg{{width:22px;height:22px}}
.kn{{margin:0;font-size:18px;line-height:26px;font-weight:700}}
.kd{{margin:2px 0 0;font-size:15px;line-height:22px;color:{INK}}}

.dl{{list-style:none;margin:32px 0 0;padding:0;display:flex;flex-direction:column;gap:12px}}
.dc{{padding:22px 20px}}
.di{{width:44px;height:44px;border-radius:14px;background:{ACS}}}
.di svg{{width:22px;height:22px}}
.dn{{margin:14px 0 0;font-size:19px;line-height:28px;font-weight:700}}
.dd{{margin:4px 0 0}}

.sl{{list-style:none;margin:32px 0 0;padding:0;display:flex;flex-direction:column;gap:22px}}
.sl li{{display:flex;gap:16px}}
.sn{{width:44px;height:44px;border-radius:999px;background:{AC};color:#FFFFFF;font-size:19px;font-weight:700}}
.sh3{{margin:8px 0 0;font-size:18px;line-height:28px;font-weight:700}}
.sd{{margin:2px 0 0}}

.sp{{margin:32px 0 0;padding:4px 20px}}
.sp div{{padding:16px 0;border-bottom:1px solid {LN}}}
.sp div:last-child{{border-bottom:0}}
.sp dt{{font-size:15px;line-height:22px;font-weight:700}}
.sp dd{{margin:4px 0 0;font-size:15px;line-height:24px}}
.tg{{display:flex;flex-wrap:wrap;gap:6px;margin-top:4px}}
.tg span{{font-size:14px;line-height:20px;padding:4px 10px;border-radius:999px;background:{SOFT}}}
.sx{{margin:14px 0 0;font-size:13px;line-height:20px;color:{DF}}}

.tl{{list-style:none;margin:32px 0 0;padding:0}}
.tl li{{position:relative;display:flex;gap:16px;padding-bottom:28px}}
.tl li:last-child{{padding-bottom:0}}
.tsv{{position:absolute;left:15px;top:40px;bottom:4px;width:2px}}
.tsh{{display:none}}
.tt{{min-width:0}}
.tc{{margin:5px 0 0}}
.tn{{margin:8px 0 0;font-size:19px;line-height:28px;font-weight:700}}
.td{{margin:4px 0 0}}

.fl{{margin-top:32px;display:flex;flex-direction:column;gap:10px}}
.fq{{padding:0 18px}}
.fq summary{{display:flex;justify-content:space-between;align-items:center;gap:12px;min-height:64px;font-size:17px;line-height:25px;font-weight:700}}
.fp{{width:32px;height:32px;border-radius:999px;background:{SOFT}}}
.fp svg{{width:16px;height:16px}}
.fa{{margin:0;padding:0 0 20px}}


.ft{{border-top:1px solid {LN}}}
.ft .w{{padding-top:20px;padding-bottom:28px;font-size:13px;line-height:20px;color:{DF}}}
.nw{{white-space:nowrap}}

.fx{{display:none}}
@media (min-width:600px){{.w{{padding:0 24px}}}}
@media (min-width:{BP}px){{
body{{font-size:18px;line-height:30px}}
.dk{{display:block}}.mb{{display:none}}
.w{{max-width:1200px;padding:0 32px}}
.sec{{padding:40px 0;min-height:min(100svh,1440px);box-sizing:border-box;display:flex;flex-direction:column;justify-content:center}}
.sec>.w{{zoom:var(--z,1);line-height:30px;position:relative;z-index:1}}
.fx{{display:block;position:sticky;top:0;height:100vh;pointer-events:none}}
.fx+.sec{{margin-top:-100vh}}
.fx canvas{{display:block;width:100%;height:100%}}
.fitting .sec{{min-height:0}}
.eb{{padding:6px 14px;font-size:14px;line-height:20px}}
.h2{{margin-top:18px;font-size:48px;line-height:58px}}
.sub{{margin-top:14px;max-width:640px;font-size:19px;line-height:31px}}
.shc{{text-align:center}}.shc .sub{{margin-left:auto;margin-right:auto}}
.card{{border-radius:24px}}
.nav{{gap:16px;height:80px}}
.logo{{gap:10px}}
.lm{{width:28px;height:28px;border-radius:9px}}
.lm svg{{width:17px;height:17px}}
.lt{{font-size:22px;line-height:28px}}
.nl{{display:flex}}
.btn{{padding:0 20px}}
.hero{{background:linear-gradient(180deg,#FFFFFF 0%,#EEF0F3 62%,{SOFT} 100%)}}
.strip{{margin-top:32px}}
.ws{{margin-top:8px;display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:16px}}
.wr{{display:flex;flex-direction:column}}
.wr0,.rl,.cap{{display:none}}
.wb{{padding-bottom:0;display:flex;flex-direction:column}}
.wb>.card{{flex:1}}
.pc{{padding:24px 20px}}
.pv{{margin-top:16px;min-height:64px}}
.ps{{margin-top:14px}}
.ps+.ps{{margin-top:10px}}
.hc{{margin-top:16px;padding:28px 32px;display:flex;align-items:center;gap:24px}}
.hi{{width:56px;height:56px;border-radius:18px}}
.hi svg{{width:28px;height:28px}}
.ht{{margin:0;font-size:20px;line-height:30px}}
.hx{{margin-top:2px;font-size:16px;line-height:26px}}
.gf{{margin-top:32px;border-radius:28px}}
.kl{{margin-top:16px;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px}}
.kc{{display:block;border-radius:24px;padding:32px}}
.ki{{width:52px;height:52px}}
.ki svg{{width:26px;height:26px}}
.kn{{margin-top:20px;font-size:24px;line-height:32px}}
.kd{{margin-top:6px;font-size:18px;line-height:30px}}
.dl{{margin-top:48px;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px}}
.dc{{padding:32px}}
.di{{width:52px;height:52px;border-radius:16px}}
.di svg{{width:26px;height:26px}}
.dn{{margin-top:20px;font-size:21px;line-height:30px}}
.dd{{margin-top:6px}}
.sl{{margin-top:56px;display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:24px;text-align:center}}
.sl li{{display:block}}
.sn{{width:72px;height:72px;margin:0 auto;font-size:28px}}
.sh3{{margin-top:20px;font-size:20px;line-height:30px}}
.sd{{margin-top:4px}}
.sp{{margin-top:48px;padding:8px 40px}}
.sp div{{display:grid;grid-template-columns:200px minmax(0,1fr);gap:24px;padding:22px 0}}
.sp dt{{font-size:18px;line-height:30px}}
.sp dd{{margin:0;font-size:18px;line-height:30px}}
.tg{{gap:8px;margin-top:0}}
.tg span{{font-size:15px;line-height:22px;padding:4px 12px}}
.sx{{margin-top:16px;font-size:14px;line-height:22px}}
.tl{{margin-top:56px;display:grid;grid-auto-flow:column;grid-auto-columns:minmax(0,1fr);gap:24px}}
.tl li{{display:block;padding-bottom:0}}
.tsv{{display:none}}
.tsh{{display:block;position:absolute;top:15px;left:40px;right:-16px;height:2px}}
.tc{{margin-top:22px}}
.tn{{margin-top:12px;font-size:21px;line-height:30px}}
.td{{margin-top:6px;font-size:16px;line-height:26px}}
.fw{{max-width:920px}}
.fl{{margin-top:48px;gap:12px}}
.fq{{padding:0 28px}}
.fq summary{{gap:16px;min-height:76px;font-size:19px;line-height:28px}}
.fp{{width:36px;height:36px}}
.fp svg{{width:18px;height:18px}}
.fa{{padding:0 56px 26px 0}}
.ft .w{{padding-top:24px;padding-bottom:32px;font-size:14px;line-height:22px}}
}}
@media (prefers-reduced-motion:reduce){{.mv{{display:none}}.mv *{{animation:none !important}}.st{{display:inline}}.ks{{animation:none}}}}"""


def head(meta, hid, center=False):
    _, name, h2, sub = meta
    s = f'<p class="sub">{sub}</p>' if sub else ""
    return f'<div class="sh{" shc" if center else ""}"><p class="eb">{name}</p><h2 id="{hid}" class="h2">{h2}</h2>{s}</div>'


def ib(cls, inner, style=""):
    st = f' style="{style}"' if style else ""
    return f'<span class="ib {cls}"{st}>{inner}</span>'


def lc(s):
    return s[0].lower() + s[1:]


def header():
    links = "".join(f'<a href="{h}">{n}</a>' for h, n in C["nav"][:4] + [("#timeline", C["tl"][1])] + C["nav"][4:])
    return (f'<a class="skip" href="#top">{C["skip"]}</a>'
            f'<header><nav aria-label="Main" class="w nav">'
            f'<a class="logo" href="#top">{ib("lm", svg("shieldlock", 16, "#FFFFFF", 2))}<span class="lt">Lynhold</span></a>'
            f'<div class="nr"><div class="nl">{links}</div><a class="btn" href="{C["source"][1]}">{C["nav_gh"]}</a></div></nav></header>')


VARIANTS = {"b": (hero.hero_b, hero.B_BG), "a": (hero.hero_a, hero.A_LIGHT)}   # 首屏、浏览器界面的颜色


def how():
    first, rails, caps = style_em.who_rails()
    views = party_views()
    rows = [f'<div class="wr wr0" aria-hidden="true"><div class="rl">{first[0]}</div><div class="wb">{first[1]}</div></div>']
    for i, (ic, name, sees, hid) in enumerate(C["parties"]):
        cap = f'<div class="cap" aria-hidden="true">{caps[i]}</div>' if caps[i] else ""
        card = (f'<div class="card pc"><div class="ph">{ib("pi", svg(ic, 20, "currentColor", 1.8))}<p class="pn">{name}</p></div>'
                f'<div class="pv" aria-hidden="true">{views[i]}</div>'
                f'<p class="ps">{svg("check", 18, AC, 2.2)}<span>Sees {lc(sees)}</span></p>'
                f'<p class="ps">{svg("lock", 18, DF, 2)}<span>Can’t see {lc(hid)}</span></p></div>')
        rows.append(f'<div class="wr"><div class="rl" aria-hidden="true">{rails[i]}</div><div class="wb">{cap}{card}</div></div>')
    hop = (f'<div class="card hc">{ib("hi", svg("layers", 28, AC, 1.8))}<div><p class="ht">{C["hop_a"]}{C["hop_b"]}</p>'
           f'<p class="hx dm">{C["hop_c"]} {C["out_title"]}: {"; ".join(lc(x) for x in C["out_items"])}.</p></div></div>')
    return (f'<section id="how" class="sec soft" aria-labelledby="how-title"><div class="w">{head(C["how"], "how-title")}'
            f'<p class="sr">{WHO_LABEL}</p><div class="strip dk">{style_e.who_strip(style="", aria=False)}</div>'
            f'<div class="ws">{"".join(rows)}</div>{hop}</div></section>')


def guard():
    looks = [(ACS, AC, "shieldcheck"), ("#FEF2F2", "#B91C1C", "x"), (ACS, AC, "refresh")]
    cards = "".join(
        f'<li class="ks ks{j + 1} kc" style="background:{bg}">{ib("ki", svg(ic, 26, fg, 2.2))}'
        f'<div><p class="kn" style="color:{fg}">{name}</p><p class="kd">{desc}</p></div></li>'
        for j, ((name, desc), (bg, fg, ic)) in enumerate(zip(C["states"], looks)))
    return (f'<section id="guard" class="sec" aria-labelledby="guard-title"><div class="w">{head(C["guard"], "guard-title")}'
            f'<div class="gf"><div class="dk">{style_e.guard_svg()}</div><div class="gm mb">{style_em.guard_svg()}</div></div>'
            f'<ol class="kl">{cards}</ol></div></section>')


def device():
    items = "".join(f'<li class="card dc">{ib("di", svg(ic, 26, AC, 1.9))}<p class="dn">{name}</p><p class="dd dm">{desc}</p></li>'
                    for ic, name, desc in C["dev"])
    return (f'<section id="device" class="sec soft" aria-labelledby="device-title"><div class="w">{head(C["device"], "device-title")}'
            f'<ul class="dl">{items}</ul></div></section>')


def setup():
    items = "".join(f'<li>{ib("sn", str(i + 1))}<div><p class="sh3">{name}</p><p class="sd dm">{desc}</p></div></li>'
                    for i, (name, desc) in enumerate(C["steps"]))
    return (f'<section id="setup" class="sec" aria-labelledby="setup-title"><div class="w">{head(C["setup"], "setup-title", True)}'
            f'<ol class="sl">{items}</ol></div></section>')


def spec():
    rows = []
    for k, v in C["specs"]:
        if isinstance(v, list):
            v = '<span class="tg">' + "".join(f"<span>{x}</span>" for x in v) + "</span>"
        rows.append(f'<div><dt>{k}</dt><dd class="dm">{v}</dd></div>')
    return (f'<section id="spec" class="sec soft" aria-labelledby="spec-title"><div class="w">{head(C["spec"], "spec-title")}'
            f'<dl class="card sp">{"".join(rows)}</dl><p class="sx">{C["spec_note"]}</p></div></section>')


def timeline():
    items = C["tl_items"]
    o = []
    for i, (st, name, desc) in enumerate(items):
        seg = ""
        if i < len(items) - 1:
            nxt = items[i + 1][0]
            seg = (f'<span aria-hidden="true" class="tsh" style="{tl_seg(st, nxt)}"></span>'
                   f'<span aria-hidden="true" class="tsv" style="{tl_seg(st, nxt, True)}"></span>')
        o.append(f'<li>{seg}{tl_node(st)}<div class="tt"><p class="tc">{tl_chip(st)}</p><p class="tn">{name}</p>'
                 f'<p class="td dm">{desc}</p></div></li>')
    return (f'<section id="timeline" class="sec" aria-labelledby="tl-title"><div class="w">{head(C["tl"], "tl-title")}'
            f'<ol class="tl">{"".join(o)}</ol></div></section>')


def faq():
    items = "".join(
        f'<details{" open" if i == 0 else ""} class="card fq"><summary>{q}{ib("fp", svg("plus", 18, AC, 2.4, "pl"))}</summary>'
        f'<p class="fa dm">{a}</p></details>' for i, (q, a) in enumerate(C["faq"]))
    return (f'<section id="faq" class="sec soft" aria-labelledby="faq-title"><div class="w fw">{head(C["faq_h"], "faq-title", True)}'
            f'<div class="fl">{items}</div></div></section>')


def csp():
    """页面只从自己的域名加载东西；没有表单，也不发请求（D141）。"""
    return ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self'; "
            "connect-src 'none'; form-action 'none'; base-uri 'none'")


def headers():
    """Cloudflare Pages 的 _headers：所有路径都带安全响应头。<meta> 里的 CSP 管不到 frame-ancestors，这里补上。"""
    h = [f"Content-Security-Policy: {csp()}; frame-ancestors 'none'",
         "Strict-Transport-Security: max-age=31536000", "X-Content-Type-Options: nosniff", "Referrer-Policy: no-referrer",
         "Permissions-Policy: camera=(), microphone=(), geolocation=()"]
    return "/*\n" + "".join(f"  {x}\n" for x in h)


def meta_tags(url, variant="a"):
    o = ['<meta name="robots" content="noindex">'] if variant != "a" else []   # B 是对照用的版本，不进搜索引擎，canonical 指向首页
    o += [f'<meta name="description" content="{C["lead"]}">',
         '<meta property="og:type" content="website">', '<meta property="og:site_name" content="Lynhold">',
         f'<meta property="og:title" content="{C["title"]}">', f'<meta property="og:description" content="{C["lead"]}">']
    if url:
        o += [f'<link rel="canonical" href="{url}/">', f'<meta property="og:url" content="{url}/">',
              f'<meta property="og:image" content="{url}/assets/og.png">', '<meta property="og:image:width" content="1200">',
              '<meta property="og:image:height" content="630">', f'<meta property="og:image:alt" content="{C["h1a"]} {C["h1b"]}">',
              '<meta name="twitter:card" content="summary_large_image">']
    return "\n".join(o)


# 桌面版首屏以下整页的动态背景（assets/site.js 第 6 件事）：一块一屏高、贴住屏幕的画布，
# 压在各节的背景色之上、各节内容之下；滚到页脚前跟着页面走掉。手机版不显示
FX = '<div class="fx" aria-hidden="true"><canvas></canvas></div>'


def build(url="", variant="a"):
    style_e.GUARD_KF.clear()
    style_em.KF.clear()
    body = "\n".join(['<div class="pg">', header(), '<main id="top">', VARIANTS[variant][0](), FX, how(), guard(), device(), setup(), spec(), timeline(), faq(),
                      '</main>', f'<footer class="ft"><div class="w">{C["footer"]} · <a href="{C["source"][1]}">{C["source"][0]}</a> <span class="nw">({C["license"]})</span></div></footer>', '</div>'])
    kf = "".join(style_e.GUARD_KF) + "".join(style_em.KF)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{csp()}">
<meta name="referrer" content="no-referrer">
<title>{C["title"]}</title>
{meta_tags(url, variant)}
<meta name="color-scheme" content="light">
<meta name="theme-color" content="{VARIANTS[variant][1]}">
<link rel="icon" href="assets/favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="assets/apple-touch-icon.png">
<link rel="preload" href="{INTER}" as="font" type="font/woff2" crossorigin>
<link rel="preload" href="{GROTESK}" as="font" type="font/woff2" crossorigin>
<style>
{CSS}
{kf}{TL_CSS}{hero.CSS}
</style>
<script src="assets/site.js" defer></script>
</head>
<body class="v{variant}">
{body}
</body>
</html>
"""


def not_found():
    """404 页：可能在任何路径下返回，所以不引用任何文件，样式和图标都写在页面里。"""
    mark = svg("shieldlock", 17, "#FFFFFF", 2)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex">
<title>{C["nf_title"]} · Lynhold</title>
<style>
body{{margin:0;background:#FFFFFF;color:{INK};font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;font-size:17px;line-height:28px}}
main{{max-width:560px;margin:0 auto;padding:96px 24px}}
.lm{{display:inline-flex;align-items:center;justify-content:center;width:40px;height:40px;border-radius:12px;background:{AC}}}
h1{{margin:24px 0 0;font-size:32px;line-height:40px;letter-spacing:-.015em}}
p{{margin:10px 0 0;color:{DM}}}
a{{display:inline-flex;align-items:center;min-height:44px;margin-top:20px;padding:0 20px;border-radius:999px;background:{AC};color:#FFFFFF;font-weight:600;text-decoration:none}}
a:focus-visible{{outline:3px solid {AC};outline-offset:2px}}
</style>
</head>
<body>
<main><span class="lm" aria-hidden="true">{mark}</span><h1>{C["nf_title"]}</h1><p>{C["nf_p"]}</p><a href="/">{C["nf_link"]}</a></main>
</body>
</html>
"""


def favicon():
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="9" fill="{AC}"/>'
            f'<g transform="translate(5 5) scale(.9167)" fill="none" stroke="#FFFFFF" stroke-width="2.2" stroke-linecap="round" '
            f'stroke-linejoin="round">{ICON["shieldlock"]}</g></svg>\n')
