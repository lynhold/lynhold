"""官网的英文文案、图标和设计画布的页面外壳。每个事实只出现一次。"""
import math

C = dict(
    eyebrow="Privacy router · In development",
    h1a="All traffic.", h1b="Encrypted tunnels only.",
    lead="Lynhold sits behind your existing router. Phones, laptops and TVs on its WiFi send all their traffic through an "
         "encrypted tunnel, with no apps to install.",
    cta1="Get notified", cta2="How it works",
    nav=[("#how", "How it works"), ("#guard", "Leak protection"), ("#device", "Device security"), ("#spec", "Specs"), ("#faq", "FAQ")],
    how=("01", "How it works", "Who sees what.", "A two-hop line is shown. Lines can have 1 to 8 hops."),
    nodes=[("devices", "Your devices", "WiFi"), ("shieldlock", "Lynhold", "Encrypts everything"), ("router", "Modem", "Your line"),
           ("tower", "ISP", "Carries ciphertext"), ("server", "Entry server", "Hop 1"), ("server", "Exit server", "Hop 2"),
           ("globe", "Website", "Sees the exit IP")],
    parties=[("router", "Modem", "One device", "The devices behind it"),
             ("tower", "ISP", "An encrypted connection, its size and timing", "The sites and content you access"),
             ("server", "Entry server", "Your public IP", "The sites you visit"),
             ("server", "Exit server", "The sites you visit and any unencrypted content", "Your public IP"),
             ("globe", "Website", "The exit IP", "Your public IP")],
    hop_a="The entry knows who you are.", hop_b=" The exit knows where you go.",
    hop_c=" Use different providers for the entry and the exit.",
    out_title="Out of scope", out_items=["Accounts, cookies and browser fingerprints",
                                         "Adversaries who watch both the entry and the exit"],
    guard=("02", "Leak protection", "Tunnel down. Network off.",
           "Enforced by the device firewall. Errors, restarts, updates and start-up all fail closed."),
    states=[("Protected", "Traffic leaves through the tunnel."), ("Blocked", "All outbound traffic stops."),
            ("Reconnected", "Restores itself when the line is back.")],
    device=("03", "Device security", "Encrypted at rest. Logged only in memory.", ""),
    dev=[("lock", "Encrypted configuration", "Nodes and credentials are stored encrypted. The device key lives in TPM 2.0."),
         ("chip", "RAM-only logs", "Visited sites stay out of the logs. Logs clear on every restart."),
         ("trash", "Emergency wipe", "Hold for 3 seconds in the admin page to erase nodes, credentials and settings.")],
    setup=("04", "Setup", "Four steps to set up.", ""),
    steps=[("Plug in", "Behind your modem or current router."), ("Join the setup WiFi", "Scan the QR code on the device label."),
           ("Set passwords", "Admin password and your new WiFi."), ("Add a line", "Subscription, share link or QR code.")],
    spec=("05", "Specs", "Specifications.", ""),
    specs=[("Lines", "1 to 8 hops; save several lines and switch at any time"),
           ("Protocols", ["Shadowsocks 2022", "VLESS REALITY", "VLESS TLS", "Trojan", "VMess", "Hysteria2", "WireGuard",
                          "Tailscale"]),
           ("Import", "Subscription links, share links, QR codes"),
           ("Split routing", "Route by domain or IP (advanced)"),
           ("Updates", "Checked daily; signature-verified and downloaded through the tunnel"),
           ("Platform", "x86 quad-core processor · WiFi 6 · TPM 2.0 (planned)")],
    spec_note="Hardware specifications are planned and subject to change.",
    # 时间线（E 用）：状态取自 DESIGN.md §16 的 v0.1 路线图；没有定日期，只写阶段
    tl=("06", "Timeline", "From test bench to your home.", "No dates yet."),
    tl_items=[("Done", "Software", "Leak protection, multi-hop lines, one-step import, encrypted configuration and signed updates, "
                                   "tested in a simulated network and on a virtual machine."),
              ("Next", "Hardware", "Choose the production unit, measure WiFi coverage and speed, then run every test again on the device."),
              ("Planned", "Security audit", "An independent review of the device and firmware. Findings are addressed before release."),
              ("Planned", "Release 0.1", "Device and firmware become available.")],
    faq_h=("07", "FAQ", "Questions.", ""),
    faq=[("Do I need my own server?", "Yes. Import a provider’s subscription or use your own server."),
         ("Am I covered away from home?", "Only devices connected to Lynhold are covered. On mobile data, a phone’s traffic "
                                          "goes straight to the carrier."),
         ("Does it work on hotel or airport WiFi?", "Yes. When the network asks for a web login, the admin page opens a "
                                                    "login window for one device, for at most 10 minutes. During the window "
                                                    "that device connects directly through the WiFi, and the operator can "
                                                    "see where it connects; every other device stays offline."),
         ("Will it slow my connection?", "It depends on the servers and the number of hops. Each extra hop adds latency."),
         ("When, and how much?", "To be announced.")],
    # cta1 和 nt_ 开头的发布通知文案只在设计画板（boards.py）里用：官网去掉了发布通知（D141）
    nt_h2="Get notified.", nt_p="Lynhold is in development. Leave your email to hear about the launch.",
    email="Email", nt_btn="Notify me",
    nt_note="Your email is used for Lynhold release announcements. Every email includes an unsubscribe link.",
    footer="Lynhold · In development · Design and specifications subject to change",
    source=("Source code on GitHub", "https://github.com/lynhold/lynhold"), license="GPL-3.0-or-later", nav_gh="GitHub",
    fig_caption="Illustrative only. Subject to change.",
    # 只在官网用
    # 首屏（D104）：明文一侧的设备和活动标签沿用 style_e.DEVS；密文一侧说明加密藏住内容、大小和时间仍看得到（§1）
    hero_dev={"phone": "Phone", "laptop": "Laptop", "tv": "TV", "tablet": "Tablet", "gamepad": "Console"},
    hero_plain="Readable", hero_cipher="Encrypted", hero_cipher_b="Encrypted · content hidden",
    hero_size="Content hidden. Size and timing still visible.", hero_size_b="Size and timing still visible.",
    hero_specs=[("Lines", "1 to 8 hops, switch any time"), ("Leak protection", "Tunnel down, network off"),
                ("At rest", "Encrypted, key in TPM 2.0 (planned)"), ("Logs", "RAM only, cleared on restart")],
    hero_facts=[("1–8 hops", "Per line. Save several, switch any time."), ("Leak protection", "Tunnel down, network off."),
                ("No apps", "Every device on its WiFi is covered.")],
    title="Lynhold · Privacy router for the home", skip="Skip to content",
    nf_title="Page not found", nf_p="This page does not exist or has moved.", nf_link="Go to the home page",
)

ICON = {
    "devices": '<rect x="2.5" y="5" width="13" height="9.5" rx="1.5"/><path d="M1 18h15.5"/><rect x="17.5" y="8.5" width="5" height="11" rx="1.2"/>',
    "shieldlock": '<path d="M12 2.8l7.5 3v5.4c0 4.7-3.1 8.7-7.5 10-4.4-1.3-7.5-5.3-7.5-10V5.8z"/><rect x="9" y="11" width="6" height="4.8" rx="1"/><path d="M10.3 11V9.7a1.7 1.7 0 0 1 3.4 0V11"/>',
    "router": '<rect x="3" y="12.5" width="18" height="7.5" rx="2"/><path d="M7 16.25h.01M10.5 16.25h.01"/><path d="M8.5 9.3a5 5 0 0 1 7 0"/><path d="M5.8 6.6a9 9 0 0 1 12.4 0"/>',
    "tower": '<path d="M12 10v11"/><path d="M8.5 21h7"/><circle cx="12" cy="7.5" r="1.6"/><path d="M8.4 4.2a5 5 0 0 0 0 6.6M15.6 4.2a5 5 0 0 1 0 6.6"/><path d="M5.6 2a8.6 8.6 0 0 0 0 11M18.4 2a8.6 8.6 0 0 1 0 11"/>',
    "server": '<rect x="3.5" y="3.5" width="17" height="7" rx="1.8"/><rect x="3.5" y="13.5" width="17" height="7" rx="1.8"/><path d="M7.5 7h.01M7.5 17h.01M11 7h6M11 17h6"/>',
    "globe": '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3z"/>',
    "shieldcheck": '<path d="M12 2.8l7.5 3v5.4c0 4.7-3.1 8.7-7.5 10-4.4-1.3-7.5-5.3-7.5-10V5.8z"/><path d="M8.8 12.2l2.3 2.3 4.3-4.6"/>',
    "check": '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
    "x": '<path d="M7 7l10 10M17 7L7 17"/>',
    "refresh": '<path d="M20 12a8 8 0 1 1-2.3-5.7"/><path d="M20 4v5h-5"/>',
    "lock": '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
    "eye": '<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
    "layers": '<path d="M12 3l9 5-9 5-9-5z"/><path d="M3 13l9 5 9-5"/>',
    "chip": '<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>',
    "trash": '<path d="M4 7h16"/><path d="M10 11v6M14 11v6"/><path d="M6 7l1 13h10l1-13"/><path d="M9 7V4h6v3"/>',
    "alert": '<path d="M12 3.5l9.5 16.5h-19z"/><path d="M12 10v4.5M12 17.2h.01"/>',
    "plus": '<path d="M12 5v14M5 12h14"/>',
    "arrow": '<path d="M5 12h14"/><path d="M13 6l6 6-6 6"/>',
    "minus": '<path d="M5 12h14"/>',
    "phone": '<rect x="7" y="2.5" width="10" height="19" rx="2.2"/><path d="M11 18.5h2"/>',
    "laptop": '<rect x="4" y="5" width="16" height="10.5" rx="1.5"/><path d="M2 19h20"/>',
    "tv": '<rect x="2.5" y="4.5" width="19" height="12.5" rx="1.5"/><path d="M8 21h8"/>',
    "tablet": '<rect x="4.5" y="2.5" width="15" height="19" rx="2"/><path d="M11 18.5h2"/>',
    "gamepad": '<path d="M6.5 8.5h11a4.5 4.5 0 0 1 4.4 5.4l-.4 1.9a2.8 2.8 0 0 1-4.9 1.2L15 15.5H9l-1.6 1.5a2.8 2.8 0 0 1-4.9-1.2l-.4-1.9a4.5 4.5 0 0 1 4.4-5.4z"/><path d="M7.5 11v3M6 12.5h3M16 11.5h.01M17.5 13h.01"/>',
    "flask": '<path d="M9 3h6M10 3v6.5L4.8 18a2 2 0 0 0 1.7 3h11a2 2 0 0 0 1.7-3L14 9.5V3"/><path d="M7.5 15h9"/>',
}


def svg(name, size=24, color="currentColor", width=1.75, cls=""):
    c = f' class="{cls}"' if cls else ""
    return (f'<svg aria-hidden="true"{c} width="{size}" height="{size}" viewBox="0 0 24 24" fill="none" stroke="{color}" '
            f'stroke-width="{width}" stroke-linecap="round" stroke-linejoin="round" style="flex: none">{ICON[name]}</svg>')


def gicon(name, x, y, size, color, width=1.75):
    """SVG 里嵌一个图标（左上角 x, y）"""
    s = size / 24
    return (f'<g transform="translate({x:.1f} {y:.1f}) scale({s:.4f})" fill="none" stroke="{color}" '
            f'stroke-width="{width / s:.2f}" stroke-linecap="round" stroke-linejoin="round">{ICON[name]}</g>')


# ---- 等轴测投影（A 的爆炸视图、C 的线框图共用）----
CO = math.cos(math.radians(30))


def iso(x, y, z, s=1.0, tx=0.0, ty=0.0):
    return (tx + (x - y) * CO * s, ty + ((x + y) * 0.5 - z) * s)


def pts(ps):
    return " ".join(f"{a:.1f},{b:.1f}" for a, b in ps)


def poly(ps, fill, stroke, sw=1.0, extra=""):
    return (f'<polygon points="{pts(ps)}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}" '
            f'stroke-linejoin="round"{extra}/>')


def box(x, y, z, w, d, h, top, left, right, stroke, sw=1.0, T=None):
    """看得见的三个面：+y 面（屏幕左下）、+x 面（屏幕右下）、顶面"""
    P = T or iso
    t = [P(x, y, z + h), P(x + w, y, z + h), P(x + w, y + d, z + h), P(x, y + d, z + h)]
    lf = [P(x, y + d, z), P(x + w, y + d, z), P(x + w, y + d, z + h), P(x, y + d, z + h)]
    rt = [P(x + w, y, z), P(x + w, y + d, z), P(x + w, y + d, z + h), P(x + w, y, z + h)]
    return poly(lf, left, stroke, sw) + poly(rt, right, stroke, sw) + poly(t, top, stroke, sw)


def line(a, b, stroke, sw=1.0, extra=""):
    return (f'<line x1="{a[0]:.1f}" y1="{a[1]:.1f}" x2="{b[0]:.1f}" y2="{b[1]:.1f}" stroke="{stroke}" '
            f'stroke-width="{sw}"{extra}/>')


def page(title, fonts, css, body, h, width=1440):
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{title}</title>
<script src="./support.js"></script>
</head>
<body>
<x-dc>
<helmet>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="{fonts}" rel="stylesheet">
<style>
{css}
</style>
</helmet>
{body}
</x-dc>
<script type="text/x-dc" data-dc-script data-props='{{"$preview":{{"width":{width},"height":{h}}}}}'>
class Component extends DCLogic {{
  renderVals() {{
    return {{}};
  }}
}}
</script>
</body>
</html>
"""

# 产品渲染图（three.js 渲染，暖白材质），上传在设计画布里；gen.py 生成独立页面时换成 ../img/ 下的同一张图
IMG = {
    "e_flow2": "/_blob/b5837baa01106f5b3fcc58eab975338e",  # 2880×1440，产品居中，正面青色指示灯：桌面版首屏
    "e_phone": "/_blob/dd795471e4cc02cf9f4e1549ed1577f9",  # 1170×960，转 5° 略俯视：手机版首屏和断网保护
}
IMG_W, IMG_H = 2400, 1600
RENDER_ALT = "Rendering of Lynhold: a flat unit with cooling fins on top and two antennas at the back (illustrative)"
RENDER_NOTE = "Rendering. Illustrative only, subject to change."
