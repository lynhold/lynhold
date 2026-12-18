"""WiFi 上联的客户端接口和网卡层的链（DESIGN.md §6.8、§7.1 第 6 步、§7.3）。

网卡层的两条链（netdev guard_nd 的 port_egress、port_ingress）开机时挂在全部物理网口上。WiFi 上联的客户端接口
wlup0 开机以后才出现，由热插拔挂上；网卡删掉以后内核把它从链上摘下。所以链挂哪些网卡不算进 guard 的指纹，
privd 的审计逐个核对：
- wlup0 在而没挂上：privd 经平台脚本补挂，不算 guard 被改动；挂不上就关掉它（每轮审计都再试），也不进紧急状态；
- 平台的物理网口从链上掉了：按 guard 被改动处理，断网。

模拟环境没有射频：wlup0 是测试建的 veth，平台脚本是桩（sim/wlup-hook.sh，状态在 $RUN_DIR/wlup）。
"""

import json
import re

import pytest

from conftest import RUN_DIR, log_lines, ns, privd_status, sim, wait_until

pytestmark = pytest.mark.usefixtures("healthy")

DEV = "wlup0"
PEER = "wlup0p"
HOOK_DIR = RUN_DIR / "wlup"
FAIL = HOOK_DIR / "attach-fail"
CHAINS = {"port_egress": "egress", "port_ingress": "ingress"}
ATTACHED_LOG = f"{DEV} 已挂上网卡层的链"
FAILED_LOG = f"{DEV} 没有挂上网卡层的链"


def hook_spec(chain: str, dev: str) -> str:
    return f'{{ type filter hook {CHAINS[chain]} devices = {{ "{dev}" }} priority filter; }}'


def chain_devs(chain: str) -> set[str]:
    """链挂着的网卡（nft 按个数写成 devices = { a, b }、device "a" 或者不写）"""
    text = ns("router", "nft", "list", "chain", "netdev", "guard_nd", chain, check=True).stdout
    line = next(ln for ln in text.splitlines() if " hook " in ln)
    part = line.split(" hook ", 1)[1].split(" priority ", 1)[0]
    return set(re.findall(r"[\w.-]+", part)) - {CHAINS[chain], "device", "devices"}


def attached(dev: str) -> bool:
    return all(dev in chain_devs(c) for c in CHAINS)


def link_up(dev: str) -> bool:
    return "UP" in json.loads(ns("router", "ip", "-j", "link", "show", dev, check=True).stdout)[0]["flags"]


def detach(dev: str) -> None:
    """从两条链上摘掉（较新的内核按名字挂，网卡删掉以后名字还在链上）"""
    for chain in CHAINS:
        if dev in chain_devs(chain):
            ns("router", "nft", "delete", "chain", "netdev", "guard_nd", chain, hook_spec(chain, dev), check=True)


def add_iface() -> None:
    """建一个叫 wlup0 的网卡（关着 IPv6：没有地址、没有路由，审计的策略路由检查不受影响）"""
    ns("router", "ip", "link", "add", DEV, "type", "veth", "peer", "name", PEER, check=True)
    ns("router", "sysctl", "-qw", f"net.ipv6.conf.{DEV}.disable_ipv6=1", f"net.ipv6.conf.{PEER}.disable_ipv6=1")


@pytest.fixture
def wlup():
    def clean():
        FAIL.unlink(missing_ok=True)
        ns("router", "ip", "link", "del", DEV)
        detach(DEV)

    HOOK_DIR.mkdir(exist_ok=True)
    clean()
    yield
    clean()


def test_audit_attaches_the_wifi_uplink_iface(wlup):
    """wlup0 出现了而链没挂上（热插拔没赶上、guard 重新加载过）：一轮审计之内补挂上；链挂的网卡变了不算 guard 被改动"""
    calls = (HOOK_DIR / "log").read_text().count("attach") if (HOOK_DIR / "log").exists() else 0
    add_iface()
    assert wait_until(lambda: attached(DEV), timeout=5), {c: chain_devs(c) for c in CHAINS}
    assert (HOOK_DIR / "log").read_text().count("attach") > calls
    # 又过了几轮审计：还是已保护
    n = (HOOK_DIR / "log").read_text().count("attach")
    assert not wait_until(lambda: privd_status()["state"] != "protected", timeout=3), privd_status()
    assert (HOOK_DIR / "log").read_text().count("attach") == n, "挂上以后不再调用"


def test_wifi_uplink_iface_that_cannot_be_attached_is_shut(wlup):
    """挂不上：关掉 wlup0（不经链就发不出帧），每轮审计再试，日志只记一次；能挂上以后挂上并记一行"""
    failed, ok = log_lines(FAILED_LOG), log_lines(ATTACHED_LOG)
    FAIL.write_text("")
    add_iface()
    for _ in range(2):
        ns("router", "ip", "link", "set", DEV, "up", check=True)
        assert wait_until(lambda: not link_up(DEV), timeout=5), "没有关掉"
    assert not attached(DEV)
    assert privd_status()["state"] == "protected", privd_status()
    assert log_lines(FAILED_LOG) == failed + 1
    FAIL.unlink()
    assert wait_until(lambda: attached(DEV), timeout=5)
    assert wait_until(lambda: log_lines(ATTACHED_LOG) == ok + 1, timeout=3)
    assert privd_status()["state"] == "protected", privd_status()


def test_port_dropped_from_a_netdev_chain_is_guard_modified():
    """平台的物理网口从网卡层的链上掉了（例如网卡删掉再建，内核不会挂回去）：按 guard 被改动处理，断网"""
    ns("router", "nft", "delete", "chain", "netdev", "guard_nd", "port_ingress", hook_spec("port_ingress", "lan1"),
       check=True)
    try:
        st = wait_until(lambda: (s := privd_status())["state"] == "emergency" and s, timeout=10)
        assert st and st["reason"] == "guard_modified: port_ingress lan1", privd_status()
    finally:
        sim("reload-guard")
