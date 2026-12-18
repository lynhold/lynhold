"""WireGuard 重复测量（sim/tests/test_wg_first_connect.py）的模型和失败分类（docs/sim-findings.md 发现 28、DESIGN.md D87）。

    python3 sim/wg_repeat_model.py <JSONL 去掉 .jsonl 的路径> [--overlap]

读一次测量的 JSONL 和旁边的 VPS-A 日志（<路径>-vpsa.log，测量时设 WG_REPEAT_VPSA_LOG=info 才有）：
1. 模型：按这次测量自己的时间顺序回放 2000 次（选择器在 49152–65535 里均匀随机，同一个引擎里 2 分钟的保留，
   对端的 TIME_WAIT 60 秒），给出该有几次失败的均值和 90% 区间。--overlap：手机连的是路由器健康检查连的那台时，
   把路由器自己网络栈去同一台服务器的连接（从 VPS-A 日志里配出来）也算进对端的 TIME_WAIT。
2. 分类：每一次失败都要满足：这次连接的时间窗里 VPS-A 没有接受去目标的手机连接，而且离引擎启动不到 60 秒。
"""
import datetime, json, random, re, statistics, sys

TW, LO, HI = 60.0, 49152, 65535
ansi = re.compile(r"\x1b\[[0-9;]*m")
stem = sys.argv[1]
overlap = "--overlap" in sys.argv
rows = [json.loads(l) for l in open(stem + ".jsonl")]
params = rows[0]
cyc = {r["cycle"]: r for r in rows if r["kind"] == "cycle"}
att = [r for r in rows if r["kind"] == "attempt"]
target_ip = {"far": "93.184.216.50", "site": "93.184.216.34"}[params.get("target", "site")]

# VPS-A log: (unix second, source port, destination) for WireGuard inbound connections ('from' paired with next 'to')
acc, pending = [], []
for ln in open(stem + "-vpsa.log", errors="replace"):
    ln = ansi.sub("", ln)
    m = re.search(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) \w+ endpoint/wireguard\[wg-in\]: inbound connection (from|to) (\S+)", ln)
    if not m:
        continue
    ts = datetime.datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp()
    if m.group(2) == "from":
        pending.append((ts, int(m.group(3).rsplit(":", 1)[1])))
    elif pending:
        t0, port = pending.pop(0)
        acc.append((t0, port, m.group(3)))
client_acc = [a for a in acc if a[2] == f"{target_ip}:80"]
fails = [a for a in att if not a["ok"]]

# 1. model
# with --overlap (client target = the router's own check target): accepts in seconds no attempt covers are the
# router's netstack; in seconds an attempt covers, the excess over that second's successful attempts is netstack too
# (which of them is ambiguous; the earliest are taken, a choice that does not change the counts)
netstack = []
if overlap:
    covered = {}
    for a in att:
        if a["ok"]:
            sec = int(a["t"] + a["time_total"] / 2)
            covered[sec] = covered.get(sec, 0) + 1
    per_sec = {}
    for t, p, d in acc:
        if d == f"{target_ip}:80":
            per_sec.setdefault(int(t), []).append((t, p))
    for sec, items in per_sec.items():
        extra = len(items) - covered.get(sec, 0)
        netstack += items[:max(0, extra)]
    netstack.sort()
res = []
for seed in range(2000):
    rnd = random.Random(seed)
    tw = {}
    ns_i = 0
    nfail = 0
    for a in att:
        while ns_i < len(netstack) and netstack[ns_i][0] <= a["t"]:
            t, p = netstack[ns_i]
            if LO <= p <= HI:
                tw[p] = (t, None)
            ns_i += 1
        pid = cyc[a["cycle"]]["pid"]
        while True:
            s = rnd.randint(LO, HI)
            e = tw.get(s)
            if not (e and e[1] == pid and a["t"] - e[0] < 120):
                break
        e = tw.get(s)
        if e and a["t"] - e[0] < TW:
            nfail += 1
        else:
            tw[s] = (a["t"] + a["time_total"], pid)
    res.append(nfail)
res.sort()
lo, hi = res[100], res[1899]
print(f"{stem.split('/')[-1]}: {len(fails)} / {len(att)} failed; model{' with netstack overlap' if overlap else ''}: "
      f"mean {statistics.mean(res):.2f}, 90% interval {lo}-{hi} -> {'inside' if lo <= len(fails) <= hi else 'OUTSIDE'}")
print(f"  accepts at VPS-A to {target_ip}:80: {len(client_acc) - (len(netstack) if overlap else 0)} client"
      f"{f' + {len(netstack)} router netstack' if overlap else ''}; attempts - failures = {len(att) - len(fails)}")

# 2. classification
ns_set = set(netstack)
for a in fails:
    k = att.index(a)
    prev_end = att[k - 1]["t"] + att[k - 1]["time_total"] if k else a["t"]
    next_start = att[k + 1]["t"] if k + 1 < len(att) else a["t"] + a["time_total"] + 1
    # accepts whose second lies strictly between the previous attempt's end and the next attempt's start can only
    # belong to this attempt (attempts are sequential; the VPS-A log has one-second timestamps)
    inside = [x for x in client_acc if int(prev_end) < x[0] < int(next_start)]
    age = a["t"] - cyc[a["cycle"]]["engine_start"]
    # client target = the router's own check target (--overlap): the router's health checks reach the peer in pairs
    # (per-second groups of 2 or 4 in the runs where they can be told apart by destination), and client selectors
    # cannot be told from them by port; an odd count in the window would mean a client accept
    ok = (len(inside) % 2 == 0 if overlap else not inside) and age < 60
    print(f"  cycle {a['cycle']:2} i {a['i']} {a['target']:14} age {age:5.2f} s, accepts in window: {len(inside)} -> "
          f"{'classified (peer TIME_WAIT after a restart)' if ok else 'NOT CLASSIFIED'}")
