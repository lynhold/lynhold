"""经 QEMU 串口（unix socket）和 OpenWrt 控制台交互：等开机、执行命令、取输出和返回码。

用法（模块）：
    c = Console("/run/masksim/vm.serial")
    c.login()                      # 等到控制台可用
    out, rc = c.run("uname -r")
    c.put("/tmp/x.json", data)     # 往虚拟机里写文件

控制台上是带行编辑的交互式 ash：它自己回显输入，长行会折行重画；OpenWrt 的 busybox 没有
stty，关不掉回显；一行最多 510 个字符（OpenWrt 的 busybox 行编辑缓冲区是 512 字节，多出来的被截掉，shell 停在
续行，后面发来的命令全被吞掉；D101 的虚拟机测试第一次跑时遇到）。所以：
- 每条命令只占一行，标准输入接 /dev/null（不会误读后面发来的输入），输出先写进文件，
  命令结束后夹在开始、结束两个标记中间打出来；
- 标记在输入里写成 $((1)) 和 $r，展开后才是数字，所以回显的输入行永远匹配不上标记；
- 写文件（put）按小块用 printf 追加，所有特殊字符都转成八进制转义。
"""

import re
import socket
import time

PROMPT = re.compile(rb"root@[^:\s]+:[^#\r\n]*# ")


class Console:
    def __init__(self, path: str, timeout: float = 120):
        deadline = time.monotonic() + timeout
        while True:
            try:
                self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.s.connect(path)
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.2)
        self.s.settimeout(0.2)
        self.buf = b""

    def _read(self) -> None:
        try:
            data = self.s.recv(65536)
            if data:
                self.buf += data
        except socket.timeout:
            pass

    def expect(self, pat: re.Pattern, timeout: float = 60) -> re.Match:
        deadline = time.monotonic() + timeout
        while True:
            m = pat.search(self.buf)
            if m:
                self.buf = self.buf[m.end():]
                return m
            if time.monotonic() > deadline:
                raise TimeoutError(f"等 {pat.pattern!r} 超时，最后的输出：{self.buf[-400:]!r}")
            self._read()

    def send(self, text: str) -> None:
        # 读用 0.2 秒的超时；写要等得久一些：开机、重启时虚拟机暂时不从串口读，数据先积在 socket 里
        self.s.settimeout(30)
        try:
            self.s.sendall(text.encode())
        finally:
            self.s.settimeout(0.2)

    def login(self, timeout: float = 300, fresh: bool = False) -> float:
        """等开机完成、拿到提示符。返回用时（秒）。fresh：虚拟机刚上电（先等 GRUB 过去再按键，见 wait_past_grub）"""
        t0 = time.monotonic()
        deadline = t0 + timeout
        if fresh:
            self.wait_past_grub(deadline)
        while time.monotonic() < deadline:
            self.buf = b""
            # Ctrl-U：清掉没输完的行（行编辑和终端的规范模式都认），回车激活控制台。
            # 不用 Ctrl-C：刚开机时它会杀掉 procd 的"按回车激活控制台"进程，procd 隔一阵才重新拉起
            try:
                self.send("\x15\r")
                self.expect(PROMPT, timeout=4)
                # 内核日志不再打到控制台，免得插进命令输出里；也顺便确认 shell 真的能执行命令
                self.run("dmesg -n 1", timeout=15)
            except TimeoutError:
                continue
            return time.monotonic() - t0
        raise TimeoutError("没等到 OpenWrt 的提示符")

    def wait_past_grub(self, deadline: float, silent: float = 120, grub_max: float = 180) -> None:
        """刚上电时先只读不按键，等内核开始启动（串口上出现 "Linux version"，连上得晚时是 OpenWrt 的"按回车激活控制台"）。
        GRUB 2.12 的菜单在倒计时里收到任何键（包括 login() 每 4 秒发的 Ctrl-U、回车）就取消倒计时、去掉 fallback，回车再
        手动启动选中的那一项：那一项的内核坏了就回到菜单，不再接着启动另一个系统（DESIGN.md §14.5；S-3 的虚拟机测试第一次
        跑坏内核时一直这样循环）。真机上没人按键，倒计时走完自动启动，坏了接着启动另一个。silent 秒里串口上什么也没有
        （UEFI 固件在纯软件模拟下开机慢，留得宽）、或者看到 GRUB 以后等了 grub_max 秒还没有内核，就不再等（之后照常按键，
        login 的时限照算）"""
        start = last = time.monotonic()
        seen = len(self.buf)
        grub_at = None
        while time.monotonic() < deadline:
            self._read()
            now = time.monotonic()
            if len(self.buf) != seen:
                seen, last = len(self.buf), now
                if b"Linux version" in self.buf or b"Please press Enter to activate this console" in self.buf:
                    return
                if grub_at is None and (b"GNU GRUB" in self.buf or b"mask: trying" in self.buf):
                    grub_at = now
            if (grub_at is None and now - last > silent) or (grub_at is not None and now - grub_at > grub_max):
                return
            if now - start > silent + grub_max:
                return

    def run(self, cmd: str, timeout: float = 60) -> tuple[str, int]:
        """执行一行命令，返回（输出，返回码）。输出包括标准错误。"""
        assert "\n" not in cmd, "一次只能执行一行；写文件用 put()"
        tag = f"__C{time.monotonic_ns()}_"
        line = f"( {cmd} ) </dev/null >/tmp/.con.out 2>&1; r=$?; echo {tag}$((1)); cat /tmp/.con.out; echo; echo {tag}$((2))_$r"
        # 超长的行在这里就报错，不让它截断以后把控制台卡在续行上（见开头）
        assert len(line) <= 510, f"控制台一行最多 510 个字符，这一行 {len(line)} 个（命令开头：{cmd[:80]}）"
        self.send(line + "\n")
        pat = re.compile(re.escape(tag.encode()) + rb"1\r?\n(.*?)\r?\n" + re.escape(tag.encode()) + rb"2_(\d+)\r?\n",
                         re.S)
        m = self.expect(pat, timeout=timeout)
        return m.group(1).decode(errors="replace").replace("\r", "").rstrip("\n"), int(m.group(2))

    def put(self, path: str, data: bytes | str, chunk: int = 200) -> None:
        """把文件内容经控制台写进虚拟机。每块 chunk 字节，转义以后一般远不到一行的上限；超过时 run() 报错。"""
        if isinstance(data, str):
            data = data.encode()
        def esc(b: bytes) -> str:
            out = []
            for c in b:
                if c == 0x27 or c == 0x5C or c == 0x25 or c < 0x20 or c > 0x7E:
                    out.append(f"\\{c:03o}")
                else:
                    out.append(chr(c))
            return "".join(out)
        self.run(f": > {path}")
        for i in range(0, len(data), chunk):
            _, rc = self.run(f"printf '{esc(data[i:i + chunk])}' >> {path}")
            assert rc == 0, f"写 {path} 失败"
