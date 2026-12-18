"""从手机的命名空间里经真的 TLS 访问管理界面（privweb）的小客户端，模拟环境和虚拟机的测试共用。

证书不按 CA 验，按指纹比（pin）：自签名证书本来就是靠指纹认的（D78）。
"""

import hashlib
import json
import ssl
import subprocess

GW = "10.88.1.1"

# 在手机的命名空间里跑的 HTTP(S) 客户端：参数从标准输入来，结果打印成 JSON。证书不按 CA 验，按指纹比（pin）
CLIENT = r"""
import hashlib, json, socket, ssl, sys
spec = json.load(sys.stdin)
port = spec.get("port", 443)
out = {}
try:
    s = socket.create_connection((spec.get("addr", "10.88.1.1"), port), timeout=spec.get("timeout", 30),
                                 source_address=(spec.get("source", "0.0.0.0"), 0))
except OSError as e:
    print(json.dumps({"connect_error": str(e)})); sys.exit(0)
if port == 443:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if spec.get("max_tls"):
        ctx.maximum_version = getattr(ssl.TLSVersion, spec["max_tls"])
    try:
        s = ctx.wrap_socket(s)
    except (ssl.SSLError, OSError) as e:
        print(json.dumps({"tls_error": str(e)})); sys.exit(0)
    out["fingerprint"] = hashlib.sha256(s.getpeercert(binary_form=True)).hexdigest()
    out["tls"] = s.version()
    if spec.get("pin") and spec["pin"] != out["fingerprint"]:
        print(json.dumps({"pin_mismatch": out["fingerprint"]})); sys.exit(0)
raw = spec.get("raw")
if raw is None:
    body = spec.get("body", "")
    hs = [("Host", spec.get("host", "10.88.1.1"))] + [tuple(h) for h in spec.get("headers", [])]
    if spec.get("method", "GET") == "POST" or body:
        hs.append(("Content-Length", str(len(body.encode()))))
    raw = f"{spec.get('method', 'GET')} {spec['path']} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hs) + "\r\n" + body
for i, part in enumerate(spec.get("slow", [raw])):
    if i:
        import time; time.sleep(spec.get("gap", 0))
    try:
        s.sendall(part.encode())
    except OSError as e:
        out["send_error"] = str(e); break
data = b""
try:
    while True:
        c = s.recv(65536)
        if not c:
            break
        data += c
except (OSError, ssl.SSLError) as e:
    out["recv_error"] = str(e)
head, _, body = data.partition(b"\r\n\r\n")
lines = head.decode("latin-1").split("\r\n")
if lines and lines[0].startswith("HTTP/1.1 "):
    out["status"] = int(lines[0].split()[1])
    out["headers"] = [l.split(": ", 1) for l in lines[1:] if ": " in l]
    out["body"] = body.decode("utf-8", "replace")
print(json.dumps(out))
"""




def fingerprint(pem: str) -> str:
    """PEM 证书的 SHA-256（小写十六进制，不带冒号）"""
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()


def call(path: str, method: str = "GET", body=None, headers=None, cookie: str | None = None, pin: str | None = None,
         csrf: bool = True, netns: str = "ms-client", **spec) -> dict:
    """发一个请求。body 是 dict 就当 JSON 发；POST 默认带上跨站检查要的两个头；pin：期望的证书指纹"""
    hs = list(headers or [])
    text = ""
    if body is not None:
        text = body if isinstance(body, str) else json.dumps(body)
    if method == "POST" and csrf:
        hs += [("Content-Type", "application/json"), ("X-CSRF", "1"), ("Origin", f"https://{GW}")]
    if cookie:
        hs.append(("Cookie", f"__Host-sid={cookie}"))
    req = {"path": path, "method": method, "headers": hs, "body": text, **spec}
    if pin and spec.get("port", 443) == 443:
        req["pin"] = pin
    r = subprocess.run(["ip", "netns", "exec", netns, "python3", "-I", "-c", CLIENT], input=json.dumps(req),
                       capture_output=True, text=True, timeout=spec.get("timeout", 30) + 30)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    out["h"] = {k.lower(): v for k, v in out.get("headers", [])}
    out["cookies"] = [v for k, v in out.get("headers", []) if k.lower() == "set-cookie"]
    try:
        out["json"] = json.loads(out.get("body") or "null")
    except json.JSONDecodeError:
        out["json"] = None
    return out
