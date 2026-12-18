"""对时主机的证书（DESIGN.md §6.6、D85），sim.sh 搭外部世界时生成，放在 $RUN_DIR/timecerts/。

模拟世界里那几个对时主机（www.cloudflare.com 这些，和固件里编进去的名字一样）由 fakenet.py 扮演。
证书要跟着当前时间生成（有效期是相对现在算的），所以不放进版本库：

- ca.crt / ca.key：对时主机的 CA，privd 用 --parse-extra-ca 信任它（只给测试用，和 sim/conf/certs/ca.crt 并在一起）
- 每个主机四种证书，fakenet 按 $RUN_DIR/timehosts/<主机>/cert 里写的名字挑一种（不写就是 ok）：
  ok：名字对、本 CA 签发、有效期是现在前后 400 天（时钟差几天也照样核对得过）
  narrow：名字对、本 CA 签发、有效期从一小时前开始（时钟慢了一点就核对不过，只能按服务器的时间核对：self_dated）
  wrongname：有效期同 narrow，名字是别的主机的
  untrusted：有效期同 narrow，由另一个 privd 不信任的 CA 签发

另外，`--plain 主机` 给模拟世界里别的 HTTPS 服务器（Headscale，D86）签一张普通的证书（<主机>.crt、.key，
有效期是现在前后 400 天），同一个 CA。

用法：python3 timecerts.py <输出目录> [--plain 主机]... <主机>...
"""

import datetime
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def key():
    return ec.generate_private_key(ec.SECP256R1())


def name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def ca(cn: str, now: datetime.datetime):
    k = key()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name(cn))
        .issuer_name(name(cn))
        .public_key(k.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=3650))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                                     key_encipherment=False, data_encipherment=False, key_agreement=False,
                                     encipher_only=False, decipher_only=False), critical=True)
        .sign(k, hashes.SHA256())
    )
    return k, cert


def leaf(host: str, san: str, issuer, start: datetime.datetime, end: datetime.datetime):
    ik, icert = issuer
    k = key()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name(san))
        .issuer_name(icert.subject)
        .public_key(k.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ik, hashes.SHA256())
    )
    return k, cert


def write(out: Path, stem: str, k, cert) -> None:
    (out / f"{stem}.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (out / f"{stem}.key").write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                     serialization.NoEncryption()))


def main() -> None:
    out = Path(sys.argv[1])
    args = sys.argv[2:]
    plain = [args[i + 1] for i, a in enumerate(args) if a == "--plain"]
    hosts = [a for i, a in enumerate(args) if a != "--plain" and (i == 0 or args[i - 1] != "--plain")]
    out.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)
    good = ca("mask sim time CA", now)
    rogue = ca("mask sim rogue time CA", now)
    write(out, "ca", *good)
    wide = (now - datetime.timedelta(days=400), now + datetime.timedelta(days=400))
    narrow = (now - datetime.timedelta(hours=1), now + datetime.timedelta(days=30))
    for h in plain:
        write(out, h, *leaf(h, h, good, *wide))
    for h in hosts:
        write(out, f"{h}-ok", *leaf(h, h, good, *wide))
        write(out, f"{h}-narrow", *leaf(h, h, good, *narrow))
        write(out, f"{h}-wrongname", *leaf(h, "wrong-name.example", good, *narrow))
        write(out, f"{h}-untrusted", *leaf(h, h, rogue, *narrow))


if __name__ == "__main__":
    main()
