#!/usr/bin/env python3
"""生成 src/lib/tzcountry.ts：IANA 时区 → 国家代码（DESIGN.md §6.5"国家、频段和信道"，D125）。

向导按浏览器的时区给"设备所在的国家或地区"推一个默认值，只在浏览器里算。数据来自 tz 数据库（公有领域）：
zone.tab 的每一行（国家代码、时区），再加 tzdata.zi 里的别名（L 行：旧名字 → 现在的名字），别名不在 zone.tab 里时
按它指向的时区算（浏览器可能报旧名字，例如 Asia/Calcutta）。

用法：python3 scripts/tzcountry.py [tzdata 目录，默认 /usr/share/zoneinfo] > src/lib/tzcountry.ts
"""
import sys
from collections import defaultdict
from pathlib import Path

root = Path(sys.argv[1] if len(sys.argv) > 1 else "/usr/share/zoneinfo")
zi = (root / "tzdata.zi").read_text().splitlines()
version = next(l.split()[-1] for l in zi if l.startswith("# version"))
zone = {}
for line in (root / "zone.tab").read_text().splitlines():
    if line.startswith("#") or not line.strip():
        continue
    cc, _, tz = line.split("\t")[:3]
    zone[tz] = cc
for line in zi:
    if line.startswith("L "):
        _, target, alias = line.split()
        if alias not in zone and target in zone:
            zone[alias] = zone[target]
by = defaultdict(list)
for tz, cc in zone.items():
    by[cc].append(tz)
raw = ";".join(f"{cc}:{','.join(sorted(tzs))}" for cc, tzs in sorted(by.items()))
print(f"""// 由 scripts/tzcountry.py 生成（tz 数据库 {version}，公有领域），不要手改。
// IANA 时区 → 国家代码：向导按浏览器的时区推"设备所在的国家或地区"的默认值（D125）

/** 生成时用的 tz 数据库版本 */
export const TZDATA_VERSION = '{version}';

const RAW =
  '{raw}';

let table: Map<string, string> | null = null;

/** 时区对应的国家代码；不认识的时区（UTC 之类）是 null */
export function countryOfTimeZone(tz: string): string | null {{
  if (!table) {{
    table = new Map();
    for (const part of RAW.split(';')) {{
      const [cc, zones] = part.split(':');
      for (const z of zones.split(',')) table.set(z, cc);
    }}
  }}
  return table.get(tz) ?? null;
}}""")
