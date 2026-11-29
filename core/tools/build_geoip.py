#!/usr/bin/env python3
"""把 DB-IP Lite 的 CSV 转成内核使用的 NGDB IPv4 段表。

用法：
    python3 tools/build_geoip.py country dbip-country-lite.csv.gz app/src/main/assets/geoip_v4.bin
    python3 tools/build_geoip.py asn     dbip-asn-lite.csv.gz     app/src/main/assets/asn_v4.bin

数据来源：DB-IP Lite（https://db-ip.com），CC BY 4.0。
仅保留 IPv4 段；IPv6 目标在内核侧按「不命中」处理并在文档中说明。
"""
import gzip
import struct
import sys


def ipv4_to_int(text):
    a, b, c, d = (int(x) for x in text.split("."))
    return (a << 24) | (b << 16) | (c << 8) | d


def collect(path, kind):
    ranges = []
    codes = {}
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            parts = line.rstrip("\n").split(",")
            if len(parts) < 3:
                continue
            start_s, end_s = parts[0].strip(), parts[1].strip()
            if ":" in start_s or ":" in end_s:
                continue
            try:
                start, end = ipv4_to_int(start_s), ipv4_to_int(end_s)
            except ValueError:
                continue
            if end < start:
                continue
            if kind == "country":
                code = parts[2].strip().upper()
                if len(code) != 2:
                    continue
                if code not in codes:
                    codes[code] = len(codes)
                value = codes[code]
            else:
                try:
                    value = int(parts[2].strip())
                except ValueError:
                    continue
                if value <= 0:
                    continue
            ranges.append((start, end, value))
    return ranges, codes


def merge(ranges):
    ranges.sort(key=lambda r: (r[0], r[1]))
    out = []
    for start, end, value in ranges:
        if out and start <= out[-1][1] + 1 and value == out[-1][2]:
            out[-1] = (out[-1][0], max(out[-1][1], end), value)
        else:
            if out and start <= out[-1][1]:
                # 不同值但重叠：DB-IP 正常数据不应出现；保守裁掉重叠部分。
                start = out[-1][1] + 1
                if start > end:
                    continue
            out.append((start, end, value))
    return out


def main():
    if len(sys.argv) != 4 or sys.argv[1] not in ("country", "asn"):
        print(__doc__)
        return 2
    kind, src, dst = sys.argv[1], sys.argv[2], sys.argv[3]
    ranges, codes = collect(src, kind)
    ranges = merge(ranges)
    data = bytearray()
    data += b"NGDB"
    data += bytes([1, 1 if kind == "country" else 2, 0, 0])
    data += struct.pack("<I", len(ranges))
    for start, end, value in ranges:
        data += struct.pack("<III", start, end, value)
    if kind == "country":
        data += struct.pack("<H", len(codes))
        for code, _ in sorted(codes.items(), key=lambda kv: kv[1]):
            data += code.encode("ascii")
    with open(dst, "wb") as fh:
        fh.write(data)
    print(f"{dst}: {len(ranges)} 段, {len(data) / 1024:.0f} KB, {len(codes)} 个国家/地区")
    return 0


if __name__ == "__main__":
    sys.exit(main())
