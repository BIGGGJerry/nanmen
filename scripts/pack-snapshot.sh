#!/usr/bin/env bash
# ⑧ 随包规则快照打包：从自有托管拉 15 规则表 + 17 模块 + 10 脚本进 assets/snapshot/，
# 首装/缓存丢失时由 Actions.seedSnapshotIfNeeded 播种到内核缓存命名，离线可用。
# 用法：bash scripts/pack-snapshot.sh   （发布前跑一次，产物随源码包交付）
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=app/src/main/assets/snapshot
BASE=https://files.nanmen.wang/modules
mkdir -p "$OUT"
python3 - "$OUT" "$BASE" <<'PY'
import json, sys, urllib.request, os, hashlib
out, base = sys.argv[1], sys.argv[2]
def get(url):
    with urllib.request.urlopen(url, timeout=60) as r:
        return r.read()
rules = json.loads(get(base + "/mintleaf-rules-manifest.json"))
mods = json.loads(get(base + "/manifest.json"))
entries = []
def pull(url, kind, count=0):
    name = url.rsplit("/", 1)[-1]
    data = get(url)
    with open(os.path.join(out, name), "wb") as f:
        f.write(data)
    entries.append({"url": url, "asset": name, "kind": kind, "count": count,
                    "sha256": hashlib.sha256(data).hexdigest()})
    print(kind, name, len(data))
for name, meta in rules["files"].items():
    pull(base + "/" + name, "rule", meta.get("count", 0))
for g in mods["groups"]:
    for it in g["items"]:
        if it["path"].endswith(".sgmodule"):
            pull(base + "/" + it["path"], "module")
for s in mods.get("scripts", []):
    pull(base + "/" + s["path"], "script")
manifest = {"schema": 1, "version": rules.get("version", ""), "entries": entries}
with open(os.path.join(out, "manifest.json"), "w") as f:
    json.dump(manifest, f, ensure_ascii=False, indent=1)
print("entries", len(entries))
PY
echo "snapshot packed -> $OUT"