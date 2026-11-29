#!/usr/bin/env python3
"""内核编译输入清单摘要：内核构建与 Gradle 校验共用同一算法。

算法（两端必须逐字一致）：
  files = core/src/**/*.rs + core/vendor/**/*（排除 target/build/.git）
  按相对 core 的 POSIX 路径做 LC_ALL=C 排序
  逐个：sha256.update(relpath + "\n")，再 update(文件内容)
  结果取 hex

用法：python3 scripts/kernel_inputs.py <repo-root>
"""
import hashlib
import os
import sys

EXCLUDE_DIRS = {"target", "build", ".git", ".cargo"}


def collect(root: str) -> list[str]:
    core = os.path.join(root, "core")
    out: list[str] = []
    src = os.path.join(core, "src")
    for dirpath, dirnames, filenames in os.walk(src):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIRS]
        for name in filenames:
            if name.endswith(".rs"):
                out.append(os.path.relpath(os.path.join(dirpath, name), core))
    vendor = os.path.join(core, "vendor")
    for dirpath, dirnames, filenames in os.walk(vendor):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIRS]
        for name in filenames:
            out.append(os.path.relpath(os.path.join(dirpath, name), core))
    return sorted(out, key=lambda p: p.encode("utf-8"))


def main() -> int:
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    core = os.path.join(root, "core")
    digest = hashlib.sha256()
    files = collect(root)
    for rel in files:
        path = os.path.join(core, rel)
        digest.update((rel.replace(os.sep, "/") + "\n").encode("utf-8"))
        try:
            with open(path, "rb") as f:
                digest.update(f.read())
        except OSError as e:
            print(f"读取失败 {rel}: {e}", file=sys.stderr)
            return 2
    print(digest.hexdigest())
    return 0


if __name__ == "__main__":
    sys.exit(main())
