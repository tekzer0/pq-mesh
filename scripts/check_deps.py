#!/usr/bin/env python3
"""Check every fetched dependency against scripts/deps.sha256, so a moved, missing or altered
upstream commit stops the build. `--write` regenerates the file: review the diff before committing.

Each digest is SHA-256 over the commit's files in path order (mode, path, size, content), read
from git itself, so line-ending settings don't matter. SPDX-License-Identifier: MIT"""
import hashlib, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "scripts" / "deps.sha256"
DEPS = ["mlkem-native", "Monocypher", "tiny_sha3", "xwing-draft"]


def git(repo, *args, data=None):
    return subprocess.run(["git", "-C", str(repo), *args], input=data, check=True, capture_output=True).stdout


def digest(repo):
    entries = [e.split(b"\t", 1) for e in git(repo, "ls-tree", "-r", "-z", "HEAD").split(b"\0") if e]
    entries = sorted((path, *meta.split()) for meta, path in entries)
    blobs = git(repo, "cat-file", "--batch", data=b"".join(e[3] + b"\n" for e in entries if e[2] == b"blob"))
    h, pos = hashlib.sha256(), 0
    for path, mode, kind, oid in entries:
        body = oid  # submodules have no content here, only the commit they point to
        if kind == b"blob":
            end = blobs.index(b"\n", pos)
            size = int(blobs[pos:end].split()[2])
            body, pos = blobs[end + 1 : end + 1 + size], end + 2 + size
        h.update(b"%s %s %d\0" % (mode, path, len(body)) + body)
    return h.hexdigest()


got = {d: digest(ROOT / "third_party" / d) for d in DEPS}
if "--write" in sys.argv:
    MANIFEST.write_text("".join(f"{v}  {k}\n" for k, v in got.items()))
    sys.exit(0)
want = {k: v for v, k in (line.split() for line in MANIFEST.read_text().splitlines() if line.strip())}
bad = False
for d in DEPS:
    edited = git(ROOT / "third_party" / d, "status", "--porcelain", "--untracked-files=no").strip()
    ok = got[d] == want.get(d) and not edited
    print(f"  {'ok ' if ok else 'BAD'} {d}  sha256 {got[d][:16]}..." + ("  (files edited locally)" if edited else ""))
    bad |= not ok
if bad:
    sys.exit("Dependency check FAILED: this is not the code pq-mesh was tested with. Stopping.")
