#!/bin/sh
# Fetch the audited upstream building blocks at pinned commits into third_party/.
# Nothing is vendored in this repo, so you can check exactly what you are trusting.
set -eu
cd "$(dirname "$0")/.."
mkdir -p third_party
fetch() { # name url commit
  if [ ! -d "third_party/$1/.git" ]; then
    git clone -q "$2" "third_party/$1"
  fi
  git -C "third_party/$1" fetch -q --depth 1 origin "$3" 2>/dev/null || git -C "third_party/$1" fetch -q origin
  git -C "third_party/$1" checkout -q "$3"
  echo "  $1 @ $(git -C "third_party/$1" rev-parse --short HEAD)"
}
echo "Fetching dependencies:"
fetch mlkem-native https://github.com/pq-code-package/mlkem-native.git 0f69241
fetch Monocypher   https://github.com/LoupVaillant/Monocypher.git     00264d3760640524f3a542d5f14d514169ac4471
fetch tiny_sha3    https://github.com/mjosaarinen/tiny_sha3.git       dcbb319
fetch xwing-draft  https://github.com/dconnolly/draft-connolly-cfrg-xwing-kem.git 984c2f7
python3 scripts/gen_vectors.py third_party/xwing-draft/spec/test-vectors.json tests/xwing_vectors.h
echo "Done. Now run: make test   (or: make riscv64)"
