#!/bin/sh
# Builds MeshCore's companion firmware with pq-mesh inside.
#   PQ_BLE_PIN=xxxxxx ./build.sh [env ...]     default env: c6l_pq_release
set -e
COMMIT=0ec9083 # MeshCore v1.19.0 development, 2026-12-10; the patch is made against it
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
mc=${MESHCORE_DIR:-$root/build/MeshCore}
[ -n "$PQ_BLE_PIN" ] || { PQ_BLE_PIN=$(od -An -N4 -tu4 /dev/urandom | awk '{print 100000 + $1 % 900000}'); echo "Bluetooth PIN for this build: $PQ_BLE_PIN"; }
export PQ_BLE_PIN
[ -d "$root/third_party/mlkem-native" ] || (cd "$root" && sh scripts/fetch-deps.sh)
if [ ! -d "$mc" ]; then
  git clone -q https://github.com/meshcore-dev/MeshCore.git "$mc"
  git -C "$mc" checkout -q "$COMMIT"
  git -C "$mc" apply "$here/meshcore.patch"
fi
mkdir -p "$mc/examples/companion_radio/pq"
cp "$here"/pq/* "$mc/examples/companion_radio/pq/"
cp "$here/pqm_sources.py" "$here/platformio.local.ini" "$mc/"
echo "$root" > "$mc/.pqmesh_root"
cd "$mc"
for e in ${@:-c6l_pq_release}; do pio run -e "$e"; echo "Built: $mc/.pio/build/$e/firmware.bin"; done
