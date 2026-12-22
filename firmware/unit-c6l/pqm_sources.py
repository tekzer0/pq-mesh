# Compile the shared pq-mesh core (../../src) and its pinned dependencies into the firmware.
# Run ../../scripts/fetch-deps.sh once first (or `make test` in the repo root).
import os
Import("env")
root = os.path.abspath(os.path.join(env.subst("$PROJECT_DIR"), "..", ".."))
tp = os.path.join(root, "third_party")
if not os.path.isdir(os.path.join(tp, "mlkem-native")):
    raise SystemExit("third_party/ missing: run scripts/fetch-deps.sh in the repo root first")
env.Append(CPPPATH=[
    os.path.join(root, "src"),
    os.path.join(tp, "mlkem-native/examples/monolithic_build/mlkem_native"),
    os.path.join(tp, "Monocypher/src"),
    os.path.join(tp, "tiny_sha3"),
])
env.BuildSources("$BUILD_DIR/pqmcore", os.path.join(root, "src"), "-<*> +<xwing.c> +<pqm.c> +<pqm_link.c>")
env.BuildSources("$BUILD_DIR/mlkem", os.path.join(tp, "mlkem-native/mlkem"), "-<*> +<mlkem_native.c>")
env.BuildSources("$BUILD_DIR/monocypher", os.path.join(tp, "Monocypher/src"), "-<*> +<monocypher.c>")
env.BuildSources("$BUILD_DIR/sha3", os.path.join(tp, "tiny_sha3"), "-<*> +<sha3.c>")
