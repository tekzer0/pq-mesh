# Compiles the pq-mesh core and its pinned dependencies into MeshCore's companion firmware.
import os
Import("env")
root = os.environ.get("PQMESH_ROOT") or open(os.path.join(env.subst("$PROJECT_DIR"), ".pqmesh_root")).read().strip()
tp = os.path.join(root, "third_party")
env.Append(CPPPATH=[os.path.join(root, "src"),
    os.path.join(tp, "mlkem-native/examples/monolithic_build/mlkem_native"),
    os.path.join(tp, "Monocypher/src"), os.path.join(tp, "tiny_sha3")])
env.BuildSources("$BUILD_DIR/pqmcore", os.path.join(root, "src"), "-<*> +<xwing.c> +<pqm.c> +<pqm_link.c>")
env.BuildSources("$BUILD_DIR/mlkem", os.path.join(tp, "mlkem-native/mlkem"), "-<*> +<mlkem_native.c>")
env.BuildSources("$BUILD_DIR/monocypher", os.path.join(tp, "Monocypher/src"), "-<*> +<monocypher.c>")
env.BuildSources("$BUILD_DIR/sha3", os.path.join(tp, "tiny_sha3"), "-<*> +<sha3.c>")
