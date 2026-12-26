#!/usr/bin/env python3
"""The plugin on Meshpoint's real private storage and restore marker (needs its checkout, feat/v0.8.1 or later).

    make lib plugin && python3 tests/check_meshpoint_storage.py /path/to/meshpoint
Uses a temporary folder in place of /var/lib/meshpoint-private. Receiving and sending are still
stand-ins, because Meshpoint doesn't offer them yet.
"""
import asyncio, json, os, shutil, stat, sys, tempfile
from pathlib import Path
from types import SimpleNamespace as NS
ROOT = Path(__file__).resolve().parents[1]; CORE = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(CORE))
from fastapi import FastAPI
import src.plugins.private_state as PS
import src.plugins.runtime as R
fails = 0
def check(c, name):
    global fails; print(f"  [{'PASS' if c else 'FAIL'}] {name}", flush=True); fails += not c

points, air = {}, []        # who listens, and (sender, frame) for everything sent

class App:
    def __init__(s, nid): s.node_id, s.lock = nid, asyncio.Lock()
    def remaining_budget_ms(s): return 360000
    async def send(s, payload, dest, channel, hop_limit=None):
        async with s.lock:
            await asyncio.sleep(0.02); air.append((s.node_id, bytes(payload)))
            if dest in points: points[dest](payload, from_id="!" + s.node_id, to_id=dest, channel=channel)
            return NS(success=True, error=None, airtime_ms=60)

class Point:
    """A Meshpoint with its real plugin runtime and its own real private storage."""
    def __init__(s, tmp, nid):
        s.nid, s.apps, s.root = nid, tmp / "apps", tmp / "private"
        shutil.copytree(ROOT / "meshpoint/pqmesh", s.apps / "pqmesh")
        s.file = s.root / "plugins/pqmesh/identity.json"
        s.cfg = NS(plugins={"pqmesh": {"enabled": True, "library": str(ROOT / "build/lib/libpqm.so")}},
                   radio=NS(region="US", spreading_factor=7, bandwidth_khz=250.0, coding_rate="4/5", preamble_length=16))
    def here(s): PS.PRIVATE_ROOT, PS.ROOT_UID = s.root, os.geteuid(); return os.getegid()
    def provision(s): PS.provision(os.geteuid(), s.here())
    def restored(s): PS._write_generation(s.here())      # what a restore does before it touches live files
    async def boot(s):
        s.here(); points.pop(s.nid, None)
        rt = s.rt = R.PluginRuntime(s.apps, s.cfg); rt.discover()
        R.Registration.add_payload_handler = lambda self, port, prefix, h: points.__setitem__(s.nid, h)
        try: rt.mount(FastAPI())
        finally: del R.Registration.add_payload_handler
        s.st, s.svc = rt.states["pqmesh"], None
        if s.st.registration and s.st.registration.services:
            name, build, wire = s.st.registration.services[0]
            def build2(ctx): ctx.private_app = App(s.nid); s.svc = build(ctx); return s.svc
            s.st.registration.services[0] = (name, build2, wire)
            await rt.start(None, None)
        return s.svc
    async def do(s, name, *a): return await s.svc.run(getattr(s.svc, name), *a)
    async def refused(s, name, *a):
        try: await s.do(name, *a)
        except Exception as e: return type(e).__name__ == "Refused"
        return False
    def disk(s): return json.loads(s.file.read_text())

async def until(test, sec=20):
    for _ in range(int(sec / .05)):
        if test(): return True
        await asyncio.sleep(.05)
    return False
sent = lambda p: sum(n == p.nid for n, _ in air)
got = lambda p, frm, text: any(m["text"] == text for m in p.svc.read(frm))

async def main():
    tmp = Path(tempfile.mkdtemp()); (tmp / "a").mkdir(); (tmp / "b").mkdir()
    A, B = Point(tmp / "a", "aaaa0001"), Point(tmp / "b", "bbbb0002")
    await A.boot()
    check(A.st.status == "loaded" and A.svc and A.svc.state == "unsupported" and "storage" in A.svc.reason,
          "storage not set up yet: loads and says so")
    await A.rt.stop()

    for p in (A, B): p.provision(); await p.boot()
    check(A.svc.state == "new" and not air, "real storage: starts without an identity, sends nothing")
    for p in (A, B): await p.do("new_identity")
    info = A.file.stat(); first = A.disk(); gid = A.here(); PS.require_unlinked_state()
    check(A.svc.state == "ready" and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1, "identity is in the private folder, 0600, no hard link")
    check(first["generation"] == PS._read_generation(gid) and first["generation"] != B.disk()["generation"], "identity is bound to its own Meshpoint's marker")

    ca, cb = (await A.do("status"))["code"], (await B.do("status"))["code"]
    await A.do("hello", B.nid); await B.do("hello", A.nid)
    await until(lambda: all(any(c.pending for c in p.svc.lobby.values()) for p in (A, B)))
    await A.do("trust", B.nid, cb, "Bob"); await B.do("trust", A.nid, ca, "Alice")
    air.clear(); await B.do("send", A.nid, "one")
    check(await until(lambda: got(A, B.nid, "one")) and sent(A) > 0, f"unlocked: B calls, A answers ({sent(A)} frames) and gets the text")
    await A.rt.stop()

    A.provision(); await A.boot()
    check(A.svc.state == "ready" and A.disk()["seed"] == first["seed"] and list(A.svc.contacts) == [B.nid], "restart and re-running the storage setup keep identity and contacts")
    await A.rt.stop(); before = A.disk()

    A.cfg.plugins["pqmesh"]["enabled"] = False; await A.boot(); await A.rt.stop()
    A.restored(); A.cfg.plugins["pqmesh"]["enabled"] = True; await A.boot()
    check(A.svc.state == "locked" and "backup was restored" in A.svc.reason, "marker changed while disabled: locked when it comes back")
    air.clear(); await B.rt.stop(); await B.boot(); await B.do("send", A.nid, "two")   # B starts a fresh, genuine call
    called = await until(lambda: sent(B) >= 6); await asyncio.sleep(2)
    check(called and sent(A) == 0, f"locked: B really calls ({sent(B)} frames), A doesn't answer")
    check(await A.refused("hello", B.nid) and await A.refused("send", B.nid, "x"), "locked: won't start anything")
    check(A.disk() == before, "locked: the old identity isn't changed or re-marked")
    await A.rt.stop(); await A.boot(); check(A.svc.state == "locked", "still locked after another restart")
    await A.do("new_identity"); new = A.disk()
    check(A.svc.state == "ready" and new["seed"] != first["seed"] and before["contacts"] and not new["contacts"]
          and new["generation"] != first["generation"], "administrator makes a new identity: works again, old contact gone")
    await A.rt.stop(); await B.rt.stop()
    print("ALL STORAGE CHECKS PASSED" if not fails else "STORAGE CHECKS FAILED"); sys.exit(1 if fails else 0)
asyncio.run(main())
