#!/usr/bin/env python3
"""Load the plugin with Meshpoint's real plugin runtime and login checks (needs its checkout).

    make lib plugin && python3 tests/check_meshpoint_core.py /path/to/meshpoint [--serve PORT]
Private storage and the restore marker are Meshpoint's own, in a temporary folder.
Receiving and sending aren't in Meshpoint yet, so they are added here by hand.
"""
import asyncio, os, shutil, sys, tempfile, threading, time
from pathlib import Path
from types import SimpleNamespace as NS
ROOT = Path(__file__).resolve().parents[1]; CORE = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(CORE))
import httpx
from fastapi import FastAPI
from src.api.audit import AuditLogWriter
from src.api.audit.dependencies import init_audit
from src.api.auth.dependencies import init_auth
from src.api.auth.jwt_session import JwtSessionService
import src.plugins.private_state as PS
import src.plugins.runtime as R
fails = 0
def check(c, name):
    global fails; print(f"  [{'PASS' if c else 'FAIL'}] {name}", flush=True); fails += not c

points = {}
class App:
    def __init__(s, nid): s.node_id, s.lock, s.left = nid, asyncio.Lock(), 360000
    def remaining_budget_ms(s): return s.left
    async def send(s, payload, dest, channel, hop_limit=None):
        async with s.lock:
            await asyncio.sleep(0.02); s.left -= 60
            if dest in points: points[dest](payload, from_id=s.node_id, to_id=dest, channel=channel)
            return NS(success=True, error=None, airtime_ms=60)

async def make(tmp, nid, patched=True):
    apps = tmp / "apps"; shutil.copytree(ROOT / "meshpoint/pqmesh", apps / "pqmesh")
    PS.PRIVATE_ROOT, PS.ROOT_UID = tmp / "private", os.geteuid()
    if patched: PS.provision(os.geteuid(), os.getegid())
    cfg = NS(plugins={"pqmesh": {"enabled": True, "library": str(ROOT / "build/lib/libpqm.so")}},
             radio=NS(region="US", spreading_factor=7, bandwidth_khz=250.0, coding_rate="4/5", preamble_length=16))
    rt = R.PluginRuntime(apps, cfg); rt.discover(); app = FastAPI()
    plain = R.Registration.__init__
    if patched:
        def init(self, *a):
            plain(self, *a)
            self.add_payload_handler = lambda port, prefix, h: points.__setitem__(nid, h)
        R.Registration.__init__ = init
    try: rt.mount(app)
    finally: R.Registration.__init__ = plain
    if patched:  # the plugin context would carry this
        reg = rt.states["pqmesh"].registration; name, build, wire = reg.services[0]
        def build2(ctx): ctx.private_app = App(nid); return build(ctx)
        reg.services[0] = (name, build2, wire)
    await rt.start(None, None)
    return rt, app

async def main():
    tmp = Path(tempfile.mkdtemp()); jwt = JwtSessionService("x" * 40, 60, 1); init_auth(jwt); init_audit(AuditLogWriter(tmp / "audit.jsonl"))
    for n in "abo": (tmp / n).mkdir()
    ra, a = await make(tmp / "a", "aaaa0001"); rb, b = await make(tmp / "b", "bbbb0002"); ro, o = await make(tmp / "o", "0", patched=False)
    check(all(r.states["pqmesh"].status == "loaded" for r in (ra, rb, ro)), "loads in Meshpoint's plugin runtime " + str([(r.states['pqmesh'].status, r.states['pqmesh'].error) for r in (ra, rb, ro)]))
    def client(app, role=None):
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t")
        if role: c.headers["Authorization"] = "Bearer " + jwt.issue("me", role)
        return c
    A, Bc, V, N, O = client(a, "admin"), client(b, "admin"), client(a, "viewer"), client(a), client(o, "admin")
    paths = [("GET", "/status"), ("POST", "/identity"), ("POST", "/nodes/bbbb0002/hello"), ("POST", "/nodes/bbbb0002/trust"), ("POST", "/nodes/bbbb0002/forget"),
             ("GET", "/nodes/bbbb0002/messages"), ("POST", "/nodes/bbbb0002/messages"), ("POST", "/nodes/bbbb0002/clear")]
    routes = {(m, r.path.replace("{node}", "bbbb0002").removeprefix("/api/pqmesh")) for x in ra.states["pqmesh"].registration.routers for r in x.routes for m in r.methods}
    check(routes == set(paths), "the list of routes checked here is complete")
    check([(await V.request(m, "/api/pqmesh" + p, json={})).status_code for m, p in paths] == [403] * 8, "read-only users get nothing, reads included")
    check([(await N.request(m, "/api/pqmesh" + p, json={})).status_code for m, p in paths] == [401] * 8, "no login, no access")
    u = "/api/pqmesh"
    check((await O.get(u + "/status")).json()["state"] == "unsupported", "without storage, receiving and sending: loads and explains what is missing")
    check((await A.post(u + "/identity", json={"acknowledge": False})).status_code == 422, "needs the operator's confirmation")
    ca = (await A.post(u + "/identity", json={"acknowledge": True})).json()["code"]; cb = (await Bc.post(u + "/identity", json={"acknowledge": True})).json()["code"]
    check((await A.post(u + "/identity", json={"acknowledge": True})).status_code == 409, "an identity isn't replaced by accident")
    check((await A.post(u + "/nodes/nonsense/hello")).status_code == 422, "bad node id is refused")
    await A.post(u + "/nodes/!bbbb0002/hello"); await Bc.post(u + "/nodes/!aaaa0001/hello"); await asyncio.sleep(1)
    check((await A.post(u + "/nodes/bbbb0002/trust", json={"code": "nope"})).status_code == 409, "wrong safety number is refused")
    await A.post(u + "/nodes/bbbb0002/trust", json={"code": cb, "name": "Bob"}); await Bc.post(u + "/nodes/aaaa0001/trust", json={"code": ca, "name": "<b>Alice</b>"})
    await A.post(u + "/nodes/bbbb0002/messages", json={"text": "hi <img src=x onerror=alert(1)>"})
    for _ in range(200):
        m = (await A.get(u + "/nodes/bbbb0002/messages")).json()["messages"]
        if m[0]["state"] == "delivered": break
        await asyncio.sleep(.1)
    check(m[0]["state"] == "delivered", "a text is delivered through the API")
    r = await Bc.get(u + "/nodes/aaaa0001/messages"); check(r.json()["messages"][0]["text"].startswith("hi <img") and r.headers["cache-control"] == "no-store", "and arrives, uncached")
    log = (tmp / "audit.jsonl").read_text(); check("pqmesh.trust" in log and "img" not in log and cb not in log, "audit log has the actions, not the texts")
    if "--serve" in sys.argv:
        import uvicorn
        from fastapi.staticfiles import StaticFiles
        from fastapi.responses import HTMLResponse
        page = lambda: HTMLResponse('<!doctype html><meta charset=utf8><link rel=stylesheet href=/f/css/dashboard.css><link rel=stylesheet href=/f/css/terminal.css><link rel=stylesheet href=/p/pqmesh_panel.css>'
            '<body style="overflow:auto;padding:20px"><div id=r></div><script>window.registerSidebarPage=p=>{const x=p.make();x.mount(document.getElementById("r"));x.show();window.P=x}</script><script src=/p/pqmesh_panel.js></script>')
        port = int(sys.argv[sys.argv.index("--serve") + 1]); servers = []
        for i, app in enumerate((a, b, o)):
            app.get("/")(page); app.mount("/f", StaticFiles(directory=CORE / "frontend")); app.mount("/p", StaticFiles(directory=ROOT / "meshpoint/pqmesh/frontend"))
            servers.append(uvicorn.Server(uvicorn.Config(app, port=port + i, log_level="error")).serve())
        print("TOKEN", jwt.issue("me", "admin"), flush=True); await asyncio.gather(*servers)
    for r in (ra, rb, ro): await r.stop()
    print("ALL CORE CHECKS PASSED" if not fails else "CORE CHECKS FAILED"); sys.exit(1 if fails else 0)
asyncio.run(main())
