#!/usr/bin/env python3
"""The Meshpoint plugin against stand-in Meshpoints joined by a simulated radio.

    make lib plugin && python3 tests/test_meshpoint_plugin.py
"""
import math, asyncio, importlib.util, json, logging, os, random, stat, sys, tempfile, time
from pathlib import Path
from types import SimpleNamespace as NS

ROOT = Path(__file__).resolve().parents[1]
LIB = str(ROOT / "build/lib/libpqm.so")
back = ROOT / "meshpoint/pqmesh/backend"
spec = importlib.util.spec_from_file_location("pqmesh_backend", back / "__init__.py", submodule_search_locations=[str(back)])
sys.modules["pqmesh_backend"] = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sys.modules["pqmesh_backend"])
import pqmesh_backend.host as H, pqmesh_backend.service as S, pqmesh_backend.store as T
assert (back / "pqm_node.py").read_bytes() == (ROOT / "bridge/pqm_bridge.py").read_bytes(), "run `make plugin`"

SPEED = 20  # simulated seconds per real one. At 60 one turn of the plugin's loops takes as long as the sender
            # waits before repeating, so the receiver never gets to confirm and runs with losses fail at random
random.seed(5)
logs = []
handler = logging.Handler(); handler.emit = lambda r: logs.append(r.getMessage())
logging.getLogger().addHandler(handler); logging.getLogger().setLevel(logging.DEBUG)
fails = 0


def check(c, name):
    global fails
    print(f"  [{'PASS' if c else 'FAIL'}] {name}", flush=True); fails += not c


class Air:
    def __init__(self, loss=0.0):
        self.loss, self.points, self.sniff, self.cut = loss, {}, [], False


class PrivateApp:  # what Meshpoint would provide
    def __init__(self, air, nid, budget=1e9, sf=7):
        self.air, self.node_id, self.left, self.sf, self.error, self.sent, self.kinds = air, nid, budget, sf, None, 0, []
        self.lock, self.charge = asyncio.Lock(), H.airtime
    def remaining_budget_ms(self): return int(self.left * 1000)
    async def send(self, payload, dest, channel, hop_limit=None):
        assert len(payload) <= 200 and payload[:1] == b"Q"
        async with self.lock:
            t = H.airtime(len(payload), self.sf, 250)
            if self.error: return NS(success=False, error=self.error, airtime_ms=0)
            if self.left < t: return NS(success=False, error="Duty cycle limit reached", airtime_ms=0)
            await asyncio.sleep(t / SPEED)
            self.left -= t; self.sent += 1; self.kinds.append(payload[1] & 15); self.air.sniff.append(payload)
            to = self.air.points.get(dest)
            if to and not self.air.cut and random.random() >= self.air.loss:
                to(payload, from_id="!" + self.node_id, to_id=dest, channel=channel, packet_id=1, rssi=-40, snr=9)
            return NS(success=True, error=None, airtime_ms=math.ceil(self.charge(len(payload) - (2 if len(payload) > 123 else 3), self.sf, 250) * 1000) + 1)


class Point:
    """One stand-in Meshpoint."""
    def __init__(self, air, nid, folder, generation="g1", budget=1e9, sf=7, old=False):
        self.nid, self.folder = nid, Path(folder)
        reg = NS(config={"library": LIB}) if old else NS(
            config={"library": LIB}, private_state_dir=self.folder, restore_generation=generation,
            add_payload_handler=lambda port, prefix, h: air.points.__setitem__(nid, h))
        self.app = PrivateApp(air, nid, budget, sf)
        host = H.Host(reg)
        ctx = NS(config=NS(radio=NS(spreading_factor=sf, bandwidth_khz=250.0, coding_rate="4/5", preamble_length=16)))
        if not old: ctx.private_app = self.app
        self.svc = S.PqService(host.attach(ctx), reg.config)
    async def do(self, name, *a): return await self.svc.run(getattr(self.svc, name), *a)
    async def refused(self, name, *a):
        try: await self.do(name, *a)
        except S.Refused as e: return str(e)
    async def texts(self, nid): return [(m["text"], m["state"]) for m in await self.do("read", nid)]


async def until(test, sec=30):
    end = time.time() + sec
    while time.time() < end:
        r = test()
        if asyncio.iscoroutine(r): r = await r
        if r: return True
        await asyncio.sleep(0.03)
    return False


async def pair(a, b):
    for x, y in ((a, b), (b, a)):
        await x.do("hello", y.nid)
        await until(lambda: x.svc.txq == type(x.svc.txq)() and not x.svc.sending)
    ca, cb = (await a.do("status"))["code"], (await b.do("status"))["code"]
    for _ in range(12):  # announcements aren't confirmed; a person would press the button again
        ha = [h["code"] for h in (await a.do("status"))["heard"]]; hb = [h["code"] for h in (await b.do("status"))["heard"]]
        if cb in ha and ca in hb: break
        if cb not in ha: await b.do("hello", a.nid)
        if ca not in hb: await a.do("hello", b.nid)
        await until(lambda: not (a.svc.txq or b.svc.txq or a.svc.sending or b.svc.sending)); await asyncio.sleep(.2)
    await a.do("trust", b.nid, cb.lower(), "Bob"); await b.do("trust", a.nid, ca.replace("-", " "), "Alice")
    return ca, cb


async def main():
    # the protocol clock runs SPEED times faster than real time
    t0 = time.monotonic(); fast = lambda: t0 + (time.monotonic() - t0) * SPEED
    S.time = NS(monotonic=fast, time=time.time)
    real_sleep = asyncio.sleep
    tmp = Path(tempfile.mkdtemp()); d = lambda n: (tmp / n).mkdir(exist_ok=True) or tmp / n
    air = Air(); A, B, Cc = Point(air, "aaaa0001", d("a")), Point(air, "bbbb0002", d("b")), Point(air, "cccc0003", d("c"))
    for p in (A, B, Cc): await p.svc.start()
    check((await A.do("status"))["state"] == "new" and not A.app.sent, "starts without an identity and sends nothing")
    check(bool(await A.refused("hello", B.nid)), "can't do anything before an identity exists")
    for p in (A, B, Cc): await p.do("new_identity")
    f = tmp / "a/identity.json"
    check(stat.S_IMODE(os.stat(f).st_mode) == 0o600, "identity file is private (0600)")
    await A.do("hello", B.nid); await until(lambda: B.svc.lobby and next(iter(B.svc.lobby.values())).pending)
    check(await B.refused("trust", A.nid, "0000-1111", "x") is not None and not B.svc.contacts, "wrong safety number is refused")
    check(await B.refused("send", A.nid, "hi") is not None, "can't text someone who isn't trusted")
    await pair(A, B)
    await A.do("send", B.nid, "a secret hello")
    check(await until(lambda: _is(A, B.nid, [("a secret hello", "delivered")])), "first text: handshake, then delivered")
    check(await B.texts(A.nid) == [("a secret hello", "received")], "shown once on the other side")
    await asyncio.gather(A.do("send", B.nid, "one"), B.do("send", A.nid, "two"))
    check(await until(lambda: _is(A, B.nid, ("one", "delivered"))) and await until(lambda: _is(B, A.nid, ("two", "delivered"))), "both ways at once")

    await pair(A, Cc); await A.do("send", Cc.nid, "for C"); await A.do("send", B.nid, "for B")
    check(await until(lambda: _is(A, Cc.nid, ("for C", "delivered"))) and await until(lambda: _is(A, B.nid, ("for B", "delivered"))),
          "two contacts at the same time")
    check("for C" not in str(await B.texts(A.nid)) and "for B" not in str(await Cc.texts(A.nid)), "each contact sees only its own texts")

    await A.svc.stop(); A = Point(air, A.nid, tmp / "a"); await A.svc.start()
    check([c["name"] for c in (await A.do("status"))["contacts"]] == ["Bob", "Bob"], "a normal restart keeps identity and contacts")
    await A.do("send", B.nid, "after restart")
    check(await until(lambda: _is(A, B.nid, ("after restart", "delivered"))), "and texts work again without re-pairing")

    old = f.read_bytes(); n = A.app.sent
    await A.svc.stop(); A = Point(air, A.nid, tmp / "a", generation="g2"); await A.svc.start()
    st = await A.do("status"); check(st["state"] == "locked" and "restored" in st["reason"], "a restored backup locks it")
    await B.do("send", A.nid, "anyone there?"); await real_sleep(1)
    check(A.app.sent == 0 and await A.refused("send", B.nid, "x") is not None, "locked: makes and answers no calls")
    await A.svc.stop(); A = Point(air, A.nid, tmp / "a", generation="g2"); await A.svc.start()
    check(A.svc.state == "locked", "still locked after another restart")
    before = json.loads(old)["seed"]; await A.do("new_identity")
    check(A.svc.state == "ready" and json.loads(f.read_text())["seed"] != before and not A.svc.contacts, "new identity: fresh key, no contacts")
    await until(lambda: not B.svc.contacts[A.nid].node.waiting_hs2 and not B.svc.contacts[A.nid].node.out, 60)
    old_code = (await B.do("status"))["contacts"][0]["code"]
    await A.do("hello", B.nid); await until(lambda: B.svc.contacts[A.nid].pending)
    row = next(c for c in (await B.do("status"))["contacts"] if c["id"] == A.nid)
    check(row["new_code"] == (await A.do("status"))["code"] and row["code"] == old_code, "a changed key is shown, not accepted by itself")
    await B.do("trust", A.nid, row["new_code"], ""); await B.do("hello", A.nid); await until(lambda: A.svc.lobby.get(B.nid) and A.svc.lobby[B.nid].pending)
    await A.do("trust", B.nid, (await B.do("status"))["code"], "Bob"); await B.do("send", A.nid, "welcome back")
    check(await until(lambda: _is(B, A.nid, ("welcome back", "delivered"))), "after re-pairing it works again")
    check(next(c["name"] for c in (await B.do("status"))["contacts"] if c["id"] == A.nid) == "Alice", "the contact keeps its name")

    for bad in (b"", b"{}", b"\xff\xfe", f.read_bytes()[:200], json.dumps({**json.loads(f.read_text()), "tx_ctr": -1}).encode(),
                json.dumps({k: v for k, v in json.loads(f.read_text()).items() if k != "rx_high"}).encode()):
        (d("bad") / "identity.json").write_bytes(bad)
        try: T.Store(tmp / "bad", "g2").load(); locked = False
        except T.Locked: locked = True
        if not locked: break
    check(locked, "a key without trustworthy counters is refused (6 kinds of damage)")

    save = A.svc.store.save
    def full(): raise OSError("disk full")
    A.svc.store.save = full; await A.svc.run(lambda: A.svc.contacts[B.nid].node.L.pqm_link_hangup(A.svc.contacts[B.nid].node.link))
    n = A.app.sent; await A.svc.run(A.svc.contacts[B.nid].node.connect); await real_sleep(.5)
    check(1 not in A.app.kinds[n:], "no call goes out if the counter can't be saved"); A.svc.store.save = save

    # airtime
    E, F = Point(air, "eeee0005", d("e"), budget=1e9, sf=11), Point(air, "ffff0006", d("f"), budget=1e9, sf=11)
    for p in (E, F): await p.svc.start(); await p.do("new_identity")
    need = (await E.do("status"))["airtime"]["handshake"]; check(53 < need < 57, f"LongFast handshake allowance is {need} s")
    # (bytes on the air, SF, ms) as a SenseCAP M1 logged them, 2026-12-27 and 29
    logged = [(84, 11, 1010), (41, 11, 641), (32, 11, 559), (104, 11, 1214), (104, 9, 304), (41, 7, 48), (84, 7, 78)]
    check(hasattr(H, "charged") and all(abs(H.charged(n - 24, sf, 250) * 1000 - ms) < 1.5 for n, sf, ms in logged), "counts airtime the way Meshpoint charges it")
    allowance = lambda p: p.svc.status()["airtime"]["handshake"]
    for p, kind in ((E, H.airtime), (F, H.charged)): p.app.charge = kind      # a Meshpoint with #244, and one without
    await pair(E, F)
    check(46 < allowance(E) < 46.6, f"allowance drops to {allowance(E)} s once Meshpoint charges the real airtime (#244)")
    check(allowance(F) == need, f"and stays at {allowance(F)} s on one that charges more")
    E.app.charge = H.charged; await E.do("hello", F.nid); await until(lambda: not (E.svc.txq or E.svc.sending))
    check(allowance(E) == need, "and goes back up if Meshpoint does")
    E.app.left = 36; n = E.app.sent
    await E.do("send", F.nid, "too big for EU"); check(await until(lambda: _is(E, F.nid, ("too big for EU", "not confirmed"))), "36 s left: refuses to start a handshake")
    check(E.app.sent == n and "airtime" in (await E.do("status"))["contacts"][0]["note"], "nothing was sent, and it says why")
    E.app.left, F.app.left = 1e9, 20; n = F.app.sent; await E.do("send", F.nid, "hello?")
    await until(lambda: "Ignored a call" in F.svc.contacts[E.nid].note)
    check(F.app.sent == n and "airtime" in F.svc.contacts[E.nid].note, "the receiver doesn't answer without airtime either")
    asked = E.app.kinds.count(5); await until(lambda: _more(E, asked + 2), 60)
    check(F.app.sent == n and E.app.kinds.count(1) <= 24, "nor asks for the call to be sent again, which would waste the caller's")
    F.app.left = 1e9; check(await until(lambda: _is(E, F.nid, ("hello?", "delivered")), 60), "and answers once it has some")
    await E.do("send", F.nid, "x"); E.app.error = "Duty cycle limit reached"
    check(await until(lambda: _is(E, F.nid, ("x", "not confirmed"))) and not E.svc.txq, "limit hit midway: stops and says so"); E.app.error = None
    air.cut = True; await E.do("send", F.nid, "into the void")
    check(await until(lambda: _is(E, F.nid, ("into the void", "not confirmed")), 90), "out of range: says it wasn't confirmed")
    n = E.app.sent; await real_sleep(3); check(E.app.sent == n, "and then stops transmitting"); air.cut = False

    # junk
    n = B.app.sent; h = air.points[B.nid]; r = random.Random(1)
    for i in range(3000): h(b"Q" + r.randbytes(r.randrange(0, 260)), from_id=r.choice(["!aaaa0001", "!12345678", None, "zz", 5]), to_id=B.nid)
    for i in range(40): h(b"Q" + bytes([0x24]) + r.randbytes(198), from_id=0x1000 + i, to_id=B.nid)
    h(b"Q" + r.randbytes(20), from_id="!aaaa0001", to_id="!ffffffff"); await real_sleep(.5)
    check(B.svc.state == "ready" and len(B.svc.lobby) <= S.MAX_LOBBY and len(B.svc.contacts) == 1, "junk packets: bounded, nothing breaks")
    await B.do("send", A.nid, "still fine"); check(await until(lambda: _is(B, A.nid, ("still fine", "delivered"))), "and texts still work")

    # losses
    async def lossy(i):
        la = Air(0.2); x, y = Point(la, "11110001", d(f"x{i}")), Point(la, "22220002", d(f"y{i}"))
        for p in (x, y): await p.svc.start(); await p.do("new_identity")
        await pair(x, y); await x.do("send", y.nid, "lossy")
        good = await until(lambda: _is(x, y.nid, ("lossy", "delivered")), 60) and await y.texts(x.nid) == [("lossy", "received")]
        for p in (x, y): await p.svc.stop()
        return good
    ok = sum([bool(g) for k in range(0, 12, 4) for g in await asyncio.gather(*map(lossy, range(k, k + 4)))])
    check(ok == 12, f"20% loss: {ok}/12 delivered and shown once")

    O = Point(air, "dddd0004", d("o"), old=True); await O.svc.start(); st = await O.do("status")
    check(st["state"] == "unsupported" and not list((tmp / "o").iterdir()), "today's Meshpoint: says what is missing, does nothing"); await O.svc.stop()
    words = ["secret hello", "for C", "welcome back", "lossy", "into the void"]
    check(not any(w.encode() in fr for w in words for fr in air.sniff), "no text ever left in the clear")
    check(not any(w in l for w in words for l in logs), "no text in the logs")
    disk = b"".join(p.read_bytes() for p in tmp.rglob("*") if p.is_file()); check(not any(w.encode() in disk for w in words), "no text on disk")
    for p in (A, B, Cc, E, F): await p.svc.stop()
    print("ALL PLUGIN TESTS PASSED" if not fails else f"PLUGIN TESTS FAILED ({fails})")


async def _more(p, n): return p.app.kinds.count(5) >= n
async def _is(p, nid, want):
    t = await p.texts(nid)
    return t == want if isinstance(want, list) else want in t

asyncio.run(main())
sys.exit(1 if fails else 0)
