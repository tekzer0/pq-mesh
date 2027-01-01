#!/usr/bin/env python3
"""The plugin on Meshpoint's real PRIVATE_APP transport (needs its checkout, feat/v0.8.1 or later).

    make lib plugin && python3 tests/check_meshpoint_radio.py /path/to/meshpoint [loss trials]
Everything is Meshpoint's own code: plugin runtime, private storage, packet pipeline, channel
encryption, duty cycle and transmit service. Only the radio chip is replaced, by a simulated one
that takes as long as a real one for every frame.
"""
import asyncio, base64, os, random, shutil, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock
ROOT = Path(__file__).resolve().parents[1]; CORE = Path(sys.argv[1]).resolve()
TRIALS = int(sys.argv[2]) if len(sys.argv) > 2 else 8
sys.path.insert(0, str(CORE))
from fastapi import FastAPI
import src.plugins.private_state as PS
from src.config import AppConfig
from src.coordinator import PipelineCoordinator
from src.models.packet import RawCapture
from src.models.signal import SignalMetrics
from src.plugins.private_app import PrivateApp
from src.plugins.runtime import PluginRuntime
from src.radio.receive_policy import ReceiveEpoch, ReceiveOrigin
from src.transmit.duty_cycle import DutyCycleTracker
from src.transmit.tx_service import TxService
import importlib.util
spec = importlib.util.spec_from_file_location("pqm_host", ROOT / "meshpoint/pqmesh/backend/host.py")
H = importlib.util.module_from_spec(spec); spec.loader.exec_module(H)
random.seed(7)
fails = 0
def check(c, name):
    global fails; print(f"  [{'PASS' if c else 'FAIL'}] {name}", flush=True); fails += not c

def airtime(size, sf):                       # whole frame, preamble 16, 4/5, 250 kHz
    ts = 2**sf / 250e3
    return ts * (20.25 + 8 + max(-(-(8 * size - 4 * sf + 44) // (4 * (sf - (2 if ts >= .016 else 0)))) * 5, 0))

class Air:
    def __init__(s, loss=0.0): s.loss, s.points, s.sniff, s.code = loss, [], [], 0

class Point:
    """A Meshpoint with one simulated concentrator."""
    def __init__(s, air, tmp, node, sf=7, duty=10, **plugin):
        s.air, s.node, s.nid, s.sf, s.root = air, node, f"{node:08x}", sf, Path(tmp) / f"{node:08x}"
        shutil.copytree(ROOT / "meshpoint/pqmesh", s.root / "apps/pqmesh")
        c = s.cfg = AppConfig(); c.storage.database_path = ":memory:"
        c.transmit.enabled, c.transmit.node_id = True, node
        c.radio.frequency_mhz, c.radio.spreading_factor = 906.875, sf
        c.plugins["pqmesh"] = {"enabled": True, "library": str(ROOT / "build/lib/libpqm.so"), **plugin}
        s.pipe = PipelineCoordinator(c)
        s.pipe._crypto.add_channel_key("serial", base64.b64encode(bytes(range(1, 33))).decode())
        # (a key whose channel hash is 0 would be refused: Meshtastic uses 0 for PKI)
        s.pipe._store_packet, s.pipe._notify_callbacks, s.pipe._publish_mqtt = AsyncMock(), Mock(), Mock()
        s.chip = NS(_started=True, _generation=1, send=s.transmit)
        s.source = NS(name="concentrator", _wrapper=s.chip, _receive_epoch=ReceiveEpoch())
        s.pipe.capture_coordinator._sources.append(s.source)
        s.duty = DutyCycleTracker(max_duty_percent=duty)
        s.tx = TxService(wrapper=s.chip, transmit_config=c.transmit, radio_config=c.radio,
                         crypto=s.pipe._crypto, duty_tracker=s.duty, persist_derived_node_id=False)
        s.sent = 0; air.points.append(s)
    def transmit(s, packet, *, before_submit):          # on Meshpoint's radio thread
        frame = bytes(packet.payload[:packet.size]); t = airtime(len(frame), s.sf)
        if not before_submit(round(H.charged(len(frame) - 24, s.sf, 250) * 1000)): return -1   # as the real driver counts it
        time.sleep(t); s.sent += 1; s.air.sniff.append(frame)
        for p in s.air.points:
            if p is not s and random.random() >= s.air.loss: s.loop.call_soon_threadsafe(p.hear, frame)
        return s.air.code
    def hear(s, frame):
        origin = ReceiveOrigin("main", "main", "test", s.source._receive_epoch, (906875000, 250, s.sf, 0x2B))
        asyncio.ensure_future(s.pipe._process_capture(RawCapture(
            frame, SignalMetrics(906.875, s.sf, 250, -65, 4.5), "concentrator", if_chain=8, receive_origin=origin)))
    async def boot(s):
        s.loop = asyncio.get_running_loop()
        PS.PRIVATE_ROOT, PS.ROOT_UID = s.root / "private", os.geteuid(); PS.provision(os.geteuid(), os.getegid())
        s.rt = PluginRuntime(s.root / "apps", s.cfg); s.rt.discover(); s.rt.mount(FastAPI())
        await s.rt.start(s.pipe, None, tx_service=s.tx)
        s.svc = s.rt.live[0][1] if s.rt.live else None
        return s
    async def do(s, name, *a): return await s.svc.run(getattr(s.svc, name), *a)
    async def state(s, nid, text): return next((m["state"] for m in await s.do("read", nid) if m["text"] == text), None)
    async def got(s, nid, text): return sum(m["text"] == text for m in await s.do("read", nid))
    async def note(s, nid): return next(c["note"] for c in (await s.do("status"))["contacts"] if c["id"] == nid)

async def until(test, sec=60):
    end = time.monotonic() + sec
    while time.monotonic() < end:
        if await test(): return True
        await asyncio.sleep(.05)
    return False
async def said(p, nid, text, sec=60):
    await until(lambda: _done(p, nid, text), sec); return await p.state(nid, text)
async def _idle(p): return p.sent and not p.svc.txq and not p.svc.sending
async def _done(p, nid, text): return await p.state(nid, text) != "sending"

async def pair(a, b):
    """Swap public keys without the radio, so a test starts at the handshake."""
    for p in (a, b): await p.do("new_identity")
    for x, y in ((a, b), (b, a)):
        def add(x=x, y=y):
            x.svc.store.data["contacts"][y.nid] = dict(name="peer", peer=y.svc.me.pk.hex()); x.svc.store.save(); x.svc._load()
        await x.svc.run(add)

async def main():
    asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(64))
    tmp = tempfile.mkdtemp(); n = 0
    async def two(name, loss=0.0, **kw):
        air = Air(loss); d = Path(tmp) / name
        a, b = Point(air, d, 0x12345678, **kw), Point(air, d, 0x0A341234, **kw)
        for p in (a, b): await p.boot()
        return air, a, b

    ch = dict(channel=1, channel_name="serial")
    air, a, b = await two("main", **ch)
    check(type(a.svc.host.app) is PrivateApp and a.svc.state == "new" and a.svc.host.app.current(), "binds Meshpoint's real PrivateApp on a named second channel")
    check(not a.rt.private_error("pqmesh") and not air.sniff, "active, and silent until asked")
    for p in (a, b): await p.do("new_identity")
    await a.do("hello", b.nid); await b.do("hello", a.nid)
    async def heard(): return all([(await p.do("status"))["heard"] for p in (a, b)])
    check(await until(heard, 20), "public keys arrive over the radio")
    ca, cb = (await a.do("status"))["code"], (await b.do("status"))["code"]
    await a.do("trust", b.nid, cb, "Bob"); await b.do("trust", a.nid, ca, "Alice")
    left = a.svc.host.app.remaining_budget_ms(); t = time.monotonic(); await a.do("send", b.nid, "first secret")
    check(await said(a, b.nid, "first secret") == "delivered" and await b.got(a.nid, "first secret") == 1, f"handshake and first text delivered once ({time.monotonic() - t:.0f} s at SF7)")
    check(a.svc.host.app.remaining_budget_ms() < left, "airtime is charged to Meshpoint's own budget")
    await b.do("send", a.nid, "reply secret")
    check(await said(b, a.nid, "reply secret") == "delivered" and await a.got(b.nid, "reply secret") == 1, "reply uses the open session")
    check(not any(p.pipe._store_packet.await_count or p.pipe._publish_mqtt.called or p.pipe._notify_callbacks.called for p in (a, b)), "nothing reaches Meshpoint's history, dashboard or MQTT")
    check(not any(w in f for f in air.sniff for w in (b"secret",)), "no text in the clear on the air")

    # "uncertain": it may well have gone out, so only the peer's confirmation counts
    air.code = -9; await a.do("send", b.nid, "maybe")
    check(await said(a, b.nid, "maybe") == "delivered" and await b.got(a.nid, "maybe") == 1, "uncertain sends that did arrive: delivered once")
    air.code = 0
    # Meshpoint takes the handle back while running
    a.cfg.plugins["pqmesh"]["channel_name"] = "renamed"; s0 = a.sent
    await a.do("send", b.nid, "revoked")
    r = await said(a, b.nid, "revoked"); note = await a.note(b.nid)
    check(r == "not confirmed" and a.sent == s0, "channel binding changed: sends nothing")
    check("faster preset" not in note and "restart" in note.lower(), f"and blames the radio binding, not airtime: {note!r}")
    for p in (a, b): await p.rt.stop()

    air, a, b = await two("uncertain", **ch); await pair(a, b); air.code = -9; await a.do("send", b.nid, "maybe")
    r = await said(a, b.nid, "maybe")
    check(r == "delivered" and a.sent + b.sent >= 25, f"a whole handshake of uncertain sends works ({r}, {a.sent + b.sent} frames)")
    for p in (a, b): await p.rt.stop()

    air, a, b = await two("deaf", loss=1.0, **ch); await pair(a, b); air.code = -9; t = time.monotonic(); await a.do("send", b.nid, "x")
    r = await said(a, b.nid, "x", 320); s0 = a.sent; await asyncio.sleep(5)
    check(r == "not confirmed" and a.sent == s0, f"uncertain and nobody there: gives up by itself ({s0} frames, {time.monotonic() - t - 5:.0f} s)")
    for p in (a, b): await p.rt.stop()

    # no handle at all
    for i, (kw, what) in enumerate([(dict(channel=1), "second channel without its name"), (dict(channel=1, channel_name="wrong"), "wrong channel name")]):
        p = await Point(Air(), Path(tmp) / f"none{i}", 0x12345678, **kw).boot(); why = p.svc.reason
        check(p.svc.host.app is None and p.svc.state != "ready" and "doesn't offer" not in why and "channel" in why, f"{what}: {why!r}")
        await p.rt.stop()

    # refused by Meshpoint for a reason worth showing
    air, a, b = await two("hops", hop_limit=7, **ch); await pair(a, b); await a.do("send", b.nid, "x")
    check(await said(a, b.nid, "x") == "not confirmed" and "hop limit" in (await a.note(b.nid)).lower(), f"bad hop limit is explained: {await a.note(b.nid)!r}")
    for p in (a, b): await p.rt.stop()

    air, a, b = await two("duty", sf=11, duty=1, **ch); await pair(a, b); await a.do("send", b.nid, "x")
    check(await said(a, b.nid, "x") == "not confirmed" and not a.sent and "airtime" in await a.note(b.nid), "LongFast at 1% duty cycle: refuses to start")
    for p in (a, b): await p.rt.stop()

    # LongFast: the allowance follows what this Meshpoint charges (its driver counts too much until #244)
    fixed = importlib.util.find_spec("src.transmit.native_airtime") is not None
    air, a, b = await two("longfast", sf=11, **ch); await pair(a, b); before = (await a.do("status"))["airtime"]["handshake"]
    await a.do("hello", b.nid); await until(lambda: _idle(a))
    after = (await a.do("status"))["airtime"]["handshake"]
    check(before == 55.1 and (46 < after < 46.6 if fixed else after == before), f"LongFast allowance {before} s, then {after} s ({'with' if fixed else 'without'} #244)")
    for p in (a, b): await p.rt.stop()

    # lost frames, at real speed
    for loss in (0.1, 0.2):
        async def trial(i):
            air, a, b = sets[i]; t = time.monotonic(); await a.do("send", b.nid, "lossy")
            ok = await said(a, b.nid, "lossy", 150) == "delivered" and await b.got(a.nid, "lossy") == 1
            return ok, time.monotonic() - t, a.sent, b.sent
        sets = [await two(f"l{loss}-{i}", loss=loss, **ch) for i in range(TRIALS)]
        for _, a, b in sets: await pair(a, b)
        res = await asyncio.gather(*map(trial, range(TRIALS))); ok = sum(r[0] for r in res); times = sorted(r[1] for r in res)
        check(ok >= TRIALS * .9, f"{loss:.0%} loss: {ok}/{TRIALS} delivered once; median {times[TRIALS // 2]:.0f} s, slowest {times[-1]:.0f} s, frames {sorted(r[2] + r[3] for r in res)}")
        for _, a, b in sets:
            for p in (a, b): await p.rt.stop()
    shutil.rmtree(tmp)
    print("ALL RADIO CHECKS PASSED" if not fails else f"RADIO CHECKS FAILED ({fails})"); sys.stdout.flush(); os._exit(1 if fails else 0)
asyncio.run(main())
