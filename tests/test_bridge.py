#!/usr/bin/env python3
"""Bridge logic test: two PqmNode endpoints over a simulated mesh (reorder + duplicates +
one lost handshake that must be recovered by retry). Uses the real libpqm via ctypes."""
import json, random, secrets, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bridge"))
import pqm_bridge as B

random.seed(7)
lib = B.load_lib()
log = {"a": [], "b": []}
air = []  # (dest, frame)
drop_next_hs1 = [True]

def make(name, other):
    def send(f):
        if f[1] & 15 == B.T_HS1 and drop_next_hs1[0]:
            return  # this copy of HS1 is "lost"
        air.append((other, f))
        if random.random() < 0.2:
            air.append((other, f))  # duplicate flood
    return send

nodes = {}
now = [1000.0]
clock = lambda: now[0]
nodes["a"] = B.PqmNode(lib, {"seed": secrets.token_hex(32)}, make("a", "b"), log["a"].append, clock=clock)
nodes["b"] = B.PqmNode(lib, {"seed": secrets.token_hex(32)}, make("b", "a"), log["b"].append, clock=clock)

def pump(seconds=0):
    end = now[0] + seconds
    while True:
        while air:
            random.shuffle(air)
            dest, f = air.pop()
            nodes[dest].on_frame(f, -42, 9.5)
        if now[0] >= end:
            break
        now[0] += 0.1
        for n in nodes.values():
            n.tick()

fails = 0
def check(c, name):
    global fails
    print(f"  [{'PASS' if c else 'FAIL'}] {name}"); fails += not c

A, Bn = nodes["a"], nodes["b"]
A.command("/hello"); pump(); Bn.command("/trust")
Bn.command("/hello"); pump(); A.command("/trust")
check(A.peer_pk == Bn.pk and Bn.peer_pk == A.pk, "over-the-air key announce + trust")
A.command("/connect"); pump()
check(not A.secure, "first HS1 lost in the air")
drop_next_hs1[0] = False
pump(60)
check(A.secure and Bn.secure, "handshake recovered by retry, both sides secure")
for i in range(5):
    A.command(f"message {i} from a"); Bn.command(f"reply {i} from b")
pump(60)
got_b = [l for l in log["b"] if l.startswith("peer: message")]
got_a = [l for l in log["a"] if l.startswith("peer: reply")]
check(len(got_b) == 5 and len(got_a) == 5, "5 messages each way delivered despite reorder + duplicates")
check(not any(n.stats[k] for n in (A, Bn) for k in ("bad_handshakes", "bad_data")), "nothing wrongly rejected")
A.command("/forget"); check(not A.secure and A.state["peer"] is None, "/forget ends the session")
st = json.loads(json.dumps(Bn.state))  # what would be on disk
nodes["b"] = Bn = B.PqmNode(lib, st, make("b", "a"), log["b"].append, clock=clock)
A.command("/trust"); A.command("/connect"); pump(60)
check(A.secure and Bn.secure, "restart from saved state, then reconnect")
def broken(): raise OSError("disk full")
A.save = broken; n = A.stats["tx_frames"]; A.command("/connect")
check(A.stats["tx_frames"] == n, "refuses to call if the counter can't be saved")

# ---- frames to one node (needed for Meshpoint, which ignores broadcasts) ----
class Iface:
    def sendData(self, data, **kw): self.last = (data, kw)
i = Iface(); B.transmit(i, b"Qx", 0, None)
check("destinationId" not in i.last[1], "without --to, frames are broadcast as before")
B.transmit(i, b"Qx", 2, B.node_num("!0a341234"))
check(i.last[1]["destinationId"] == 0x0A341234 and i.last[1]["channelIndex"] == 2 and not i.last[1]["wantAck"], "--to sends to that node only")
def bad(v):
    try: B.node_num(v)
    except ValueError: return True
check(all(map(bad, ("", "zz", "!ffffffff", "!0", "!123456789"))), "--to refuses broadcast and nonsense")
key = bytes(31) + b"\1"
check(B.direct_problem("Serial", key) is None and B.direct_problem("gpio", key) is None, "channels Meshtastic never switches to PKI are fine")
check("serial" in (B.direct_problem("pqtest", key) or ""), "other channel names are explained")
check("key" in (B.direct_problem("serial", bytes(range(32))) or ""), "a channel hash of 0 is explained")


# ---- the same code over a slow, half-duplex, lossy radio, in simulated time ----
class Radio:
    AIR, LAG, BLIND = 1.9, 7.0, 0.13  # LongFast: airtime, Meshtastic's random wait, time to notice a sender
    def __init__(self, loss):
        self.t, self.loss, self.on, self.ends = 5000.0, loss, {}, {}
        self.cut = False
        self.sniff = []
    def add(self, name, node_kw=None, state=None):
        e = dict(q=[], pending=0, say=[], next=0.0, tx=0)
        e["node"] = B.PqmNode(lib, state or {"seed": secrets.token_hex(32)}, e["q"].append, e["say"].append,
                              gap=2.1, idle=lambda: not e["q"] and name not in self.on, clock=lambda: self.t)
        self.ends[name] = e
        return e
    def run(self, seconds, until=lambda: False):
        end = self.t + seconds
        while self.t < end and not until():
            self.t += 0.1
            for n, e in self.ends.items():
                if n in self.on and self.t >= self.on[n][1]:
                    start, _, f, clash = self.on.pop(n)
                    for m, o in self.ends.items():
                        if m != n and m not in self.on and not clash and not self.cut and random.random() >= self.loss:
                            o["node"].on_frame(f)
                    e["next"] = self.t + random.random() ** 3 * self.LAG
                others = [x for m, x in self.on.items() if m != n]
                if e["q"] and n not in self.on and self.t >= e["next"] and not any(self.t - x[0] > self.BLIND for x in others):
                    f = e["q"].pop(0); self.sniff.append(f); e["tx"] += 1
                    for x in others: x[3] = True
                    self.on[n] = [self.t, self.t + self.AIR * (0.25 + 0.75 * min(1, len(f) / 200)), f, bool(others)]
                e["node"].tick()

def two(loss):
    r = Radio(loss); a, b = r.add("a"), r.add("b")
    a["node"].set_peer(b["node"].pk); b["node"].set_peer(a["node"].pk)
    return r, a, b
done = lambda e, k=1: sum(l == "(delivered)" for l in e["say"]) >= k
shown = lambda e, t: sum(l == "peer: " + t for l in e["say"])

for loss, N, need in ((0, 40, 40), (.05, 40, 40), (.1, 60, 60), (.2, 60, 57)):
    ok, ts = 0, []
    for _ in range(N):
        r, a, b = two(loss); t0 = r.t
        a["node"].command("hello there"); r.run(1500, lambda: done(a) or any("NOT" in l for l in a["say"]))
        if done(a) and shown(b, "hello there") == 1: ok += 1; ts.append(r.t - t0)
    ts.sort()
    print(f"      {loss:.0%} loss: {ok}/{N} confirmed, median {ts[len(ts)//2]:.0f} s, slowest {ts[-1]:.0f} s")
    check(ok >= need, f"text confirmed and shown once at {loss:.0%} loss")
ok = 0
for _ in range(40):
    r, a, b = two(0); a["node"].command("from a"); r.run(random.random() * 3); b["node"].command("from b")
    r.run(600, lambda: done(a) and done(b)); ok += done(a) and done(b) and shown(a, "from b") == 1 and shown(b, "from a") == 1
print(f"      both sides at once: {ok}/40"); check(ok == 40, "both sides typing at once")
r, a, b = two(0); a["node"].command("one"); r.run(200, lambda: done(a))
b2 = r.add("b", state=json.loads(json.dumps(b["node"].state))); a["node"].command("after restart"); r.run(400, lambda: done(a, 2))
check(done(a, 2) and shown(b2, "after restart") == 1, "other side restarted: new handshake, text delivered")
r.cut = True; r.sniff.clear(); a["node"].command("lost secret"); r.run(1500)
check(any("NOT confirmed" in l for l in a["say"]) and not any(b"secret" in f for f in r.sniff), "out of range: says so, nothing in the clear")
n = a["tx"]; r.run(600); check(a["tx"] == n, "and then stops transmitting")
print("ALL BRIDGE TESTS PASSED" if not fails else "BRIDGE TESTS FAILED")
sys.exit(1 if fails else 0)
