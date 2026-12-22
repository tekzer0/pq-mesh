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
nodes["a"] = B.PqmNode(lib, {"seed": secrets.token_hex(32)}, make("a", "b"), log["a"].append)
nodes["b"] = B.PqmNode(lib, {"seed": secrets.token_hex(32)}, make("b", "a"), log["b"].append)

def pump():
    while air:
        random.shuffle(air)
        dest, f = air.pop()
        nodes[dest].on_frame(f, -42, 9.5)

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
A.hs1_sent -= 999; A.tick(); pump()
check(A.secure and Bn.secure, "handshake recovered by retry, both sides secure")
for i in range(5):
    A.command(f"message {i} from a"); Bn.command(f"reply {i} from b")
pump()
got_b = [l for l in log["b"] if l.startswith("peer: message")]
got_a = [l for l in log["a"] if l.startswith("peer: reply")]
check(len(got_b) == 5 and len(got_a) == 5, "5 messages each way delivered despite reorder + duplicates")
check(not any(n.stats[k] for n in (A, Bn) for k in ("bad_handshakes", "bad_data")), "nothing wrongly rejected")
A.command("/forget"); check(not A.secure and A.state["peer"] is None, "/forget ends the session")
st = json.loads(json.dumps(Bn.state))  # what would be on disk
nodes["b"] = Bn = B.PqmNode(lib, st, make("b", "a"), log["b"].append)
A.command("/trust"); A.command("/connect"); pump()
check(A.secure and Bn.secure, "restart from saved state, then reconnect")
def broken(): raise OSError("disk full")
A.save = broken; n = A.stats["tx_frames"]; A.command("/connect")
check(A.stats["tx_frames"] == n, "refuses to call if the counter can't be saved")
print("ALL BRIDGE TESTS PASSED" if not fails else "BRIDGE TESTS FAILED")
sys.exit(1 if fails else 0)
