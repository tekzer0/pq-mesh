#!/usr/bin/env python3
"""
pq-mesh <-> Meshtastic bridge.

Runs the pq-mesh post-quantum handshake and message encryption on this computer and
uses an ordinary, unmodified Meshtastic node (USB serial or Wi-Fi/TCP) as the radio.
pq-mesh frames travel on Meshtastic's PRIVATE_APP port (256), so they cross existing
public meshes untouched; Meshtastic's own channel encryption still wraps them, with
the post-quantum layer inside.

    pip install meshtastic
    python pqm_bridge.py --port COM5            # Windows, node on USB
    python pqm_bridge.py --port /dev/ttyACM0    # Linux
    python pqm_bridge.py --host 192.168.1.50    # node on Wi-Fi

Commands are the same as the ESP32-C6 firmware: /id /hello /trust /connect /stats /forget,
and anything else is sent encrypted.

SPDX-License-Identifier: MIT
"""
import argparse
import ctypes as C
import hashlib
import json
import os
import queue
import random
import secrets
import struct
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent

# ---- constants mirrored from src/pqm.h / src/pqm_link.h ----
PK_BYTES = 1216
HS1_BYTES = 2368
T_HS1, T_HS2, T_DATA, T_ANNOUNCE = 1, 2, 3, 4
MAX_TEXT = 32 * 188 - 24 - 9
OK = 0
(EV_NONE, EV_ANNOUNCE, EV_CALL_ANSWERED, EV_CALL_REPEATED, EV_UP_CALLER, EV_UP_CALLEE, EV_MESSAGE,
 EV_UNKNOWN_CALLER, EV_BAD_HANDSHAKE, EV_BAD_DATA, EV_FILLING_IN) = range(11)
PROTOCOL = 2
PRIVATE_APP = 256
M_TEXT, M_ACK = 1, 6  # first byte inside an encrypted message: text = id(4) time(4) text, ack = id(4)


def load_lib(path=None):
    names = [path] if path else []
    if sys.platform == "win32":
        names += [HERE / "pqm.dll", HERE.parent / "build/lib/pqm.dll"]
    else:
        names += [HERE / "libpqm.so", HERE.parent / "build/lib/libpqm.so"]
    for n in names:
        if n and Path(n).exists():
            lib = C.CDLL(str(n))
            break
    else:
        sys.exit("Can't find the pq-mesh library. Run `make lib` (Linux) or put pqm.dll next to this script.")
    P, S = C.c_void_p, C.c_size_t
    if lib.pqm_ffi_version() != PROTOCOL:
        sys.exit("The pq-mesh library is a different version from this script. Rebuild it (make lib / make dll).")
    lib.EMIT = C.CFUNCTYPE(None, P, S, P)
    lib.SAVE = C.CFUNCTYPE(C.c_int, C.c_uint64, C.c_uint64, P)
    sig = {
        "pqm_ffi_identity_size": ([], S), "pqm_ffi_link_size": ([], S),
        "pqm_ffi_identity_from_seed": ([P, P], C.c_int), "pqm_ffi_identity_pk": ([P], P),
        "pqm_fingerprint": ([P, P], None), "pqm_keyid": ([P, P], None),
        "pqm_link_init": ([P, P, lib.EMIT, lib.SAVE, C.c_uint64, P], None), "pqm_link_set_peer": ([P, P, C.c_uint64], C.c_int),
        "pqm_link_secure": ([P], C.c_int), "pqm_link_calling": ([P], C.c_int),
        "pqm_link_announce": ([P], C.c_int), "pqm_link_call": ([P, C.c_uint64], C.c_int),
        "pqm_link_recall": ([P], C.c_int), "pqm_link_answer_started": ([P], C.c_int), "pqm_link_hangup": ([P], None),
        "pqm_link_send": ([P, P, S], C.c_int),
        "pqm_link_feed": ([P, P, S, C.POINTER(P), C.POINTER(S)], C.c_int),
    }
    for name, (args, res) in sig.items():
        f = getattr(lib, name)
        f.argtypes, f.restype = args, res
    return lib


class PqmNode:
    """Transport-independent pq-mesh endpoint. `send_frame(bytes)` puts one frame on the air.
    All protocol decisions live in src/pqm_link.c, shared with the ESP32 firmware."""

    def __init__(self, lib, state, send_frame, say=print, save=lambda: None, gap=2.0, idle=lambda: True,
                 clock=time.time, event=lambda kind, **info: None):
        """`state` is a dict: seed (hex), peer (hex or None), tx_ctr, rx_high {key id: counter}.
        `save` must write it to disk before returning, and raise if it can't.
        `gap` is the time one full frame takes; all waiting times follow from it.
        `idle()` says whether everything given to `send_frame` has gone out.
        `event(kind, ...)` tells a program what `say` tells a person."""
        self.L, self.state, self.send_frame, self.say, self.save = lib, state, send_frame, say, save
        self.stats = dict(tx_frames=0, rx_frames=0, msgs_out=0, msgs_in=0, bad_handshakes=0, bad_data=0)
        self.lock = threading.RLock()
        self.gap, self.idle, self.clock, self.event = gap, idle, clock, event
        self.out = []  # messages not confirmed yet, oldest first
        self.acks, self.seen = [], []
        self.quiet = self.staged_at = self.called_at = 0.0  # quiet: when the channel last did something
        self.tries, self.jitter, self.reproof = 0, 0.0, False
        self.me = C.create_string_buffer(lib.pqm_ffi_identity_size())
        self.link = C.create_string_buffer(lib.pqm_ffi_link_size())
        lib.pqm_ffi_identity_from_seed(self.me, bytes.fromhex(state["seed"]))
        self.pk = C.string_at(lib.pqm_ffi_identity_pk(self.me), PK_BYTES)
        self._emit = lib.EMIT(self._on_emit)  # keep a reference: C holds this pointer
        self._save = lib.SAVE(self._on_save)
        lib.pqm_link_init(self.link, self.me, self._emit, self._save, state.setdefault("tx_ctr", 0), None)
        self.heard_pk = None
        peer = state.get("peer")
        self.set_peer(bytes.fromhex(peer) if peer else None)

    def _on_emit(self, p, n, ctx):
        self.stats["tx_frames"] += 1
        self.send_frame(C.string_at(p, n))

    def _on_save(self, tx_ctr, rx_high, ctx):  # called by C before a call is made or answered
        try:
            self.state["tx_ctr"] = tx_ctr
            self.state.setdefault("rx_high", {})[self.fp(self.peer_pk)] = rx_high
            self.save()
            return 0
        except Exception as e:
            self.say(f"! can't save the replay counter ({e}); not sending")
            return -1

    # ---- helpers ----
    secure = property(lambda self: bool(self.L.pqm_link_secure(self.link)))
    waiting_hs2 = property(lambda self: bool(self.L.pqm_link_calling(self.link)))

    def set_peer(self, pk):
        """The replay counter of a contact is kept even after /forget."""
        high = self.state.get("rx_high", {}).get(self.fp(pk), 0) if pk else 0
        if self.L.pqm_link_set_peer(self.link, pk, high) != OK:
            self.say("! that public key is not valid")
            pk = None
        self.peer_pk = pk
        self.state["peer"] = pk.hex() if pk else None

    def keyid(self, pk):
        out = C.create_string_buffer(8)
        self.L.pqm_keyid(out, pk)
        return out.raw

    def fp(self, pk):
        out = C.create_string_buffer(40)
        self.L.pqm_fingerprint(out, pk)
        return out.value.decode()

    # ---- commands ----
    def hello(self):
        with self.lock:
            self.say(f"Announcing public key ({PK_BYTES} bytes)...")
            self.L.pqm_link_announce(self.link)

    def trust(self):
        with self.lock:
            if not self.heard_pk:
                return self.say("Haven't heard a /hello yet.")
            if self.out and self.heard_pk != self.peer_pk:
                self._fail("the trusted key changed")
            self.acks.clear()
            self.set_peer(self.heard_pk)
            if not self.peer_pk:
                return
            self.save()
            self.say(f"Saved peer: {self.fp(self.peer_pk)}")

    def connect(self):
        with self.lock:
            if not self.peer_pk:
                return self.say("No peer saved. Use /hello on both sides, then /trust.")
            self.say(f"Calling peer: sending {HS1_BYTES} bytes...")
            self.quiet = self.called_at = self.clock()
            self.tries, self.jitter = 1, random.random()
            if self.L.pqm_link_call(self.link, int(time.time())) < 0:
                self.tries = 0
                self._fail("could not start the handshake")

    def send_text(self, text):
        """Queue a message. It is sent when a session is up (a handshake starts by itself if
        needed) and repeated until the other side confirms it. Never sent unencrypted."""
        with self.lock:
            pt = text.encode()
            if len(pt) > MAX_TEXT:
                return self.say(f"Too long ({len(pt)} bytes, limit {MAX_TEXT}). Nothing was sent.")
            if not self.peer_pk:
                return self.say("No peer saved. Use /hello on both sides, then /trust. Nothing was sent.")
            if len(self.out) >= 8:
                return self.say("Still working on your earlier messages. This one was not sent.")
            ts = struct.pack("<I", int(time.time()))
            mid = hashlib.blake2b(ts + secrets.token_bytes(8) + pt, digest_size=4).digest()
            self.out.append(dict(id=mid, data=bytes([M_TEXT]) + mid + ts + pt, tries=0, renewed=False, wait_up=False))
            self.stats["msgs_out"] += 1
            return mid.hex()

    def _fail(self, why):
        if self.out:
            self.say(f"NOT confirmed ({len(self.out)} message{'s' * (len(self.out) > 1)}): {why}. "
                     "Nothing was sent unencrypted.")
        else:
            self.say(f"Failed: {why}.")
        ids = [o["id"].hex() for o in self.out]
        self.out.clear()
        self.event("failed", why=why, ids=ids)

    MAX_CALLS = 12

    def tick(self):
        """Call several times a second. All repeats and timeouts happen here."""
        with self.lock:
            now, g = self.clock(), self.gap
            if not self.idle():
                self.quiet = now
                return
            if not self.peer_pk:
                return
            past = now - self.quiet
            # Both ends see the channel go quiet together, so each gets its own turn.
            first = self.keyid(self.pk) < self.keyid(self.peer_pk)  # same rule as pqm_link.c
            turn = 0 if first else 0.4 * g
            if self.acks and self.secure:
                if past > turn:
                    a = bytes([M_ACK]) + self.acks.pop(0)
                    self.L.pqm_link_send(self.link, a, len(a))
                return
            if self.waiting_hs2:
                # If both sides called at once, the lower key asks first and the other leaves room.
                wait = 5 * g + 1 if self.L.pqm_link_answer_started(self.link) else (6 if first else 20) * g + 3
                if past <= wait + self.jitter * g:
                    return
                if self.tries < self.MAX_CALLS:
                    self.tries += 1
                    self.jitter, self.quiet = random.random(), now
                    self.say(f"Answer incomplete, asking for what is missing (try {self.tries}/{self.MAX_CALLS})...")
                    self.L.pqm_link_recall(self.link)
                else:
                    self.L.pqm_link_hangup(self.link)
                    self._fail("the other side did not answer. Is it powered and in range?")
                return
            if self.reproof and past > 3 * g + turn:  # in case our first proof was lost
                self.reproof = False
                if not self.out:
                    self.L.pqm_link_send(self.link, None, 0)
                return
            if not self.out:
                return
            o = self.out[0]
            if not self.secure or o["wait_up"]:
                # if we just answered a call from them, give them time to finish it
                if past > (8 * g + 3 if self.staged_at else 0.3 * g + turn):
                    self.staged_at = 0.0
                    self.connect()
                return
            if past <= ((3 if first else 5) * g + 3 + self.jitter * g if o["tries"] else 0.3 * g + turn):
                return
            if o["tries"] >= 4:
                if o["renewed"]:
                    return self._fail("the other side never confirmed it (it may still have arrived)")
                o["renewed"] = o["wait_up"] = True  # maybe they restarted: make a new session
                return
            o["tries"] += 1
            self.jitter, self.quiet, self.reproof = random.random(), now, False
            if self.L.pqm_link_send(self.link, o["data"], len(o["data"])) < 0:
                o["wait_up"] = True

    def _session_up(self):
        self.tries, self.staged_at = 0, 0.0
        self.event("up")
        for o in self.out:
            o["wait_up"], o["tries"] = False, 0

    def _message(self, data, sig):
        if data[0] == M_ACK and len(data) == 5:
            for o in self.out:
                if o["id"] == data[1:]:
                    self.out.remove(o)
                    self.say("(delivered)")
                    self.event("delivered", id=data[1:].hex())
                    break
        elif data[0] == M_TEXT and len(data) >= 9:
            mid = data[1:5]
            if mid not in self.acks:
                self.acks.append(mid)
            if mid not in self.seen:  # else: our confirmation was lost; confirm again, show once
                self.seen = (self.seen + [mid])[-32:]
                self.stats["msgs_in"] += 1
                self.say(f"peer: {data[9:].decode(errors='replace')}{sig}")
                self.event("text", id=mid.hex(), sent=struct.unpack("<I", data[5:9])[0],
                           text=data[9:].decode(errors="replace"))
        else:
            self.say("(a message in a format this version doesn't know; update the bridge on both sides)")

    # ---- receive path ----
    def on_frame(self, frame, rssi=None, snr=None):
        with self.lock:
            self.stats["rx_frames"] += 1
            self.quiet = self.clock()
            p, n = C.c_void_p(), C.c_size_t()
            ev = self.L.pqm_link_feed(self.link, frame, len(frame), C.byref(p), C.byref(n))
            data = C.string_at(p, n.value) if p.value and n.value else b""
            if ev == EV_ANNOUNCE:
                self.heard_pk = data
                self.event("heard", pk=data)
                self.say(f"Heard a node announcing. Safety number: {self.fp(data)}\n"
                         "Compare it with the other side's /id. If it matches, type /trust.")
            elif ev == EV_CALL_ANSWERED:
                self.staged_at = self.clock()
                self.say("Incoming handshake answered. Waiting for the caller to prove its identity.")
            elif ev == EV_UP_CALLER:
                self.reproof = True
                self._session_up()
                self.say(f"Post-quantum session up {self.clock() - self.called_at:.1f} s after calling. "
                         "Peer proved its identity; messages are now end-to-end encrypted.")
            elif ev == EV_UP_CALLEE:
                self._session_up()
                self.say("Caller proved its identity. Post-quantum session up.")
            elif ev == EV_UNKNOWN_CALLER:
                self.say("Handshake from an unknown key. Refused.")
            elif ev == EV_BAD_HANDSHAKE:
                self.stats["bad_handshakes"] += 1
                self.say("! ignored a forged or corrupted handshake")
            elif ev == EV_BAD_DATA:
                self.stats["bad_data"] += 1  # quiet: normal on a shared channel
            if ev in (EV_MESSAGE, EV_UP_CALLEE) and data:
                self._message(data, f"   (rssi {rssi} dBm, snr {snr} dB)" if rssi is not None else "")

    def command(self, line):
        line = line.strip()
        if not line:
            return
        if line == "/help":
            self.say("/id /hello /trust /connect /stats /forget  - anything else is sent encrypted (a handshake starts by itself if needed)")
        elif line == "/id":
            self.say(f"This node: {self.fp(self.pk)}")
            if self.peer_pk:
                self.say(f"Trusted peer: {self.fp(self.peer_pk)}")
        elif line == "/hello":
            self.hello()
        elif line == "/trust":
            self.trust()
        elif line == "/connect":
            self.connect()
        elif line == "/forget":
            with self.lock:
                if self.out:
                    self._fail("peer forgotten")
                self.acks.clear()
                self.set_peer(None)
                self.save()
            self.say("Peer forgotten.")
        elif line == "/stats":
            self.say(" ".join(f"{k}={v}" for k, v in self.stats.items()) + f" secure={self.secure}")
        elif line.startswith("/"):
            self.say("Unknown command. /help")
        else:
            self.send_text(line)


# ---------------------------------------------------------------- Meshtastic transport
def node_num(text):
    """!a1b2c3d4 -> node number. Raises ValueError."""
    n = int(text.strip().lstrip("!"), 16)
    if not 0 < n < 0xFFFFFFFF:
        raise ValueError("not a node id")
    return n


def direct_problem(name, psk):
    """Why frames to a single node wouldn't travel under this channel's own key, or None.
    Meshtastic 2.7 uses its PKI for those (or refuses to send), except on channels with these names."""
    if name.lower() not in ("serial", "gpio"):
        return "Meshtastic sends packets for one node with PKI unless the channel is named 'serial' or 'gpio'"
    h = 0
    for b in name.encode() + bytes(psk):
        h ^= b
    if len(psk) in (16, 32) and h == 0:
        return "this channel's key gives it the number Meshtastic reserves for PKI; make a new key"
    return None


def transmit(iface, frame, channel, to):
    kw = {} if to is None else {"destinationId": to}
    iface.sendData(frame, portNum=PRIVATE_APP, channelIndex=channel, wantAck=False, **kw)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--port", help="serial port of the Meshtastic node (COM5, /dev/ttyACM0)")
    g.add_argument("--host", help="IP/hostname of a Wi-Fi Meshtastic node (TCP API, port 4403)")
    ap.add_argument("--channel", type=int, default=0, help="Meshtastic channel index (default 0)")
    ap.add_argument("--to", type=node_num, metavar="NODE",
                    help="exchange frames with this node only (!a1b2c3d4); needed when the other side is a Meshpoint")
    ap.add_argument("--gap", type=float, default=2.0,
                    help="seconds between radio frames; ~2 for LongFast, 0.3 for ShortFast (default 2)")
    ap.add_argument("--state", default=str(Path.home() / ".pqm" / "bridge.json"), help="identity/peer file")
    ap.add_argument("--lib", help="path to libpqm.so / pqm.dll")
    a = ap.parse_args()

    try:
        from pubsub import pub
        import meshtastic.serial_interface
        import meshtastic.tcp_interface
    except ImportError:
        sys.exit("Install the Meshtastic library first:  pip install meshtastic")

    lib = load_lib(a.lib)
    state_path = Path(a.state)
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state = json.loads(state_path.read_text()) if state_path.exists() else {}
    if "seed" not in state:
        state["seed"] = secrets.token_hex(32)
        print("Generated a new post-quantum identity.")
    try:
        os.chmod(state_path.parent, 0o700)
    except OSError:
        pass

    def save():  # write a new file, then swap: a crash can't corrupt the identity or counters
        tmp = state_path.with_suffix(".tmp")
        with open(tmp, "w") as fh:
            fh.write(json.dumps(state))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, state_path)

    save()
    print("Connecting to the Meshtastic node...")
    if a.host:
        iface = meshtastic.tcp_interface.TCPInterface(hostname=a.host)
    else:
        iface = meshtastic.serial_interface.SerialInterface(devPath=a.port)

    txq = queue.Queue()

    # We pace frames ourselves, so switch off the Python library's own packet queue. It keeps
    # every packet it hasn't seen acknowledged, sends them again with the next one, and waits
    # when it thinks the node is full. That stalled handshakes for tens of seconds.
    iface._queueHasFreeSpace = lambda: True
    iface.is_windows11 = False  # or it sleeps a second after every write; 0.1 s is enough

    def tx_worker():  # pace frames so the node's transmit queue never overflows
        while True:
            f = txq.get()
            start = time.time()
            iface.queue.clear()
            transmit(iface, f, a.channel, a.to)
            full = min(1.0, (len(f) + 24) / 224)  # short frames need less time on the air
            time.sleep(max(0.05, a.gap * (0.25 + 0.75 * full) - (time.time() - start)))
            txq.task_done()

    threading.Thread(target=tx_worker, daemon=True).start()

    def say(s):
        print("\n" + s)

    node = PqmNode(lib, state, txq.put, say, save, gap=a.gap, idle=lambda: txq.unfinished_tasks == 0)

    def on_receive(packet, interface):
        d = packet.get("decoded", {})
        if a.to is not None and packet.get("from") != a.to:
            return
        if d.get("portnum") in ("PRIVATE_APP", PRIVATE_APP) and d.get("payload"):
            node.on_frame(bytes(d["payload"]), packet.get("rxRssi"), packet.get("rxSnr"))

    pub.subscribe(on_receive, "meshtastic.receive")
    me = iface.getMyNodeInfo() or {}
    print(f"Radio: {me.get('user', {}).get('longName', 'Meshtastic node')}  |  "
          f"this identity: {node.fp(node.pk)}")
    if node.peer_pk:
        print(f"Trusted peer: {node.fp(node.peer_pk)}")
    if a.to is not None:
        s = iface.localNode.channels[a.channel].settings
        why = direct_problem(s.name, s.psk)
        if why:
            print(f"WARNING: a Meshpoint won't get these frames: {why}.")
    print("Type /help. Ctrl+C to quit.")

    def ticker():
        while True:
            time.sleep(0.1)
            node.tick()

    threading.Thread(target=ticker, daemon=True).start()
    try:
        for line in sys.stdin:
            node.command(line)
    except KeyboardInterrupt:
        pass
    finally:
        iface.close()


if __name__ == "__main__":
    main()
