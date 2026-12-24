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
import json
import os
import queue
import random
import secrets
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent

# ---- constants mirrored from src/pqm.h / src/pqm_link.h ----
PK_BYTES = 1216
HS1_BYTES = 2368
T_HS1, T_HS2, T_DATA, T_ANNOUNCE = 1, 2, 3, 4
MAX_TEXT = 32 * 188 - 24
OK = 0
(EV_NONE, EV_ANNOUNCE, EV_CALL_ANSWERED, EV_CALL_REPEATED, EV_UP_CALLER, EV_UP_CALLEE, EV_MESSAGE,
 EV_UNKNOWN_CALLER, EV_BAD_HANDSHAKE, EV_BAD_DATA, EV_FILLING_IN) = range(11)
PROTOCOL = 2
PRIVATE_APP = 256
ACK = b"\x06"  # one byte, sent back for every message received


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
        "pqm_fingerprint": ([P, P], None),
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

    def __init__(self, lib, state, send_frame, say=print, save=lambda: None):
        """`state` is a dict: seed (hex), peer (hex or None), tx_ctr, rx_high {key id: counter}.
        `save` must write it to disk before returning, and raise if it can't."""
        self.L, self.state, self.send_frame, self.say, self.save = lib, state, send_frame, say, save
        self.stats = dict(tx_frames=0, rx_frames=0, msgs_out=0, msgs_in=0, bad_handshakes=0, bad_data=0)
        self.lock = threading.RLock()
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
        self.hs1_sent = 0.0
        self.hs1_tries = 0
        self.last_rx = 0.0
        self.reproof_at = None
        self.jitter = 0.0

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
            self.set_peer(self.heard_pk)
            if not self.peer_pk:
                return
            self.save()
            self.say(f"Saved peer: {self.fp(self.peer_pk)}")

    def _arm(self):  # random spread, so two nodes that called at once don't collide again
        self.hs1_sent, self.jitter = time.time(), random.random()

    def connect(self):
        with self.lock:
            if not self.peer_pk:
                return self.say("No peer saved. Use /hello on both sides, then /trust.")
            self.say(f"Calling peer: sending {HS1_BYTES} bytes...")
            if self.L.pqm_link_call(self.link, int(time.time())) < 0:
                return self.say("handshake init failed")
            self.hs1_tries = 1
            self._arm()

    def send_text(self, text):
        with self.lock:
            pt = text.encode()
            if len(pt) > MAX_TEXT:
                return self.say(f"Too long ({len(pt)} bytes, limit {MAX_TEXT}). Nothing was sent.")
            if self.L.pqm_link_send(self.link, pt, len(pt)) < 0:
                return self.say("No secure session yet. Use /connect first (your message was not sent).")
            self.stats["msgs_out"] += 1

    MAX_TRIES = 12

    def tick(self, timeout=30.0, quiet=None):
        """Call periodically. Asks for lost pieces when nothing arrived for `timeout` seconds, or
        sooner (`quiet` seconds) if the answer has started but stopped short."""
        with self.lock:
            now = time.time()
            if self.reproof_at and now >= self.reproof_at:  # in case our first proof was lost
                self.reproof_at = None
                self.L.pqm_link_send(self.link, None, 0)
            if not self.waiting_hs2:
                return
            quiet = timeout / 4 if quiet is None else quiet
            stalled = self.L.pqm_link_answer_started(self.link) and now - max(self.last_rx, self.hs1_sent) > quiet
            if not stalled and now - self.hs1_sent <= timeout * (1 + self.jitter / 2):
                return
            if self.hs1_tries < self.MAX_TRIES:
                self.hs1_tries += 1
                self._arm()
                self.say(f"Answer incomplete, asking for what is missing (try {self.hs1_tries}/{self.MAX_TRIES})...")
                self.L.pqm_link_recall(self.link)
            else:
                self.L.pqm_link_hangup(self.link)
                self.say("Handshake timed out. Is the peer powered and in range?")

    # ---- receive path ----
    def on_frame(self, frame, rssi=None, snr=None):
        with self.lock:
            self.stats["rx_frames"] += 1
            self.last_rx = time.time()
            p, n = C.c_void_p(), C.c_size_t()
            ev = self.L.pqm_link_feed(self.link, frame, len(frame), C.byref(p), C.byref(n))
            data = C.string_at(p, n.value) if p.value and n.value else b""
            if ev == EV_ANNOUNCE:
                self.heard_pk = data
                self.say(f"Heard a node announcing. Safety number: {self.fp(data)}\n"
                         "Compare it with the other side's /id. If it matches, type /trust.")
            elif ev == EV_CALL_ANSWERED:
                self.say("Incoming handshake answered. Waiting for the caller to prove its identity.")
            elif ev == EV_UP_CALLER:
                self.reproof_at = time.time() + 20
                self.say(f"Post-quantum session up {time.time() - self.hs1_sent:.1f} s after calling. "
                         "Peer proved its identity; messages are now end-to-end encrypted.")
            elif ev == EV_UP_CALLEE:
                self.say("Caller proved its identity. Post-quantum session up.")
            elif ev == EV_UNKNOWN_CALLER:
                self.say("Handshake from an unknown key. Refused.")
            elif ev == EV_BAD_HANDSHAKE:
                self.stats["bad_handshakes"] += 1
                self.say("! ignored a forged or corrupted handshake")
            elif ev == EV_BAD_DATA:
                self.stats["bad_data"] += 1  # quiet: normal on a shared channel
            if ev == EV_MESSAGE and data == ACK:
                self.say("(delivered)")
            elif ev in (EV_MESSAGE, EV_UP_CALLEE) and data:
                self.L.pqm_link_send(self.link, ACK, 1)
                self.stats["msgs_in"] += 1
                sig = f"   (rssi {rssi} dBm, snr {snr} dB)" if rssi is not None else ""
                self.say(f"peer: {data.decode(errors='replace')}{sig}")

    def command(self, line):
        line = line.strip()
        if not line:
            return
        if line == "/help":
            self.say("/id /hello /trust /connect /stats /forget  - anything else is sent encrypted")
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
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--port", help="serial port of the Meshtastic node (COM5, /dev/ttyACM0)")
    g.add_argument("--host", help="IP/hostname of a Wi-Fi Meshtastic node (TCP API, port 4403)")
    ap.add_argument("--channel", type=int, default=0, help="Meshtastic channel index (default 0)")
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

    def tx_worker():  # pace frames so the node's transmit queue never overflows
        while True:
            f = txq.get()
            start = time.time()
            iface.queue.clear()
            iface.sendData(f, portNum=PRIVATE_APP, channelIndex=a.channel, wantAck=False)
            # sendData itself takes about a second on Windows 11, so count that in the gap
            time.sleep(max(0.05, a.gap - (time.time() - start)))

    threading.Thread(target=tx_worker, daemon=True).start()

    def say(s):
        print("\n" + s)

    node = PqmNode(lib, state, txq.put, say, save)

    def on_receive(packet, interface):
        d = packet.get("decoded", {})
        if d.get("portnum") in ("PRIVATE_APP", PRIVATE_APP) and d.get("payload"):
            node.on_frame(bytes(d["payload"]), packet.get("rxRssi"), packet.get("rxSnr"))

    pub.subscribe(on_receive, "meshtastic.receive")
    me = iface.getMyNodeInfo() or {}
    print(f"Radio: {me.get('user', {}).get('longName', 'Meshtastic node')}  |  "
          f"this identity: {node.fp(node.pk)}")
    if node.peer_pk:
        print(f"Trusted peer: {node.fp(node.peer_pk)}")
    print("Type /help. Ctrl+C to quit.")

    def ticker():
        while True:
            time.sleep(1)
            node.tick(timeout=max(30.0, 40 * a.gap))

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
