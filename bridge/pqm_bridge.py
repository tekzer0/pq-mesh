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
import secrets
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent

# ---- constants mirrored from src/pqm.h / src/xwing.h ----
PK_BYTES, CT_BYTES = 1216, 1120
KEYID_BYTES = 8
HS1_BYTES = KEYID_BYTES + PK_BYTES + CT_BYTES
HS2_BYTES = 2 * CT_BYTES + 16
DATA_OVERHEAD = 24
MTU, FRAME_HDR = 200, 8
MAX_MSG = 32 * (MTU - FRAME_HDR)
T_HS1, T_HS2, T_DATA, T_ANNOUNCE = 1, 2, 3, 4
OK, ERR_AUTH, ERR_REPLAY = 0, -3, -4
PRIVATE_APP = 256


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
    sig = {
        "pqm_ffi_identity_size": ([], S), "pqm_ffi_session_size": ([], S), "pqm_ffi_reasm_size": ([], S),
        "pqm_ffi_identity_from_seed": ([P, P], C.c_int), "pqm_ffi_identity_pk": ([P], P),
        "pqm_keyid": ([P, P], None), "pqm_fingerprint": ([P, P], None),
        "pqm_initiate": ([P, P, P, P], C.c_int), "pqm_respond": ([P, P, P, P, P], C.c_int),
        "pqm_finish": ([P, P], C.c_int),
        "pqm_seal": ([P, P, S, P, C.POINTER(S)], C.c_int), "pqm_open": ([P, P, S, P, C.POINTER(S)], C.c_int),
        "pqm_reasm_feed": ([P, P, S, C.POINTER(C.c_uint8), C.POINTER(C.c_uint32), C.POINTER(P),
                            C.POINTER(S)], C.c_int),
    }
    for name, (args, res) in sig.items():
        f = getattr(lib, name)
        f.argtypes, f.restype = args, res
    lib.EMIT = C.CFUNCTYPE(None, P, S, P)
    lib.pqm_fragment.argtypes = [C.c_uint8, C.c_uint32, P, S, lib.EMIT, P]
    lib.pqm_fragment.restype = C.c_int
    return lib


class PqmNode:
    """Transport-independent pq-mesh endpoint. `send_frame(bytes)` puts one frame on the air."""

    def __init__(self, lib, seed, peer_pk, send_frame, say=print, save_peer=lambda pk: None):
        self.L, self.send_frame, self.say, self.save_peer = lib, send_frame, say, save_peer
        self.me = C.create_string_buffer(lib.pqm_ffi_identity_size())
        self.sess = C.create_string_buffer(lib.pqm_ffi_session_size())
        self.reasm = C.create_string_buffer(lib.pqm_ffi_reasm_size())
        lib.pqm_ffi_identity_from_seed(self.me, seed)
        self.pk = C.string_at(lib.pqm_ffi_identity_pk(self.me), PK_BYTES)
        self.peer_pk, self.heard_pk = peer_pk, None
        self.secure = self.waiting_hs2 = False
        self.hs1 = C.create_string_buffer(HS1_BYTES)
        self.hs2 = C.create_string_buffer(HS2_BYTES)
        self.hs1_id = self.hs2_id = self.last_hs1_from_peer = 0
        self.hs1_sent = 0.0
        self.hs1_tries = 0
        self.stats = dict(tx_frames=0, rx_frames=0, msgs_out=0, msgs_in=0, auth_fail=0)
        self.lock = threading.RLock()

    # ---- helpers ----
    def fp(self, pk):
        out = C.create_string_buffer(40)
        self.L.pqm_fingerprint(out, pk)
        return out.value.decode()

    def keyid(self, pk):
        out = C.create_string_buffer(KEYID_BYTES)
        self.L.pqm_keyid(out, pk)
        return out.raw

    def _send(self, mtype, payload):
        frames = []
        cb = self.L.EMIT(lambda p, n, ctx: frames.append(C.string_at(p, n)))
        mid = secrets.randbits(32)
        self.L.pqm_fragment(mtype, mid, payload, len(payload), cb, None)
        for f in frames:
            self.send_frame(f)
            self.stats["tx_frames"] += 1
        return mid

    def _resend(self, mtype, mid, payload):
        frames = []
        cb = self.L.EMIT(lambda p, n, ctx: frames.append(C.string_at(p, n)))
        self.L.pqm_fragment(mtype, mid, payload, len(payload), cb, None)
        for f in frames:
            self.send_frame(f)
            self.stats["tx_frames"] += 1

    # ---- commands ----
    def hello(self):
        self.say(f"Announcing public key ({PK_BYTES} bytes)...")
        self._send(T_ANNOUNCE, self.pk)

    def trust(self):
        if not self.heard_pk:
            return self.say("Haven't heard a /hello yet.")
        self.peer_pk = self.heard_pk
        self.save_peer(self.peer_pk)
        self.say(f"Saved peer: {self.fp(self.peer_pk)}")

    def connect(self):
        with self.lock:
            if not self.peer_pk:
                return self.say("No peer saved. Use /hello on both sides, then /trust.")
            t0 = time.perf_counter()
            if self.L.pqm_initiate(self.sess, self.me, self.peer_pk, self.hs1) != OK:
                return self.say("handshake init failed")
            self.say(f"HS1 built in {1000 * (time.perf_counter() - t0):.1f} ms. Sending {HS1_BYTES} bytes...")
            self.secure, self.waiting_hs2 = False, True
            self.hs1_tries, self.hs1_sent = 1, time.time()
            self.hs1_id = self._send(T_HS1, self.hs1.raw)

    def send_text(self, text):
        with self.lock:
            if not self.secure:
                return self.say("No secure session. Use /connect first (nothing was sent).")
            pt = text.encode()[: MAX_MSG - DATA_OVERHEAD]
            out = C.create_string_buffer(len(pt) + DATA_OVERHEAD)
            n = C.c_size_t()
            if self.L.pqm_seal(self.sess, pt, len(pt), out, C.byref(n)) == OK:
                self.stats["msgs_out"] += 1
                self._send(T_DATA, out.raw[: n.value])

    def tick(self, timeout=30.0):
        """Call periodically: retries an unanswered handshake."""
        with self.lock:
            if self.waiting_hs2 and time.time() - self.hs1_sent > timeout:
                if self.hs1_tries < 3:
                    self.hs1_tries += 1
                    self.hs1_sent = time.time()
                    self.say(f"No answer yet, resending handshake (try {self.hs1_tries}/3)...")
                    self._resend(T_HS1, self.hs1_id, self.hs1.raw)
                else:
                    self.waiting_hs2 = False
                    self.say("Handshake timed out. Is the peer powered and in range?")

    # ---- receive path ----
    def on_frame(self, frame, rssi=None, snr=None):
        with self.lock:
            self.stats["rx_frames"] += 1
            t, mid, mp, ml = C.c_uint8(), C.c_uint32(), C.c_void_p(), C.c_size_t()
            r = self.L.pqm_reasm_feed(self.reasm, frame, len(frame), C.byref(t), C.byref(mid), C.byref(mp),
                                      C.byref(ml))
            if r != 1:
                return
            msg = C.string_at(mp, ml.value)
            {T_ANNOUNCE: self._on_announce, T_HS1: self._on_hs1, T_HS2: self._on_hs2, T_DATA: self._on_data}.get(
                t.value, lambda *a: None)(msg, mid.value, rssi, snr)

    def _on_announce(self, msg, mid, rssi, snr):
        if len(msg) != PK_BYTES:
            return
        self.heard_pk = msg
        self.say(f"Heard a node announcing. Safety number: {self.fp(msg)}\n"
                 "Compare it with the other side's /id. If it matches, type /trust.")

    def _on_hs1(self, msg, mid, rssi, snr):
        if len(msg) != HS1_BYTES or not self.peer_pk:
            return self.say("Incoming handshake, but no peer is trusted yet. Ignored.")
        if msg[:KEYID_BYTES] != self.keyid(self.peer_pk):
            return self.say("Handshake from an unknown key. Refused.")
        if mid == self.last_hs1_from_peer and self.hs2_id:
            return self._resend(T_HS2, self.hs2_id, self.hs2.raw)
        t0 = time.perf_counter()
        if self.L.pqm_respond(self.sess, self.me, self.peer_pk, msg, self.hs2) != OK:
            return
        self.say(f"Handshake request from peer. HS2 built in {1000 * (time.perf_counter() - t0):.1f} ms.")
        self.last_hs1_from_peer = mid
        self.secure, self.waiting_hs2 = True, False
        self.hs2_id = self._send(T_HS2, self.hs2.raw)
        self.say("Session keys ready. Waiting for the caller's first message to prove identity.")

    def _on_hs2(self, msg, mid, rssi, snr):
        if not self.waiting_hs2 or len(msg) != HS2_BYTES:
            return
        self.waiting_hs2 = False
        if self.L.pqm_finish(self.sess, msg) != OK:
            self.stats["auth_fail"] += 1
            return self.say("!!! Handshake answer FAILED verification: wrong peer or man-in-the-middle. Aborted.")
        self.secure = True
        self.say(f"Post-quantum session up {time.time() - self.hs1_sent:.1f} s after calling. "
                 "Peer proved its identity; messages are now end-to-end encrypted.")

    def _on_data(self, msg, mid, rssi, snr):
        if not self.secure or len(msg) < DATA_OVERHEAD:
            return
        out = C.create_string_buffer(len(msg))
        n = C.c_size_t()
        r = self.L.pqm_open(self.sess, msg, len(msg), out, C.byref(n))
        if r == ERR_REPLAY:
            return
        if r != OK:
            self.stats["auth_fail"] += 1
            return self.say("! rejected a message that failed authentication")
        self.stats["msgs_in"] += 1
        sig = f"   (rssi {rssi} dBm, snr {snr} dB)" if rssi is not None else ""
        self.say(f"peer: {out.raw[: n.value].decode(errors='replace')}{sig}")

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
            self.peer_pk, self.secure = None, False
            self.save_peer(None)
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

    def save():
        state_path.write_text(json.dumps(state))

    def save_peer(pk):
        state["peer"] = pk.hex() if pk else None
        save()

    save()
    print("Connecting to the Meshtastic node...")
    if a.host:
        iface = meshtastic.tcp_interface.TCPInterface(hostname=a.host)
    else:
        iface = meshtastic.serial_interface.SerialInterface(devPath=a.port)

    txq = queue.Queue()

    def tx_worker():  # pace frames so the node's transmit queue never overflows
        while True:
            f = txq.get()
            iface.sendData(f, portNum=PRIVATE_APP, channelIndex=a.channel, wantAck=False)
            time.sleep(a.gap)

    threading.Thread(target=tx_worker, daemon=True).start()

    def say(s):
        print("\n" + s)

    peer = bytes.fromhex(state["peer"]) if state.get("peer") else None
    node = PqmNode(lib, bytes.fromhex(state["seed"]), peer, txq.put, say, save_peer)

    def on_receive(packet, interface):
        d = packet.get("decoded", {})
        if d.get("portnum") in ("PRIVATE_APP", PRIVATE_APP) and d.get("payload"):
            node.on_frame(bytes(d["payload"]), packet.get("rxRssi"), packet.get("rxSnr"))

    pub.subscribe(on_receive, "meshtastic.receive")
    me = iface.getMyNodeInfo() or {}
    print(f"Radio: {me.get('user', {}).get('longName', 'Meshtastic node')}  |  "
          f"this identity: {node.fp(node.pk)}")
    if peer:
        print(f"Trusted peer: {node.fp(peer)}")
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
