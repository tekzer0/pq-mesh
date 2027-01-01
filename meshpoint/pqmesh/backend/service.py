"""The running part of the plugin. SPDX-License-Identifier: MIT

One PqmNode (pqm_node.py, shared with the pq-mesh bridge) per contact, all with the same
identity. They run on a single worker thread; only the transmit loop runs on Meshpoint's
event loop. Decrypted text stays in this object's memory: not on disk, not in logs, not in
Meshpoint's message history, MQTT or upstream reports.
"""
import asyncio
import logging
import time
from collections import OrderedDict, deque
from concurrent.futures import ThreadPoolExecutor

from . import pqm_node as P
from .host import node_id
from .store import Locked, Store

logger = logging.getLogger(__name__)
LIBRARY = "/usr/local/lib/libpqm.so"
MAX_CONTACTS, MAX_LOBBY, KEEP = 16, 4, 200
FULL = 200                                   # bytes in a full frame
HELLO = [FULL] * 6 + [100]
CALLER = [FULL] * 12 + [72, 36, 95]          # a handshake and a short text on a clean link
CALLEE = [FULL] * 11 + [168, 41]
WORST = 1.8                                  # covers 95% of simulated runs at 20% extra loss
T_SYNC = 5                                   # PQM_T_SYNC: the caller asks how far we got


class Refused(Exception):
    """Something the administrator asked for can't be done; the text says why."""


class Node(P.PqmNode):
    may_call = staticmethod(lambda: None)

    def connect(self):
        why = self.may_call()
        if why:
            return self._fail(why)
        super().connect()


class Contact:
    def __init__(self, nid, name):
        self.id, self.name = nid, name
        self.node = self.pending = None
        self.log = deque(maxlen=KEEP)
        self.unread, self.note = 0, ""


class PqService:
    def __init__(self, host, config=None):
        self.host = host
        self.config = config or {}
        self.state, self.reason = "starting", ""
        self.lib = self.store = self.me = None
        self.contacts, self.lobby = {}, OrderedDict()
        self.rx, self.txq = deque(maxlen=256), deque()
        self.sending = False
        self.failures = 0
        self.pool = ThreadPoolExecutor(1, "pqmesh")
        self.tasks = []

    # ---- life cycle ----
    async def start(self):
        await self.run(self._open)
        self.host.receiver = self._on_payload
        self.tasks = [asyncio.create_task(self._tick_loop()), asyncio.create_task(self._tx_loop())]

    async def stop(self):
        self.host.receiver = None
        for t in self.tasks:
            t.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        self.tasks = []
        self.pool.shutdown(wait=True, cancel_futures=True)

    def run(self, fn, *args):
        """Run something on the worker thread, where all the protocol state lives."""
        return asyncio.get_running_loop().run_in_executor(self.pool, fn, *args)

    def _set(self, state, reason=""):
        self.state, self.reason = state, reason

    def _open(self):
        lacks = self.host.missing()
        if lacks:
            return self._set("unsupported", "This Meshpoint version doesn't offer: " + ", ".join(lacks) + ".")
        why = self.host.no_radio()
        if why:
            return self._set("no_radio", why)
        path = str(self.config.get("library") or LIBRARY)
        try:
            self.lib = P.load_lib(path)
        except (SystemExit, OSError, AttributeError) as e:
            return self._set("no_library", f"The pq-mesh library isn't usable at {path} ({e}).")
        self.store = Store(self.host.path, self.host.generation)
        self._load()

    def _load(self):
        self.contacts.clear()
        self.lobby.clear()
        self.txq.clear()
        try:
            if not self.store.load():
                return self._set("new")
        except Locked as e:
            logger.warning("pq-mesh is locked until an administrator creates a new identity")
            return self._set("locked", str(e))
        for nid, c in self.store.data["contacts"].items():
            contact = self.contacts[nid] = Contact(nid, c["name"])
            contact.node = self._node(nid, c["peer"])
        self.me = self._node("")
        self._set("ready")

    def new_identity(self):
        if self.state not in ("new", "locked", "ready"):
            raise Refused(self.reason)
        self.store.create()
        self._load()

    def _node(self, nid, peer=None):
        d = self.store.data
        state = dict(seed=d["seed"], peer=peer, tx_ctr=d["tx_ctr"], rx_high=d["rx_high"])

        def save():
            d["tx_ctr"] = max(d["tx_ctr"], state["tx_ctr"])
            self.store.save()

        node = Node(self.lib, state, lambda f: self.txq.append((nid, f)), say=lambda m: None, save=save,
                    gap=self.host.air(FULL) + 0.3, idle=lambda: not self.txq and not self.sending,
                    clock=time.monotonic, event=lambda kind, **i: self._event(nid, kind, **i))
        node.may_call = lambda: self._too_little_air(CALLER, "start a handshake")
        return node

    # ---- airtime ----
    def _too_little_air(self, sizes, what):
        need = sum(map(self.host.cost, sizes)) * (WORST if sizes is not HELLO else 1)
        have = self.host.app.remaining_budget_ms() / 1000
        if have >= need:
            return None
        if not have:
            return (f"can't {what}: Meshpoint has no airtime left, or its radio or channel settings changed. "
                    "Wait, or restart Meshpoint")
        return (f"not enough airtime left to {what}: it can take {need:.0f} s and {have:.0f} s are left. "
                "Wait, or use a faster preset")

    # ---- receiving ----
    def _on_payload(self, payload, from_id, to_id, channel, rssi, snr):
        """Called by Meshpoint. Only queues; never raises."""
        try:
            sender, me = node_id(from_id), node_id(self.host.app.node_id)
            if self.state == "ready" and len(payload) <= FULL and sender != me and node_id(to_id) == me:
                self.rx.append((sender, payload))
        except (ValueError, TypeError, AttributeError):
            pass

    def _feed(self, nid, frame):
        kind = frame[1] & 15 if len(frame) > 1 else 0
        contact = self.contacts.get(nid)
        if contact:
            if kind in (P.T_HS1, T_SYNC):  # answering a SYNC would make the caller send it all again
                why = self._too_little_air(CALLEE, "answer a handshake")
                if why and not contact.node.staged_at:
                    contact.note = "Ignored a call: " + why + "."
                    return
            contact.node.on_frame(frame)
        elif kind == P.T_ANNOUNCE:  # a key from someone new; bounded, and forgotten on restart
            if nid not in self.lobby:
                while len(self.lobby) >= MAX_LOBBY:
                    self.lobby.popitem(last=False)
                self.lobby[nid] = Contact(nid, "")
                self.lobby[nid].node = self._node(nid)
            self.lobby[nid].node.on_frame(frame)

    def _event(self, nid, kind, **i):
        c = self.contacts.get(nid) or self.lobby.get(nid)
        if not c:
            return
        if kind == "heard":
            c.pending = None if i["pk"] == c.node.peer_pk else i["pk"]
        elif kind == "text":
            c.log.append(dict(id=i["id"], mine=False, text=i["text"], time=time.time(), state="received"))
            c.unread += 1
        elif kind == "up":
            c.note = ""
        elif kind in ("delivered", "failed"):
            ids = i.get("ids") or [i.get("id")]
            for m in c.log:
                if m["mine"] and m["id"] in ids:
                    m["state"] = "delivered" if kind == "delivered" else "not confirmed"
            if kind == "failed":
                c.note = i["why"][:1].upper() + i["why"][1:] + "."

    # ---- loops ----
    def _step(self):
        while self.rx:
            self._feed(*self.rx.popleft())
        for c in list(self.contacts.values()):
            c.node.tick()

    async def _tick_loop(self):
        while True:
            if self.state == "ready":
                try:
                    await self.run(self._step)
                except Exception as e:  # keep running, but never log what was being handled
                    logger.error("pq-mesh step failed (%s)", type(e).__name__)
            await asyncio.sleep(0.1)

    async def _tx_loop(self):
        while True:
            if not self.txq:
                await asyncio.sleep(0.05)
                continue
            self.sending = True  # before taking the frame, so idle() never sees a gap
            try:
                nid, frame = self.txq.popleft()
                try:
                    r = await self.host.app.send(frame, dest=nid, channel=int(self.config.get("channel", 0)),
                                                 hop_limit=self.config.get("hop_limit"))
                    self.host.charge_seen(len(frame), getattr(r, "airtime_ms", 0))
                    # "uncertain" was handed to the radio, so only the other side can tell. If it didn't
                    # get through, pq-mesh's own repeats run out and say so.
                    ok, error = r.success or getattr(r, "status", "") == "uncertain", str(r.error or "")
                except Exception as e:
                    ok, error = False, type(e).__name__
                self.failures = 0 if ok else self.failures + 1
                if not ok and ("duty" in error.lower() or self.failures >= 5):
                    self.failures = 0
                    await self.run(self._abort, "Meshpoint's airtime limit was reached" if "duty" in error.lower()
                                   else f"Meshpoint isn't sending ({error or 'no reason given'}). If its radio or "
                                        "channel settings changed, restart it")
                # a single failed frame is like one lost in the air: pq-mesh asks for it again
            except IndexError:
                pass
            finally:
                self.sending = False
            await asyncio.sleep(0.05)

    def _abort(self, why):
        self.txq.clear()
        for c in self.contacts.values():
            if c.node.waiting_hs2 or c.node.out:
                self.lib.pqm_link_hangup(c.node.link)
                c.node._fail(why)

    # ---- what the page can do (all on the worker thread) ----
    def _contact(self, nid):
        if self.state != "ready":
            raise Refused(self.reason or "Create an identity first.")
        c = self.contacts.get(nid)
        if not c:
            raise Refused("No such contact.")
        return c

    def hello(self, nid):
        """Send our public key to a node."""
        if self.state != "ready":
            raise Refused(self.reason or "Create an identity first.")
        if nid == node_id(self.host.app.node_id):
            raise Refused("That is this node.")
        why = self._too_little_air(HELLO, "send the key")
        if why:
            raise Refused(why[0].upper() + why[1:] + ".")
        if any(n == nid for n, _ in self.txq):
            raise Refused("Still sending to that node.")
        c = self.contacts.get(nid) or self.lobby.get(nid)
        (c.node if c else self._node(nid)).hello()

    def trust(self, nid, code, name):
        """Trust the key a node announced. `code` is the safety number the person compared."""
        if self.state != "ready":
            raise Refused(self.reason or "Create an identity first.")
        c = self.contacts.get(nid) or self.lobby.get(nid)
        if not c or not c.pending:
            raise Refused("No key heard from that node yet.")
        pk = c.pending
        if self._digits(code) != self._digits(c.node.fp(pk)):
            raise Refused("That safety number doesn't match the key we heard. Don't trust it.")
        if nid not in self.contacts and len(self.contacts) >= MAX_CONTACTS:
            raise Refused(f"At most {MAX_CONTACTS} contacts.")
        old = self.contacts.get(nid)
        fresh = Contact(nid, name or (old.name if old else "") or "!" + nid)
        fresh.node = self._node(nid, pk.hex())
        if not fresh.node.peer_pk:
            raise Refused("That public key isn't valid.")
        before = self.store.data["contacts"].get(nid)
        self.store.data["contacts"][nid] = dict(name=fresh.name, peer=pk.hex())
        try:
            self.store.save()
        except OSError as e:
            if before:
                self.store.data["contacts"][nid] = before
            else:
                del self.store.data["contacts"][nid]
            raise Refused("The contact couldn't be saved. Nothing changed.") from e
        self.lobby.pop(nid, None)
        self.contacts[nid] = fresh

    @staticmethod
    def _digits(code):
        return "".join(ch for ch in str(code).upper() if ch.isalnum())

    def forget(self, nid):
        self._contact(nid)
        self.store.data["contacts"].pop(nid)  # its replay counter stays
        self.store.save()
        del self.contacts[nid]
        self.txq = deque(x for x in self.txq if x[0] != nid)

    def send(self, nid, text):
        c = self._contact(nid)
        text = text.strip()
        if not text:
            raise Refused("Nothing to send.")
        if len(text.encode()) > 600:
            raise Refused("Too long: at most 600 bytes.")
        mid = c.node.send_text(text)
        if not mid:
            raise Refused("Still working on earlier messages.")
        c.note = ""
        c.log.append(dict(id=mid, mine=True, text=text, time=time.time(), state="sending"))

    def clear(self, nid):
        c = self._contact(nid)
        c.log.clear()
        c.unread = 0

    def read(self, nid):
        c = self._contact(nid)
        c.unread = 0
        return [dict(m) for m in c.log]

    def status(self):
        s = dict(state=self.state, reason=self.reason, contacts=[], heard=[])
        if self.state != "ready":
            return s
        s["code"] = self.me.fp(self.me.pk)
        s["node"] = node_id(self.host.app.node_id)
        s["airtime"] = dict(left=round(self.host.app.remaining_budget_ms() / 1000),
                            handshake=round(sum(map(self.host.cost, CALLER)) * WORST, 1))
        for c in self.contacts.values():
            n = c.node
            s["contacts"].append(dict(
                id=c.id, name=c.name, code=n.fp(n.peer_pk), unread=c.unread, note=c.note,
                link="handshake" if n.waiting_hs2 or n.staged_at else "secure" if n.secure else "idle",
                new_code=n.fp(c.pending) if c.pending else None))
        s["heard"] = [dict(id=c.id, code=c.node.fp(c.pending)) for c in self.lobby.values() if c.pending]
        return s
