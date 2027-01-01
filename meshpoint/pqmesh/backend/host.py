"""Everything this plugin needs from Meshpoint, in one place. SPDX-License-Identifier: MIT

The names are those of Meshpoint's feat/v0.8.1 (KMX415/meshpoint#222, docs/PLUGINS.md). If one
changes, this file is the only one to edit. On a Meshpoint without them the plugin loads, says
what is missing, and never touches the radio.

  reg.private_state_dir      directory that backups leave out and updates keep
  reg.restore_generation     value that changes whenever a backup is restored
  reg.add_payload_handler(portnum, prefix, handler)
        handler(payload, from_id=, to_id=, channel=, packet_id=, rssi=, snr=), after channel checks
  ctx.private_app            None if the radio, our node id or the channel can't be used
  ctx.private_app.send(payload, dest, channel, hop_limit) -> SendResult
        returns only after the radio has finished sending. status is "rejected" (not sent),
        "completed", or "uncertain" (handed to the radio, but it never said it finished).
        airtime_ms is what it took off the budget
  ctx.private_app.remaining_budget_ms()     0 when sending isn't possible at all
  ctx.private_app.node_id    our own node id
"""
import logging
import math
from pathlib import Path

logger = logging.getLogger(__name__)
PRIVATE_APP = 256
PREFIX = b"Q"


def node_id(value) -> str:
    """Any spelling of a Meshtastic node id -> 8 hex digits. Raises ValueError."""
    if isinstance(value, int):
        n = value
    else:
        n = int(str(value).strip().lstrip("!").removeprefix("0x"), 16)
    if not 0 < n < 0xFFFFFFFF:
        raise ValueError("not a node id")
    return f"{n:08x}"


def airtime(size, sf, bw_khz, cr=5, preamble=16, slow=None) -> float:
    """Seconds on the air for a payload of `size` bytes, with Meshtastic's own overhead."""
    ts = 2**sf / (bw_khz * 1000)
    de = int(ts >= 0.016 if slow is None else slow)
    symbols = 8 + max(math.ceil((8 * (size + 24) - 4 * sf + 44) / (4 * (sf - 2 * de))) * cr, 0)
    return ts * (preamble + 4.25 + symbols)


def charged(size, sf, bw_khz, cr=5, preamble=16) -> float:
    """The most Meshpoint takes off its budget for that. Its radio driver counts low data rate
    optimization for all of SF11 and SF12, so a full LongFast frame (SF11, 250 kHz) is charged
    2.28 s although it takes 1.91 s. Meshpoint corrects that since KMX415/meshpoint#244, but not
    for every radio, so Host.charge_seen() goes by what it reports."""
    return airtime(size, sf, bw_khz, cr, preamble, slow=sf >= 11)


class Host:
    def __init__(self, reg):
        self.state_dir = self.generation = None
        try:
            self.state_dir, self.generation = reg.private_state_dir, reg.restore_generation
        except AttributeError:
            pass                                 # an older Meshpoint
        except (OSError, ValueError) as e:       # offered, but not set up or not safe
            logger.warning("Meshpoint's private plugin storage isn't usable (%s)", type(e).__name__)
        self.receiver = None
        self.app = None
        self.radio = None
        self.corrected = False                   # does Meshpoint charge the real airtime?
        self._rx = callable(getattr(reg, "add_payload_handler", None))
        if self._rx:
            reg.add_payload_handler(PRIVATE_APP, PREFIX, self._on_payload)

    def attach(self, ctx):
        self.app = getattr(ctx, "private_app", None)
        self.radio = ctx.config.radio
        return self

    def missing(self):
        """What this Meshpoint lacks, in words, or an empty list."""
        need = [(self.state_dir, "private plugin storage (if Meshpoint is up to date, run its installer once)"), (self.generation, "restore detection"),
                (self._rx, "sending and receiving PRIVATE_APP packets")]
        return [what for have, what in need if not have]

    def no_radio(self):
        """Why a Meshpoint that has everything still gave us no radio, or None."""
        if self.app:
            return None
        return ("Meshpoint can't give this plugin its radio. Check that its own LoRa radio is running, that it has a "
                "node ID, and the plugin's channel settings: any channel but the first needs both its number "
                "(channel) and its exact name (channel_name), and no other channel may share its key. "
                "Then restart Meshpoint.")

    def _on_payload(self, payload, from_id=None, to_id=None, channel=0, packet_id=None, rssi=None, snr=None):
        if self.receiver:
            self.receiver(bytes(payload), from_id, to_id, channel, rssi, snr)

    path = property(lambda self: Path(self.state_dir))

    def _radio(self):
        r = self.radio
        return r.spreading_factor, r.bandwidth_khz, int(str(r.coding_rate).split("/")[-1]), r.preamble_length

    def air(self, size) -> float:
        """How long a frame takes."""
        return airtime(size, *self._radio())

    def cost(self, size) -> float:
        """How much of Meshpoint's airtime budget a frame uses."""
        if self.corrected:
            return self.air(size) + 0.002        # it rounds up and adds 1 ms
        return charged(size, *self._radio())

    def charge_seen(self, size, ms):
        """Learn from what a frame was charged. Until then, and if in doubt, count the higher figure."""
        if not ms:
            return                               # not sent, or an older Meshpoint that doesn't say
        # Our figures allow 2 or 3 bytes more overhead than there is, which can add a step of up to
        # 66 ms. So only judge by frames where the two figures are further apart than that.
        if charged(size, *self._radio()) - self.air(size) > 0.1:
            self.corrected = ms / 1000 < self.air(size) + 0.005
