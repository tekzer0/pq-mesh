"""Everything this plugin needs from Meshpoint, in one place. SPDX-License-Identifier: MIT

The names follow the interface discussed in KMX415/meshpoint#222. Meshpoint's feat/v0.8.1 has
the first two; receiving and sending aren't there yet, so if a name changes, this file is the
only one to edit. On a Meshpoint without them the plugin loads, says what is missing, and never
touches the radio.

  reg.private_state_dir      directory that backups leave out and updates keep
  reg.restore_generation     value that changes whenever a backup is restored
  reg.add_payload_handler(portnum, prefix, handler)
        handler(payload, from_id=, to_id=, channel=, packet_id=, rssi=, snr=), after channel checks
  ctx.private_app.send(payload, dest, channel, hop_limit) -> SendResult
        returns only after the radio has finished sending
  ctx.private_app.remaining_budget_ms()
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


def airtime(size, sf, bw_khz, cr=5, preamble=16) -> float:
    """Seconds on the air for a payload of `size` bytes, with Meshtastic's own overhead."""
    ts = 2**sf / (bw_khz * 1000)
    de = 1 if ts >= 0.016 else 0
    symbols = 8 + max(math.ceil((8 * (size + 24) - 4 * sf + 44) / (4 * (sf - 2 * de))) * cr, 0)
    return ts * (preamble + 4.25 + symbols)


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
                (self._rx, "receiving PRIVATE_APP packets"), (self.app, "sending PRIVATE_APP packets")]
        return [what for have, what in need if not have]

    def _on_payload(self, payload, from_id=None, to_id=None, channel=0, packet_id=None, rssi=None, snr=None):
        if self.receiver:
            self.receiver(bytes(payload), from_id, to_id, channel, rssi, snr)

    path = property(lambda self: Path(self.state_dir))

    def air(self, size) -> float:
        r = self.radio
        cr = int(str(r.coding_rate).split("/")[-1])
        return airtime(size, r.spreading_factor, r.bandwidth_khz, cr, r.preamble_length)
