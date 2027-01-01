# pq-mesh plugin for Meshpoint

Post-quantum end-to-end encrypted messages between nodes, on their own admin-only dashboard page. **Experimental, and not independently audited.**

**Works over the air, but new.** It has run on one Meshpoint so far; the [results](#tested-over-real-radio) are below. It needs Meshpoint's `feat/v0.8.1` branch, which has the plugin features agreed in [KMX415/meshpoint#222](https://github.com/KMX415/meshpoint/issues/222): private storage, restore detection, and receiving and sending `PRIVATE_APP` packets. On an older Meshpoint, it loads, says what is missing, and never uses the radio.

## What it does

- **Off by default.** Nothing is sent until an administrator enables the plugin, confirms that encryption is allowed under their local radio rules, creates an identity and presses a button.
- **Pairing:** both sides send their key, then each types in the other's safety number. A key that changes later is shown, never accepted by itself.
- **Airtime:** all frames go through Meshpoint's transmit service. A handshake isn't started or answered unless the remaining budget covers a bad case: about 46 s on LongFast, 14 s on MediumFast, 4.5 s on ShortFast. Meshpoint used to charge LongFast frames too much ([#244](https://github.com/KMX415/meshpoint/pull/244) corrects that), so the plugin asks for 55 s there until it has sent a frame and seen the lower charge. With a 1% duty cycle (36 s an hour), LongFast handshakes are therefore refused.
- **Privacy:** every route needs an administrator, reading included. Message text stays in memory: not in Meshpoint's history, notifications, logs, MQTT, upstream reports or on disk. A restart clears it.
- **Restores:** the key, contacts and replay counters are in one file in private storage. After a backup is restored, or if that file is damaged, the plugin makes and answers no calls until an administrator creates a new identity and pairs again.

It can't detect a restored image of the whole SD card, because that rolls everything back together. Contacts then refuse this node's calls until its counter catches up, and someone who recorded old calls could make it answer one again. That costs airtime; it doesn't reveal messages. After restoring an image, create a new identity.

## Library

The encryption is a small C library that has to be on the device:

```
git clone https://github.com/tekzer0/pq-mesh
cd pq-mesh && make lib && sudo make install-lib
```

## Settings

Under `plugins.pqmesh`: `enabled`, `channel` (index, default 0), `channel_name` (the channel's exact name, required for any channel but the first), `hop_limit` (at most Meshpoint's own), and `library` (default `/usr/local/lib/libpqm.so`). Restart Meshpoint after changing its radio, node ID or channels.

## Talking to an ordinary Meshtastic node

The other side can be a computer running [the bridge](../../bridge/README.md) with a Meshtastic node. Use a private channel named `serial` on both, and start the bridge with `--to` and the Meshpoint's node ID. The bridge README explains why.

## Code

`backend/host.py` holds everything that touches Meshpoint, so an interface change is an edit in one file. `backend/pqm_node.py` is a copy of `bridge/pqm_bridge.py`, made by `make plugin`.

```
make lib plugin
python3 tests/test_meshpoint_plugin.py                      # simulated radio, no Meshpoint needed
python3 tests/check_meshpoint_core.py /path/to/meshpoint    # Meshpoint's own plugin runtime and login checks
python3 tests/check_meshpoint_storage.py /path/to/meshpoint # Meshpoint's own private storage and restore detection
python3 tests/check_meshpoint_radio.py /path/to/meshpoint   # Meshpoint's own PRIVATE_APP transport, simulated radio chip
```

## Tested over real radio

2026-12-27: a SenseCAP M1 running Meshpoint `6bd47fe` and this plugin, and an M5Stack Unit C6L running stock Meshtastic 2.7.26 with [the bridge](../../bridge/README.md), in the same house. 923.875 MHz, a private channel named `serial`. Every run was a new handshake started by the C6L plus one message of about 50 characters, timed until the Meshpoint's confirmation arrived. The extra loss was added in software, in both directions, on top of whatever the radio lost.

| Preset | Extra loss | Confirmed | Median | Slowest | Mean airtime, C6L / Meshpoint |
|---|---|---|---|---|---|
| ShortFast | 0% | 8/8 | 33 s | 64 s | 3.1 s / 2.3 s |
| ShortFast | 10% | 6/6 | 37 s | 60 s | 2.9 s / 2.6 s |
| ShortFast | 20% | 6/6 | 63 s | 182 s | 3.4 s / 3.3 s |
| MediumFast | 0% | 8/8 | 20 s | 43 s | 8.1 s / 7.1 s |
| MediumFast | 10% | 6/6 | 53 s | 66 s | 8.7 s / 7.9 s |
| MediumFast | 20% | 6/6 | 129 s | 191 s | 9.5 s / 8.9 s |

On ShortFast the Meshpoint also logged 39 damaged frames of its own, and none on MediumFast; the cause isn't known. Airtime is calculated from the frame sizes. A handshake started by the Meshpoint on MediumFast took about 19 s.

**LongFast**, 2026-12-29, same setup with another Unit C6L:

| Extra loss | Confirmed | Handshake, median / worst | Message confirmed, median / worst | Mean airtime, C6L / Meshpoint | Mean frames sent, C6L / Meshpoint | Of those, sent again |
|---|---|---|---|---|---|---|
| 0% | 8/8 | 54 s / 236 s | 62 s / 241 s | 27.0 s / 23.8 s | 16.2 / 13.4 | 0.5 / 0 |
| 10% | 6/6 | 114 s / 130 s | 127 s / 149 s | 30.7 s / 27.8 s | 19.0 / 16.3 | 2.8 / 1.8 |
| 20% | 6/6 | 212 s / 237 s | 217 s / 242 s | 28.7 s / 27.8 s | 18.5 / 16.8 | 4.2 / 1.5 |

No damaged frames were logged in those runs. Two more sessions failed and one took 389 s, because the Meshpoint was low on airtime and the plugin handled that badly (fixed in `dad5a0c`); they were repeated and aren't in the table. Two handshakes started by the Meshpoint took 83 s and 97 s until the message was confirmed.

**Airtime allowance:** over the 60 runs in both tables, 117 of 120 per-node totals stayed within the 1.8 times a clean handshake that the plugin asks for before it starts or answers one. All three that didn't were on ShortFast, the worst at 2.6 times.
