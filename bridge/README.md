# pq-mesh ↔ Meshtastic bridge

Runs pq-mesh on a computer and uses an **unmodified Meshtastic node** as the radio. Post-quantum frames ride Meshtastic's `PRIVATE_APP` port (256), so they cross any existing Meshtastic mesh. Relays don't need to know pq-mesh exists. Meshtastic's channel encryption still wraps every frame, with the post-quantum layer inside it.

This is the path to the **Librem 5 v2**: the phone runs the crypto, and any LoRa node works as its radio.

## Run

```
pip install meshtastic
# Linux / WSL / PureOS:  make lib        (builds build/lib/libpqm.so)
# Windows: use pqm.dll from the release (or `make dll` cross-built with MinGW)

python bridge/pqm_bridge.py --port COM5            # node on USB (Windows)
python bridge/pqm_bridge.py --port /dev/ttyACM0    # node on USB (Linux)
python bridge/pqm_bridge.py --host 192.168.1.50    # node on Wi-Fi (TCP API)
```

The commands match the ESP32-C6 firmware: `/hello`, then `/trust` (after comparing safety numbers), then type messages. The handshake starts by itself with the first message; `/connect` does it in advance. Your identity is kept in `~/.pqm/bridge.json`.

`--gap` sets how many seconds to wait between radio frames, so the node's transmit queue never overflows. Use about 2 s on LongFast (the default) and 0.3 s on ShortFast. A handshake is 25 frames, so it takes about a minute on LongFast. It happens once per contact.

## Lost packets

The bridge prints `(delivered)` only when the other side confirms a message. Until then it repeats the message, up to four times, then makes a new session and tries again. If that fails too, it says `NOT confirmed`. The receiver shows a repeated message once. If part of a handshake is lost, the bridge asks for just the missing pieces after a few frame times of silence. All these waits follow from `--gap`.

Messages carry an id since this version, so update the bridge on both sides.

## Test without radios

```
make lib && python3 tests/test_bridge.py
```

This runs two endpoints over a simulated mesh with reordering, duplicate floods and a lost handshake that has to be recovered by retry. It then repeats the exchange over a simulated slow, half-duplex LongFast link at 0–20% loss, with both sides typing at once, with one side restarted, and with the link cut. It uses the real library through ctypes, and the same test passes with `pqm.dll` on Windows.

## Note

The bridge (Meshtastic transport) and the Unit C6L firmware (raw LoRa, private sync word) use the same pq-mesh protocol over different radio transports, so they don't talk to each other directly yet. Running pq-mesh as a module inside Meshtastic firmware is on the roadmap.

## Talking to a Meshpoint

[The Meshpoint plugin](../meshpoint/pqmesh/README.md) only accepts packets addressed to it, under a channel's own key. Give the bridge its node ID:

```
python bridge/pqm_bridge.py --port COM5 --channel 0 --to !a1b2c3d4
```

Meshtastic 2.7 encrypts packets for a single node with its own PKI instead of the channel key, and refuses to send them if it doesn't know that node's public key. The firmware makes an exception for channels named `serial` or `gpio`, so use a private channel with one of those names (checked in the source of 2.7.26, `Router.cpp`). The bridge warns you if the channel won't work.
