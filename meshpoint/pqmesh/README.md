# pq-mesh plugin for Meshpoint

Post-quantum end-to-end encrypted messages between nodes, on their own admin-only dashboard page. **Experimental, and not independently audited.**

**It can't send or receive on any Meshpoint yet.** It's built on plugin features agreed in [KMX415/meshpoint#222](https://github.com/KMX415/meshpoint/issues/222). Private storage and restore detection are now in Meshpoint's `feat/v0.8.1` branch, and the plugin passes its checks against that code. Receiving and sending `PRIVATE_APP` packets are still to come, so those have only been tested against stand-ins, never over the air from a Meshpoint. On a Meshpoint without all of them, it loads, says what is missing, and never uses the radio.

## What it does

- **Off by default.** Nothing is sent until an administrator enables the plugin, confirms that encryption is allowed under their local radio rules, creates an identity and presses a button.
- **Pairing:** both sides send their key, then each types in the other's safety number. A key that changes later is shown, never accepted by itself.
- **Airtime:** all frames go through Meshpoint's transmit service. A handshake isn't started or answered unless the remaining budget covers a bad case: about 46 s on LongFast, 14 s on MediumFast, 4.5 s on ShortFast. With a 1% duty cycle (36 s an hour), LongFast handshakes are therefore refused.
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

Under `plugins.pqmesh`: `enabled`, `channel` (index, default 0), `hop_limit`, and `library` (default `/usr/local/lib/libpqm.so`).

## Code

`backend/host.py` holds everything that touches Meshpoint, so an interface change is an edit in one file. `backend/pqm_node.py` is a copy of `bridge/pqm_bridge.py`, made by `make plugin`.

```
make lib plugin
python3 tests/test_meshpoint_plugin.py                      # simulated radio, no Meshpoint needed
python3 tests/check_meshpoint_core.py /path/to/meshpoint    # Meshpoint's own plugin runtime and login checks
python3 tests/check_meshpoint_storage.py /path/to/meshpoint # Meshpoint's own private storage and restore detection
```
