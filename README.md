# pq-mesh

**Post-quantum encrypted, mutually authenticated messaging for off-grid LoRa mesh radios. Built and tested on RISC-V.**

LoRa mesh networks like Meshtastic and MeshCore keep people talking when cell towers and the internet are down, censored or watched. Today their encryption rests on elliptic curves, which a large quantum computer would break. Anyone recording mesh traffic now could read it later ("harvest now, decrypt later").

pq-mesh adds a post-quantum layer that fits through radio packets of about 200 bytes:

- **Hybrid key exchange:** [X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) (ML-KEM-768 + X25519), the general-purpose hybrid KEM being standardized at the IETF. If either algorithm holds, the session holds.
- **Mutual authentication with forward secrecy** in two messages, using only KEMs (the "KK" pattern from post-quantum Noise and KEMTLS research). No signatures, because ML-DSA signatures would add about 2.4 KB of airtime per handshake.
- **Fragmentation built for mesh radio.** It survives packet loss, reordering and the duplicate floods that mesh rebroadcasting causes, and it supports selective re-requests of missing pieces.
- **Small messages after setup:** 24 bytes of overhead per message (XChaCha20-Poly1305) plus a 4-byte tag per packet, with a 64-message replay window.
- **Plain C11 with no heap allocation,** so it can run on microcontrollers.

> **Status: experimental, with an outside security review.** A security specialist went through the protocol and all of the original core code (2026-12-22), by hand and with his own AI security tools, and found the cryptography sound. The critical and high-severity problems he found around it have been addressed. Code added since then, including those fixes, hasn't been reviewed yet, and there has been no formal audit. This project defines **no new cryptographic primitives**; it combines established, open-source building blocks. Do not trust it with your life.

## Proof it works

```
$ make riscv64        # cross-compiles for 64-bit RISC-V and runs every test under QEMU
X-Wing IETF vector 0: PASS
X-Wing IETF vector 1: PASS
X-Wing IETF vector 2: PASS
random round-trips + tamper rejection: PASS
1. Handshake over a lossy, reordering, duplicating mesh ........ PASS
2. Encrypted messages, both directions, out of order ........... PASS
3. Man-in-the-middle: attacker answers pretending to be bob .... detected
4. Impersonation: attacker claims to be alice .................. detected
5. Unknown callers and corrupted handshakes .................... refused
6. Reassembly robustness ....................................... PASS
ALL TESTS PASSED (0 failures)
ALL LINK TESTS PASSED (0 failures)
```

`tests/test_link.c` replays real attacks, some of them with the X25519 keys already stolen: forged and recorded handshakes against a live session, poisoned and junk fragments, junk answers, and both sides calling at once.

The X-Wing implementation matches the **official test vectors** from the IETF draft byte for byte, on both x86-64 and RISC-V.

`make test` runs the same suite natively. `build/*/pqm_bench` prints CPU cost and the airtime budget.

## What it costs on the air

| | Size | Packets (200 B) |
|---|---|---|
| HS1 (caller → callee) | 2,368 B | 13 |
| HS2 (callee → caller) | 2,272 B | 12 |
| Caller's automatic proof | 24 B + 4 B | 1 |
| Each message afterward | text + 24 B, + 4 B per packet | usually 1 |

Including Meshtastic's own packet overhead, that's a calculated 4.5 s of airtime on ShortFast, 14 s on MediumFast and 47 s on LongFast, for each hop. That's a lot for a busy LongFast mesh, so prefer a faster preset. A handshake happens once per contact, and sessions can last for days, after which every message is roughly the size of a normal mesh message. The CPU work is about 2 ms for both sides together on a desktop.

## Protocol

```
A (caller, knows pk_B)                               B (knows pk_A from contacts)
(pk_e, sk_e) <- X-Wing.KeyGen()          # fresh, ephemeral
(ct1, ss1)   <- X-Wing.Encaps(pk_B)
HS1 = keyid(pk_A) || ctr || pk_e || ct1 || mac1 --->  check mac1; check ctr is new
                                                     ss1 <- Decaps(ct1, sk_B)
                                                     (ct2, ss2) <- Encaps(pk_e)
                                                     (ct3, ss3) <- Encaps(pk_A)
check mac2                         <-------------    HS2 = ct2 || ct3 || confirm || mac2
ss2 <- Decaps(ct2, sk_e); ss3 <- Decaps(ct3, sk_A); erase sk_e

g1 || g2 || g3 || g4 = SHAKE256("pqm-v2-gate" || X25519(sk_A, pk_B) || pk_A || pk_B, 128)
mac1     = BLAKE2b-128(key g1, HS1 without mac1)
mac2     = BLAKE2b-128(key g2, SHA3-256(HS1) || HS2 without mac2)
th       = SHA3-256("pqm-v2-th" || pk_A || pk_B || SHA3-256(HS1) || ct2 || ct3)
k_a2b || k_b2a || f_a2b || f_b2a = SHAKE256("pqm-v2-keys" || ss1 || ss2 || ss3 || th, 128)
confirm  = Poly1305 tag of XChaCha20-Poly1305(k_b2a, nonce = 2^64-1, ad = th, "")
```

| Property | Why |
|---|---|
| B is authenticated | only the holder of sk_B can recover ss1 |
| A is authenticated | only the holder of sk_A can recover ss3, so A's first message proves it |
| Forward secrecy | ss2 depends on sk_e, which is erased right after the handshake |
| Post-quantum + classical | every secret is X-Wing: ML-KEM-768 **and** X25519 |
| Transcript binding | both identities and every ciphertext feed the key schedule |

**On the air (`src/pqm_link.c`):** strangers get no answer. `mac1` and `mac2` can only be made by the two contacts, and are checked before any KEM work. Because they are Diffie-Hellman MACs and not signatures, either contact could have made them, so they don't prove to others who called. The counter stops recorded calls from being replayed, even after a reboot. An incoming handshake never touches a working session. It is staged, and replaces the old session only after the caller proves itself with one valid message, which the caller sends automatically. Every data packet carries a 4-byte keyed BLAKE2b tag (keys `f_*`) over its header and chunk, so forged packets are dropped before reassembly.

**Packet loss:** only the lost pieces are sent again. If an answer is late or incomplete, the caller sends one small request (SYNC) that lists what it's missing. The callee resends those pieces, or replies (NEED) with the pieces it is missing itself. Both requests carry a MAC (keys `g3` and `g4`) and a number that only goes up, so strangers and recordings get no answer. Simulated with the real code, random loss, 1,000 runs each:

| Frames lost | Handshake completes | Average frames sent |
|---|---|---|
| 0% | 100% | 26 |
| 5% | 100% | 29 |
| 10% | 100% | 32 |
| 20% | 99.4% | 38 |
| 30% | 86.8% | 46 |

Measured on two M5Stack Unit C6L boards (SF7, 250 kHz), side by side, with the firmware told to ignore a random share of received packets. 12 handshakes per level, each followed by one message:

| Packets ignored | Sessions up | Message confirmed | Median handshake | Slowest |
|---|---|---|---|---|
| 0% | 12/12 | 12/12 | 4.9 s | 4.9 s |
| 5% | 12/12 | 12/12 | 8.9 s | 12.8 s |
| 10% | 12/12 | 12/12 | 10.4 s | 25.7 s |
| 20% | 12/12 | 12/12 | 14.3 s | 25.7 s |
| 30% | 12/12 | 11/12 | 16.9 s | 41.8 s |

These are bench numbers with artificial loss, not a range test, and not over Meshtastic.

**Over real Meshtastic** (2026-12-24): the bridge driving two Unit C6L boards with stock Meshtastic 2.7.26, side by side on a private channel and their own frequency slot, zero hops, 10 dBm, from a Windows 11 PC. Each run starts from nothing: a new handshake, then one 50-character message. "Extra loss" is added on purpose, on top of the 2.6% of packets this setup lost by itself.

| Preset | Extra loss | Message confirmed | Handshake, median / slowest | Until confirmed, median / slowest | Airtime, both sides | Frames, both sides |
|---|---|---|---|---|---|---|
| LongFast | 0% | 10/10 | 72 / 112 s | 78 / 118 s | 52 s | 30 |
| LongFast | 10% | 10/10 | 107 / 128 s | 113 / 134 s | 62 s | 37 |
| LongFast | 20% | 8/8 | 141 / 211 s | 154 / 216 s | 69 s | 44 |
| MediumFast | 0% | 6/6 | 20 / 32 s | 22 / 34 s | 15 s | 30 |
| MediumFast | 20% | 6/6 | 69 / 73 s | 72 / 97 s | 20 s | 43 |
| ShortFast | 0% | 6/6 | 11 / 14 s | 12 / 15 s | 4.8 s | 29 |
| ShortFast | 20% | 6/6 | 24 / 48 s | 27 / 49 s | 6.2 s | 40 |

All 52 messages were confirmed and shown exactly once. The airtime is calculated from the frame sizes, for one hop. An earlier version of the bridge, measured the same day, sent each message only once and waited too long before asking for missing pieces: 88 of 92 handshakes finished, and at 20% extra loss only 13 of 30 messages were confirmed. Multi-hop, range and busy public meshes are still untested.

**Security profile:** ML-KEM-768 is NIST Level 3, combined with X25519. This is not a CNSA 2.0 profile, which calls for ML-KEM-1024. X-Wing is fixed to ML-KEM-768, so a Level 5 variant would need a different KEM construction.

**Identity check:** each identity has a 128-bit safety number (for example `22A9-D89A-CBA8-36FB-…`). Compare it in person or over a trusted channel once, just as you would in Signal.

## Known limitations

- **The handshake MACs are classical.** They use X25519, so a quantum attacker could forge them and make a contact answer calls. That wastes airtime; it can't open a session or read anything, because the post-quantum layer behind them still has to pass.
- **Radio jamming is out of scope,** and a heavy flood of junk packets at the very start of a handshake (more than 3 per real packet) can crowd it out like jamming would.
- **Replay counters must be kept.** Each identity's call counter is saved before every call. A node restored from an old backup is refused by its contacts until its counter catches up. The bridge avoids this by using its clock.
- Long-term keys are exchanged out of band. Over-the-air contact exchange with fingerprint confirmation is next.
- The caller's 8-byte key ID is visible in HS1, so an observer can link handshakes to a caller. Encrypting it is on the roadmap.
- There's no automatic rekeying yet. A session should be replaced well before 2^64 messages, which in practice means "periodically".
- There's no side-channel hardening beyond what the underlying libraries provide (mlkem-native and Monocypher are constant time).
- The outside review covered the first version. The fixes that followed it, selective resending, the firmware, the bridge and the Meshpoint plugin haven't been reviewed. **Reviews and attacks are welcome. Please open an issue.**

## Roadmap

1. **ESP32-C6 firmware (RISC-V)**, *working:* [`firmware/unit-c6l`](firmware/unit-c6l) runs the whole stack on M5Stack Unit C6L nodes (ESP32-C6 + SX1262). Tested between two real nodes on 2026-12-23, including with no computer attached. The full handshake takes about 5 seconds over the air. So far this is short-range testing only; range and multi-hop tests come next.
   **MeshCore companion**, *working on the Unit C6L and Heltec V4 TFT:* [`firmware/meshcore`](firmware/meshcore) puts pq-mesh inside MeshCore's own firmware, so paired radios exchange post-quantum encrypted texts from the normal phone app. Direct range only.
2. **Meshtastic bridge**, *working:* [`bridge/`](bridge) runs pq-mesh on Linux or Windows and carries its frames over any stock Meshtastic node on the `PRIVATE_APP` port, so they cross existing public meshes untouched. This is the path to running on the Librem 5 v2.
   There's also an early [Meshpoint plugin](meshpoint/pqmesh). Its key storage and restore protection pass against Meshpoint's development branch. Sending and receiving are waiting for plugin features Meshpoint doesn't have yet, and have only been tested against stand-ins.
3. **Librem 5 v2 app (RISC-V, PureOS).** A phone client that pairs with a LoRa node, so that with the cellular kill switch **off** you can still message privately over the mesh, with no carrier, no cloud and no metadata at a provider.
4. Over-the-air contact exchange, hidden caller ID, rekeying, and a review of everything added since the first one.

## Building

```
make test       # native; first run fetches pinned, checksummed dependencies (scripts/fetch-deps.sh)
make riscv64    # needs riscv64-linux-gnu-gcc and g++, plus qemu-riscv64-static
make fuzz       # coverage-guided fuzzing of the packet parsers (needs clang)
make lib        # shared library for the Meshtastic bridge (make dll for Windows)
```

Nothing third-party is vendored here. `scripts/fetch-deps.sh` clones each upstream at a pinned commit and checks it against the SHA-256 digests in `scripts/deps.sha256`. If anything moved or changed, the build stops.

## Credits and licenses

- pq-mesh code: MIT © 2026 Aaron Corbitt (@tekzer0)
- [mlkem-native](https://github.com/pq-code-package/mlkem-native) (ML-KEM, formally verified C), Apache-2.0 / ISC / MIT
- [Monocypher](https://github.com/LoupVaillant/Monocypher) (X25519, XChaCha20-Poly1305), BSD-2 / CC0
- [tiny_sha3](https://github.com/mjosaarinen/tiny_sha3) (SHA3 / SHAKE), MIT
- X-Wing test vectors from the draft authors (Connolly, Schwabe, Westerbaan)
