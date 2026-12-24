# pq-mesh inside MeshCore's companion firmware

Use the normal MeshCore phone app, with post-quantum encrypted direct messages between paired radios. **Experimental and unaudited.**

Pair once, then just text. The first text runs a full post-quantum handshake; later ones use the same session. If a paired radio can't be reached, the text is **not sent**. It never falls back to MeshCore's own encryption.

## Build

Needs PlatformIO and git. It fetches MeshCore at a pinned commit and applies a small patch.

```sh
PQ_BLE_PIN=123123 firmware/meshcore/build.sh c6l_pq_release     # M5Stack Unit C6L (RISC-V)
firmware/meshcore/build.sh heltec_v4_tft_pq                     # Heltec V4 TFT (ESP32-S3)
```

Pick your own six-digit PIN. The radio defaults are for the **US** (910.525 MHz, SF7, 62.5 kHz). Change them in `platformio.local.ini` for your region.

## Pair (once)

Add each other as normal MeshCore contacts first. Then, in the chat with the other radio:

1. Both sides send `/pq hello`. This sends the radio's public key.
2. Both sides send `/pq id`, and compare safety numbers in person or over a channel you trust.
3. Both sides send `/pq trust` and the first four characters of the other side's number, for example `/pq trust 466D`.

Commands are handled by your own radio and never go on the air. `/pq status` shows the state and `/pq forget` removes the pairing.

`[PQ]` marks texts that arrived post-quantum encrypted, `[PQ info]` marks notes from your own radio. Ordinary texts from a paired contact, or ones that start with `[PQ`, get a warning in front, so nobody can fake the label.

## Measured

Two Unit C6L boards side by side, SF7/62.5 kHz:

| | Time |
|---|---|
| First text, including the handshake | about 19.5 s |
| Next texts, until confirmed | about 1.5 s (2 s for 150 characters) |
| Both sides text at once, session up | 10/10 confirmed, 2.1 s or less |
| Both sides text at once, right after both reboot | 5/5 confirmed, about 36 s |

A Unit C6L and a Heltec V4 TFT also work together: about 20 s for the first text, then about 1.5 s. Replacing only the app on a Heltec that already ran MeshCore (`firmware.bin` at `0x10000`) kept its identity, contacts and settings.

`make test` also runs two of these against each other over a simulated half-duplex radio with packet loss.

## Limits

- **Direct range only.** MeshCore repeaters don't forward custom packets, so the two radios must hear each other.
- One paired contact per radio, 150 characters per text, direct messages only (not channels).
- The phone-to-radio Bluetooth link and the USB port are outside this encryption. A gateway on USB, such as Meshpoint, sees the decrypted texts and may pass them on (MQTT, notifications). Whoever holds the radio or the phone can read the texts.
- Each packet carries 4 bytes of the sender's MeshCore public key, so listeners can tell which radio is sending.
- The identity key is stored in plain flash. MeshCore's phone backup doesn't include it.

## Files

`pq/PqChat.*` is the chat logic with no Arduino or MeshCore code in it, `pq/PqMeshCore.*` connects it, and `meshcore.patch` adds the hooks. MeshCore is MIT licensed: https://github.com/meshcore-dev/MeshCore
