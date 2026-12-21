# pq-mesh firmware: M5Stack Unit C6L

Runs the full pq-mesh stack **on the ESP32-C6's RISC-V core**: X-Wing (ML-KEM-768 + X25519) handshakes, SHA3 key schedule and XChaCha20-Poly1305 messages. The SX1262 LoRa radio only ever carries ciphertext.

| | |
|---|---|
| Board | M5Stack Unit C6L (U202): ESP32-C6 + SX1262, 16 MB flash |
| Radio | 915.0 MHz, SF7, 250 kHz, private sync word 0x12 (doesn't collide with Meshtastic traffic) |
| Footprint | about 400 KB flash, about 65 KB RAM |
| Identity | X-Wing seed kept in NVS; the public key is re-derived at boot |

## Build and flash

```
git clone https://github.com/tekzer0/pq-mesh && cd pq-mesh
sh scripts/fetch-deps.sh          # pinned upstream crypto libraries
cd firmware/unit-c6l
pio run -t upload                 # PlatformIO: pip install platformio, or use the VS Code extension
pio device monitor                # 115200 baud serial console
```

Flash both units.

## Demo: two RISC-V radios, one post-quantum session

1. Open a console on each unit. Each one prints its **safety number** at boot.
2. On node A, type `/hello`. Node B prints A's safety number. Check that it matches A's screen, then type `/trust` on B.
3. Do the same in the other direction: `/hello` on B, then `/trust` on A.
4. On node A, type `/connect`. About 25 radio packets later, both sides report that the post-quantum session is up, with timings measured on the RISC-V core.
5. Type anything. It arrives on the other node decrypted, with RSSI and SNR.

The LED is blue when idle, amber during a handshake, green when the session is secure, red on failure. The buzzer chirps when a session comes up and when a message arrives.

Try to break it: power-cycle a node mid-handshake, add a third node with a different key, or replay captured packets. Failures are counted in `/stats`.

## Pin map

SPI SCK 20, MISO 22, MOSI 21, CS 23. DIO1 7, BUSY 19. DIO2 drives the RF switch, and the TCXO runs at 3.0 V. The radio reset, antenna switch and LNA enable sit on a PI4IOE5V6408 I²C expander at 0x43 (SDA 10, SCL 8). RGB LED on GPIO 2, buzzer on GPIO 11.
