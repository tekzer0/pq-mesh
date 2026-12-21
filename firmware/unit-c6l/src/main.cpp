/*
 * pq-mesh firmware for the M5Stack Unit C6L (ESP32-C6 RISC-V + SX1262 LoRa).
 *
 * All post-quantum crypto (X-Wing = ML-KEM-768 + X25519, SHA3, XChaCha20-Poly1305)
 * runs on the ESP32-C6's RISC-V core. The radio only ever carries ciphertext.
 *
 * Use it from a serial console at 115200 baud (pio device monitor, PuTTY, etc.):
 *   /id       show this node's safety number
 *   /hello    broadcast this node's public key
 *   /trust    save the last key heard with /hello as your peer (compare safety numbers first!)
 *   /connect  run the post-quantum handshake with your peer
 *   /stats    radio + crypto counters
 *   /forget   erase the saved peer
 *   anything else is sent as an encrypted message
 *
 * Pin map from the Unit C6L schematic (cross-checked against Meshtastic's board definition).
 * SPDX-License-Identifier: MIT
 */
#include <Arduino.h>
#include <Preferences.h>
#include <RadioLib.h>
#include <SPI.h>
#include <Wire.h>

#include "bootloader_random.h"
#include "esp_random.h"
#include "pqm.h"

SET_LOOP_TASK_STACK_SIZE(48 * 1024); /* ML-KEM-768 needs a few KB of stack per call */

/* ---------------- board ---------------- */
#define PIN_LORA_SCK 20
#define PIN_LORA_MISO 22
#define PIN_LORA_MOSI 21
#define PIN_LORA_CS 23
#define PIN_LORA_DIO1 7
#define PIN_LORA_BUSY 19
#define PIN_I2C_SDA 10
#define PIN_I2C_SCL 8
#define PIN_RGB 2
#define PIN_BUZZER 11
#define EXPANDER_ADDR 0x43 /* PI4IOE5V6408: P7 = LoRa reset, P6 = RF switch, P5 = LNA enable */

/* ---------------- radio profile (private: sync word differs from Meshtastic's) ---------------- */
static const float RF_FREQ_MHZ = 915.0;  /* US 902-928 MHz ISM band */
static const float RF_BW_KHZ = 250.0;
static const uint8_t RF_SF = 7;          /* ~ Meshtastic ShortFast speed: handshake in a few seconds */
static const uint8_t RF_CR = 5;
static const uint8_t RF_SYNC = 0x12;
static const int8_t RF_POWER_DBM = 20;
static const uint16_t RF_PREAMBLE = 16;
static const float RF_TCXO_V = 3.0;

SX1262 radio = new Module(PIN_LORA_CS, PIN_LORA_DIO1, RADIOLIB_NC, PIN_LORA_BUSY);
Preferences prefs;

/* ---------------- state ---------------- */
static pqm_identity me;
static uint8_t peer_pk[XWING_PK_BYTES];
static bool have_peer = false;
static uint8_t heard_pk[XWING_PK_BYTES];
static bool have_heard = false;

static pqm_session sess;
static bool secure = false;
static bool waiting_hs2 = false;
static uint8_t hs1[PQM_HS1_BYTES], hs2[PQM_HS2_BYTES];
static uint32_t hs1_id = 0, hs2_id = 0, last_hs1_from_peer = 0;
static uint32_t hs1_sent_ms = 0;
static int hs1_tries = 0;

static pqm_reasm reasm;
static volatile bool rx_flag = false;

static struct {
  uint32_t tx_pkts, rx_pkts, rx_bad, msgs_in, msgs_out, auth_fail;
} st;

static char line[512];
static size_t line_len = 0;

/* ---------------- platform hooks ---------------- */
extern "C" int pqm_randombytes(uint8_t *out, size_t len) {
  esp_fill_random(out, len); /* hardware TRNG, entropy source enabled in setup() */
  return 0;
}

static void IRAM_ATTR on_dio1(void) { rx_flag = true; }

static void led(uint8_t r, uint8_t g, uint8_t b) { rgbLedWrite(PIN_RGB, r, g, b); }
static void beep(int ms) { tone(PIN_BUZZER, 2400, ms); }

static void exp_write(uint8_t reg, uint8_t v) {
  Wire.beginTransmission(EXPANDER_ADDR);
  Wire.write(reg);
  Wire.write(v);
  Wire.endTransmission();
}

static void board_init(void) {
  Wire.begin(PIN_I2C_SDA, PIN_I2C_SCL);
  exp_write(0x01, 0xFF); /* soft reset expander */
  delay(10);
  exp_write(0x03, 0xE0); /* P5..P7 outputs */
  exp_write(0x07, 0x1C); /* outputs P5..P7 actively driven */
  exp_write(0x05, 0x00); /* hold radio in reset */
  delay(5);
  exp_write(0x05, 0xE0); /* release reset, RF switch + LNA on */
  delay(10);
}

/* ---------------- printing ---------------- */
static void print_fp(const char *label, const uint8_t *pk) {
  char fp[40];
  pqm_fingerprint(fp, pk);
  Serial.printf("%s %s\n", label, fp);
}

static void prompt(void) { Serial.print(secure ? "[secure] > " : "> "); }

/* ---------------- radio TX ---------------- */
static void tx_frame(const uint8_t *frame, size_t len, void *ctx) {
  (void)ctx;
  int s = radio.transmit((uint8_t *)frame, len);
  if (s != RADIOLIB_ERR_NONE) Serial.printf("  ! radio tx error %d\n", s);
  st.tx_pkts++;
  delay(8); /* let the other side's radio turn around */
}

static void send_msg(uint8_t type, uint32_t id, const uint8_t *msg, size_t len) {
  led(40, 0, 40);
  pqm_fragment(type, id, msg, len, tx_frame, NULL);
  rx_flag = false;
  radio.startReceive();
  led(secure ? 0 : 0, secure ? 40 : 0, secure ? 0 : 40);
}

/* ---------------- protocol actions ---------------- */
static void cmd_connect(void) {
  if (!have_peer) {
    Serial.println("No peer saved. Use /hello on both nodes, then /trust.");
    return;
  }
  uint32_t t0 = micros();
  if (pqm_initiate(&sess, &me, peer_pk, hs1) != PQM_OK) {
    Serial.println("handshake init failed");
    return;
  }
  Serial.printf("HS1 built on RISC-V in %lu ms (X-Wing keygen + encaps). Sending %d bytes...\n",
                (unsigned long)((micros() - t0) / 1000), PQM_HS1_BYTES);
  secure = false;
  waiting_hs2 = true;
  hs1_id = esp_random();
  hs1_tries = 1;
  hs1_sent_ms = millis();
  led(40, 30, 0);
  send_msg(PQM_T_HS1, hs1_id, hs1, sizeof hs1);
}

static void on_hs1(const uint8_t *m, size_t len, uint32_t id) {
  if (len != PQM_HS1_BYTES) return;
  if (!have_peer) {
    Serial.println("\nIncoming handshake, but no peer is trusted yet. Ignored.");
    return;
  }
  uint8_t kid[PQM_KEYID_BYTES];
  pqm_keyid(kid, peer_pk);
  if (memcmp(kid, pqm_hs1_keyid(m), PQM_KEYID_BYTES) != 0) {
    Serial.println("\nHandshake from an unknown key. Refused.");
    return;
  }
  if (id == last_hs1_from_peer && hs2_id) { /* they missed our answer: resend it */
    send_msg(PQM_T_HS2, hs2_id, hs2, sizeof hs2);
    return;
  }
  uint32_t t0 = micros();
  if (pqm_respond(&sess, &me, peer_pk, m, hs2) != PQM_OK) return;
  Serial.printf("\nHandshake request from peer. HS2 built on RISC-V in %lu ms (decaps + 2x encaps).\n",
                (unsigned long)((micros() - t0) / 1000));
  last_hs1_from_peer = id;
  hs2_id = esp_random();
  secure = true; /* caller is proven by its first valid message */
  waiting_hs2 = false;
  send_msg(PQM_T_HS2, hs2_id, hs2, sizeof hs2);
  Serial.println("Session keys ready. Waiting for the caller's first message to prove identity.");
  led(0, 40, 0);
  beep(60);
}

static void on_hs2(const uint8_t *m, size_t len) {
  if (!waiting_hs2 || len != PQM_HS2_BYTES) return;
  uint32_t t0 = micros();
  int r = pqm_finish(&sess, m);
  waiting_hs2 = false;
  if (r != PQM_OK) {
    st.auth_fail++;
    Serial.println("\n!!! Handshake answer FAILED verification: wrong peer or man-in-the-middle. Aborted.");
    led(60, 0, 0);
    return;
  }
  secure = true;
  Serial.printf("\nPost-quantum session up %lu ms after calling (finish step: %lu ms of RISC-V compute).\n",
                (unsigned long)(millis() - hs1_sent_ms), (unsigned long)((micros() - t0) / 1000));
  Serial.println("Peer proved its identity. Everything you type is now end-to-end encrypted.");
  led(0, 40, 0);
  beep(60);
}

static void on_data(const uint8_t *m, size_t len) {
  static uint8_t pt[PQM_MAX_MSG];
  size_t pl;
  if (!secure) return;
  int r = pqm_open(&sess, m, len, pt, &pl);
  if (r == PQM_ERR_REPLAY) return; /* mesh duplicate, silently drop */
  if (r != PQM_OK) {
    st.auth_fail++;
    Serial.println("\n! rejected a message that failed authentication");
    return;
  }
  st.msgs_in++;
  Serial.printf("\npeer: %.*s   (rssi %.0f dBm, snr %.1f dB)\n", (int)pl, (const char *)pt,
                radio.getRSSI(), radio.getSNR());
  beep(30);
}

static void on_announce(const uint8_t *m, size_t len) {
  if (len != XWING_PK_BYTES) return;
  memcpy(heard_pk, m, XWING_PK_BYTES);
  have_heard = true;
  Serial.println();
  print_fp("Heard a node announcing. Safety number:", heard_pk);
  Serial.println("Compare it with the other node's /id. If it matches, type /trust.");
}

static void send_text(const char *txt, size_t n) {
  static uint8_t ct[PQM_MAX_MSG];
  size_t cl;
  if (!secure) {
    Serial.println("No secure session. Use /connect first (nothing was sent).");
    return;
  }
  if (n + PQM_DATA_OVERHEAD > PQM_MAX_MSG) n = PQM_MAX_MSG - PQM_DATA_OVERHEAD;
  if (pqm_seal(&sess, (const uint8_t *)txt, n, ct, &cl) != PQM_OK) return;
  st.msgs_out++;
  send_msg(PQM_T_DATA, esp_random(), ct, cl);
}

/* ---------------- console ---------------- */
static void handle_line(char *s) {
  if (!strcmp(s, "/help")) {
    Serial.println("/id /hello /trust /connect /stats /forget  - anything else is sent encrypted");
  } else if (!strcmp(s, "/id")) {
    print_fp("This node:", me.pk);
    if (have_peer) print_fp("Trusted peer:", peer_pk);
  } else if (!strcmp(s, "/hello")) {
    Serial.printf("Announcing public key (%d bytes)...\n", XWING_PK_BYTES);
    send_msg(PQM_T_ANNOUNCE, esp_random(), me.pk, XWING_PK_BYTES);
  } else if (!strcmp(s, "/trust")) {
    if (!have_heard) {
      Serial.println("Haven't heard a /hello yet.");
      return;
    }
    memcpy(peer_pk, heard_pk, XWING_PK_BYTES);
    have_peer = true;
    prefs.putBytes("peer", peer_pk, XWING_PK_BYTES);
    print_fp("Saved peer:", peer_pk);
  } else if (!strcmp(s, "/forget")) {
    prefs.remove("peer");
    have_peer = secure = false;
    Serial.println("Peer forgotten.");
  } else if (!strcmp(s, "/connect")) {
    cmd_connect();
  } else if (!strcmp(s, "/stats")) {
    Serial.printf("radio tx %lu rx %lu bad %lu | msgs out %lu in %lu | auth failures %lu | secure %s\n",
                  (unsigned long)st.tx_pkts, (unsigned long)st.rx_pkts, (unsigned long)st.rx_bad,
                  (unsigned long)st.msgs_out, (unsigned long)st.msgs_in, (unsigned long)st.auth_fail,
                  secure ? "yes" : "no");
  } else if (s[0] == '/') {
    Serial.println("Unknown command. /help");
  } else if (s[0]) {
    send_text(s, strlen(s));
  }
}

static void poll_console(void) {
  while (Serial.available()) {
    char c = (char)Serial.read();
    if (c == '\r' || c == '\n') {
      if (!line_len) continue;
      Serial.println();
      line[line_len] = 0;
      handle_line(line);
      line_len = 0;
      prompt();
    } else if ((c == 8 || c == 127) && line_len) {
      line_len--;
      Serial.print("\b \b");
    } else if (c >= 32 && line_len < sizeof line - 1) {
      line[line_len++] = c;
      Serial.print(c);
    }
  }
}

static void poll_radio(void) {
  if (!rx_flag) return;
  rx_flag = false;
  static uint8_t buf[256];
  size_t len = radio.getPacketLength();
  int s = (len && len <= sizeof buf) ? radio.readData(buf, len) : RADIOLIB_ERR_PACKET_TOO_LONG;
  radio.startReceive();
  if (s != RADIOLIB_ERR_NONE) {
    st.rx_bad++;
    return;
  }
  st.rx_pkts++;
  uint8_t type;
  uint32_t id;
  const uint8_t *m;
  size_t ml;
  if (pqm_reasm_feed(&reasm, buf, len, &type, &id, &m, &ml) != 1) return;
  switch (type) {
    case PQM_T_ANNOUNCE: on_announce(m, ml); break;
    case PQM_T_HS1: on_hs1(m, ml, id); break;
    case PQM_T_HS2: on_hs2(m, ml); break;
    case PQM_T_DATA: on_data(m, ml); break;
  }
  prompt();
}

/* ---------------- setup / loop ---------------- */
void setup() {
  Serial.begin(115200);
  delay(1500);
  bootloader_random_enable(); /* feed the TRNG from SAR-ADC noise; no Wi-Fi is used */
  led(0, 0, 40);
  board_init();

  Serial.println("\n=== pq-mesh on ESP32-C6 (RISC-V) ===");
  prefs.begin("pqm", false);
  uint8_t seed[32];
  if (prefs.getBytes("seed", seed, 32) != 32) {
    esp_fill_random(seed, 32);
    prefs.putBytes("seed", seed, 32);
    Serial.println("Generated a new post-quantum identity.");
  }
  uint32_t t0 = micros();
  xwing_keypair_derand(me.pk, me.sk, seed);
  memset(seed, 0, sizeof seed);
  Serial.printf("X-Wing keypair ready in %lu ms.\n", (unsigned long)((micros() - t0) / 1000));
  have_peer = prefs.getBytes("peer", peer_pk, XWING_PK_BYTES) == XWING_PK_BYTES;
  print_fp("This node:", me.pk);
  if (have_peer) print_fp("Trusted peer:", peer_pk);

  SPI.begin(PIN_LORA_SCK, PIN_LORA_MISO, PIN_LORA_MOSI, PIN_LORA_CS);
  int s = radio.begin(RF_FREQ_MHZ, RF_BW_KHZ, RF_SF, RF_CR, RF_SYNC, RF_POWER_DBM, RF_PREAMBLE, RF_TCXO_V,
                      false);
  if (s != RADIOLIB_ERR_NONE) {
    Serial.printf("Radio init FAILED (%d). Check the antenna and board.\n", s);
    led(60, 0, 0);
    while (true) delay(1000);
  }
  radio.setDio2AsRfSwitch(true);
  radio.setCRC(2);
  radio.setPacketReceivedAction(on_dio1);
  radio.startReceive();
  Serial.printf("Radio up: %.3f MHz, SF%d, %.0f kHz. Type /help\n", RF_FREQ_MHZ, RF_SF, RF_BW_KHZ);
  prompt();
}

void loop() {
  poll_radio();
  poll_console();
  if (waiting_hs2 && millis() - hs1_sent_ms > 10000) {
    if (hs1_tries < 3) {
      hs1_tries++;
      hs1_sent_ms = millis();
      Serial.printf("\nNo answer yet, resending handshake (try %d/3)...\n", hs1_tries);
      send_msg(PQM_T_HS1, hs1_id, hs1, sizeof hs1);
    } else {
      waiting_hs2 = false;
      Serial.println("\nHandshake timed out. Is the peer powered and in range?");
      led(40, 0, 0);
    }
    prompt();
  }
  delay(1);
}
