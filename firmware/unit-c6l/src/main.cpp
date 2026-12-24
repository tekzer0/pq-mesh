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
 *   /press    same as pressing the button
 *   /msg TEXT set what the button sends (up to 50 characters, remembered)
 *   /loss N   for testing: ignore N percent of received packets (not remembered)
 *   anything else is sent as an encrypted message
 *
 * Or with no computer at all, once two nodes trust each other: power both from any USB
 * charger and press the button. Each press runs a brand-new post-quantum handshake, then
 * sends one encrypted message, which the other node shows on its screen with a beep.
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
#include "pqm_link.h"
#include "ui.h"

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

static pqm_link lnk; /* all protocol decisions live in src/pqm_link.c, shared with the bridge */
static uint32_t call_ms = 0, call_wait_ms = 0, call_start = 0;
static int call_tries = 0;
#define CALL_TRIES 12

static char button_text[51] = "Hello World. PQE, what?"; /* change it with /msg; fits the screen */
static bool button_msg = false; /* send button_text as soon as the session is up */
static uint32_t button_at = 0;
static uint32_t defer_at = 0;     /* button pressed while the peer was sending: call then */
static uint32_t reproof_at = 0;   /* repeat our proof once the peer has surely stopped sending */

/* A node answers every message with this one byte, so the sender knows it arrived. */
static const char ACK[] = "\x06";
static uint32_t ack_wait_at = 0; /* resend the button message if no ACK by then; 0 = not waiting */
static int ack_tries = 0;
static bool ack_due = false;
static uint32_t ack_due_at = 0;

static volatile bool rx_flag = false;

static struct {
  uint32_t tx_pkts, rx_pkts, rx_bad, msgs_in, msgs_out, bad_hs, bad_data;
} st;

static uint32_t test_loss = 0; /* percent of received packets to ignore, for testing */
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

static void prompt(void) { Serial.print(pqm_link_secure(&lnk) ? "[secure] > " : "> "); }

static void show(const char *text, const char *foot = "") { ui_show(text, strlen(text), foot); }

static void show_home(void) {
  char a[40], b[40] = "none", s[64];
  pqm_fingerprint(a, me.pk);
  if (have_peer) pqm_fingerprint(b, peer_pk);
  snprintf(s, sizeof s, "pq-mesh\nme   %.4s\npeer %.4s\n\n%s", a, b, have_peer ? "press me" : "pair first");
  show(s);
}

/* ---------------- radio TX ---------------- */
static void tx_frame(const uint8_t *frame, size_t len, void *ctx) {
  (void)ctx;
  int s = radio.transmit((uint8_t *)frame, len);
  if (s != RADIOLIB_ERR_NONE) Serial.printf("  ! radio tx error %d\n", s);
  st.tx_pkts++;
  delay(8); /* let the other side's radio turn around */
}

static void idle_led(void) { pqm_link_secure(&lnk) ? led(0, 40, 0) : led(0, 0, 40); }

/* Wrap anything that may transmit: the radio must go back to listening afterwards. */
static uint32_t tx_mark;
static void tx_begin(void) {
  tx_mark = st.tx_pkts;
  led(40, 0, 40);
}
static void tx_end(void) {
  if (st.tx_pkts != tx_mark) {
    rx_flag = false;
    radio.startReceive();
  }
  idle_led();
}

/* ---------------- replay counters (survive power loss) ---------------- */
/* NVS key names are limited to 15 characters: 'h' + the first 7 bytes of the key id. */
static void high_key(char out[16]) {
  uint8_t kid[PQM_KEYID_BYTES];
  pqm_keyid(kid, peer_pk);
  out[0] = 'h';
  for (int i = 0; i < 7; i++) snprintf(out + 1 + 2 * i, 3, "%02x", kid[i]);
}

/* Runs only for our own calls and for calls with a valid MAC, so strangers can't wear out
   the flash. Reads back, because a counter that didn't stick must stop the call. */
static int save_counters(uint64_t tx, uint64_t high, void *ctx) {
  (void)ctx;
  char k[16];
  high_key(k);
  if (prefs.getULong64("txctr", 0) != tx) prefs.putULong64("txctr", tx);
  if (prefs.getULong64(k, 0) != high) prefs.putULong64(k, high);
  if (prefs.getULong64("txctr", 0) == tx && prefs.getULong64(k, 0) == high) return 0;
  Serial.println("\n! can't save the replay counter; not sending");
  return -1;
}

static void load_peer(void) {
  char k[16];
  high_key(k);
  have_peer = pqm_link_set_peer(&lnk, peer_pk, prefs.getULong64(k, 0)) == PQM_OK;
}

/* ---------------- protocol actions ---------------- */
/* A radio can't hear while it sends, so two nodes that call at once miss each other.
   The node with the lower key id retries first and the other one leaves it room to finish. */
static void arm_retry(void) {
  bool first = memcmp(lnk.my_kid, lnk.peer_kid, PQM_KEYID_BYTES) < 0;
  call_ms = millis();
  call_wait_ms = (first ? 3500 : 8500) + esp_random() % 500;
}

/* True while someone else is in the middle of sending something long. */
static uint32_t last_rx_ms = 0;
static bool channel_busy(void) { return last_rx_ms && millis() - last_rx_ms < 400; }

static void cmd_connect(void) {
  if (!have_peer) {
    button_msg = false;
    show("No peer\n\npair with\na computer\nfirst");
    Serial.println("No peer saved. Use /hello on both nodes, then /trust.");
    return;
  }
  Serial.printf("Calling peer: sending %d bytes...\n", PQM_HS1_BYTES);
  show("post-\nquantum\nhandshake\n\ncalling...");
  call_start = millis();
  tx_begin();
  int rc = pqm_link_call(&lnk, 0);
  tx_end();
  if (rc < 0) {
    Serial.println("handshake init failed");
    button_msg = false;
    show("could not\nstart call");
    return;
  }
  call_tries = 1;
  arm_retry();
}

static void on_announce(const uint8_t *m) {
  memcpy(heard_pk, m, XWING_PK_BYTES);
  have_heard = true;
  Serial.println();
  print_fp("Heard a node announcing. Safety number:", heard_pk);
  Serial.println("Compare it with the other node's /id. If it matches, type /trust.");
}

static void send_text(const char *txt, size_t n) {
  tx_begin();
  int rc = pqm_link_send(&lnk, (const uint8_t *)txt, n);
  tx_end();
  if (rc < 0) {
    Serial.println("No secure session yet. Use /connect first (your message was not sent).");
    return;
  }
  st.msgs_out++;
}

static void on_button(void) {
  Serial.println("\n[button]");
  ack_wait_at = 0;
  if (pqm_link_calling(&lnk)) { /* already calling: just make sure the message goes out */
    button_msg = true;
    button_at = 0;
    return;
  }
  button_msg = true;
  button_at = 0;
  if (channel_busy()) { /* probably the peer calling us: use its session, or call after it */
    show("incoming\ncall...");
    defer_at = millis() + 7000;
    return;
  }
  cmd_connect();
}

/* ---------------- console ---------------- */
static void handle_line(char *s) {
  if (!strcmp(s, "/help")) {
    Serial.println("/id /hello /trust /connect /press /msg /stats /forget  - anything else is sent encrypted");
  } else if (!strcmp(s, "/id")) {
    print_fp("This node:", me.pk);
    if (have_peer) print_fp("Trusted peer:", peer_pk);
  } else if (!strcmp(s, "/hello")) {
    Serial.printf("Announcing public key (%d bytes)...\n", XWING_PK_BYTES);
    tx_begin();
    pqm_link_announce(&lnk);
    tx_end();
  } else if (!strcmp(s, "/trust")) {
    if (!have_heard) {
      Serial.println("Haven't heard a /hello yet.");
      return;
    }
    memcpy(peer_pk, heard_pk, XWING_PK_BYTES);
    load_peer();
    idle_led();
    if (!have_peer) {
      Serial.println("! that public key is not valid");
      return;
    }
    prefs.putBytes("peer", peer_pk, XWING_PK_BYTES);
    print_fp("Saved peer:", peer_pk);
    show_home();
  } else if (!strcmp(s, "/forget")) {
    prefs.remove("peer");
    have_peer = false;
    pqm_link_set_peer(&lnk, NULL, 0);
    idle_led();
    Serial.println("Peer forgotten.");
    show_home();
  } else if (!strcmp(s, "/connect")) {
    cmd_connect();
  } else if (!strncmp(s, "/msg", 4) && (s[4] == ' ' || !s[4])) {
    if (s[4] && s[5]) {
      strlcpy(button_text, s + 5, sizeof button_text);
      prefs.putString("btnmsg", button_text);
    }
    Serial.printf("Button message: %s\n", button_text);
  } else if (!strncmp(s, "/loss ", 6)) {
    test_loss = constrain(atoi(s + 6), 0, 90);
    Serial.printf("Test mode: ignoring %lu%% of received packets\n", (unsigned long)test_loss);
  } else if (!strcmp(s, "/press")) {
    on_button();
  } else if (!strcmp(s, "/stats")) {
    Serial.printf("radio tx %lu rx %lu bad %lu | msgs out %lu in %lu | rejected handshakes %lu data %lu | secure %s\n",
                  (unsigned long)st.tx_pkts, (unsigned long)st.rx_pkts, (unsigned long)st.rx_bad,
                  (unsigned long)st.msgs_out, (unsigned long)st.msgs_in, (unsigned long)st.bad_hs,
                  (unsigned long)st.bad_data, pqm_link_secure(&lnk) ? "yes" : "no");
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

static void session_up(bool caller) {
  defer_at = 0;
  if (caller) reproof_at = millis() + 1600;
  char s[60];
  snprintf(s, sizeof s, "SECURE\n\npeer\nproved its\nidentity");
  show(s);
  beep(60);
  if (button_msg) button_at = millis() + (caller ? 400 : 1000); /* don't talk over each other */
}

static void poll_radio(void) {
  if (!rx_flag) return;
  rx_flag = false;
  static uint8_t buf[256];
  size_t len = radio.getPacketLength();
  int s = (len && len <= sizeof buf) ? radio.readData(buf, len) : RADIOLIB_ERR_PACKET_TOO_LONG;
  float rssi = radio.getRSSI(), snr = radio.getSNR(); /* before the radio is reused */
  radio.startReceive();
  if (s != RADIOLIB_ERR_NONE) {
    st.rx_bad++;
    return;
  }
  if (test_loss && esp_random() % 100 < test_loss) return;
  st.rx_pkts++;
  last_rx_ms = millis();
  const uint8_t *m;
  size_t n;
  uint32_t t0 = micros();
  tx_begin();
  pqm_event ev = pqm_link_feed(&lnk, buf, len, &m, &n);
  tx_end();
  unsigned long ms = (micros() - t0) / 1000;
  switch (ev) {
    case PQM_EV_NONE: return;
    case PQM_EV_BAD_DATA: st.bad_data++; return; /* quiet: normal on a shared channel */
    case PQM_EV_ANNOUNCE: on_announce(m); break;
    case PQM_EV_CALL_ANSWERED:
      Serial.printf("\nIncoming handshake answered in %lu ms (RISC-V crypto + airtime).\n", ms);
      Serial.println("Waiting for the caller to prove its identity.");
      break;
    case PQM_EV_FILLING_IN: Serial.println("\n(resent only the lost pieces)"); break;
    case PQM_EV_CALL_REPEATED: Serial.println("\nCaller missed our answer; sent it again."); break;
    case PQM_EV_UP_CALLER:
      Serial.printf("\nPost-quantum session up. Whole handshake: %lu ms.\n", (unsigned long)(millis() - call_start));
      Serial.println("Peer proved its identity. Everything you type is now end-to-end encrypted.");
      session_up(true);
      break;
    case PQM_EV_UP_CALLEE:
      Serial.println("\nCaller proved its identity. Post-quantum session up.");
      session_up(false);
      break;
    case PQM_EV_UNKNOWN_CALLER: Serial.println("\nHandshake from an unknown key. Refused."); break;
    case PQM_EV_BAD_HANDSHAKE:
      st.bad_hs++;
      Serial.println("\n! ignored a forged or corrupted handshake");
      break;
    case PQM_EV_MESSAGE: break;
  }
  if (ev == PQM_EV_MESSAGE && n == 1 && m[0] == ACK[0]) {
    Serial.println("\n(delivered)");
    if (ack_wait_at) {
      ack_wait_at = 0;
      show("DELIVERED\n\nencrypted\nend to end");
      beep(60);
    }
  } else if ((ev == PQM_EV_MESSAGE || ev == PQM_EV_UP_CALLEE) && n) {
    ack_due = true;
    ack_due_at = millis() + 60;
    st.msgs_in++;
    Serial.printf("\npeer: %.*s   (rssi %.0f dBm, snr %.1f dB)\n", (int)n, (const char *)m, rssi, snr);
    char foot[16];
    snprintf(foot, sizeof foot, "%.0f dBm", rssi);
    ui_show((const char *)m, n, foot);
    beep(250);
  }
  prompt();
}

/* Returns when to give up waiting for the ACK, or 0 if nothing was sent. */
static uint32_t send_button_text(void) {
  uint32_t before = st.msgs_out;
  show("sending...");
  send_text(button_text, strlen(button_text));
  if (st.msgs_out == before) {
    show("NOT SENT");
    return 0;
  }
  Serial.printf("[button message sent, try %d: %s]\n", ack_tries, button_text);
  uint32_t t = millis() + 900 + esp_random() % 400;
  return t ? t : 1;
}

/* ---------------- setup / loop ---------------- */
void setup() {
  Serial.begin(115200);
  Serial.setTxTimeoutMs(20); /* on a plain charger nobody reads this: never wait for them */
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
  if (prefs.isKey("btnmsg")) prefs.getString("btnmsg", button_text, sizeof button_text);
  uint32_t t0 = micros();
  xwing_keypair_derand(me.pk, me.sk, seed);
  memset(seed, 0, sizeof seed);
  Serial.printf("X-Wing keypair ready in %lu ms.\n", (unsigned long)((micros() - t0) / 1000));
  have_peer = prefs.getBytes("peer", peer_pk, XWING_PK_BYTES) == XWING_PK_BYTES;
  pqm_link_init(&lnk, &me, tx_frame, save_counters, prefs.getULong64("txctr", 0), NULL);
  if (have_peer) load_peer();
  print_fp("This node:", me.pk);
  if (have_peer) print_fp("Trusted peer:", peer_pk);

  SPI.begin(PIN_LORA_SCK, PIN_LORA_MISO, PIN_LORA_MOSI, PIN_LORA_CS);
  pinMode(PIN_LORA_CS, OUTPUT);
  digitalWrite(PIN_LORA_CS, HIGH);
  ui_begin();
  int s = radio.begin(RF_FREQ_MHZ, RF_BW_KHZ, RF_SF, RF_CR, RF_SYNC, RF_POWER_DBM, RF_PREAMBLE, RF_TCXO_V,
                      false);
  if (s != RADIOLIB_ERR_NONE) {
    Serial.printf("Radio init FAILED (%d). Check the antenna and board.\n", s);
    led(60, 0, 0);
    show("RADIO\nFAILED");
    while (true) delay(1000);
  }
  radio.setDio2AsRfSwitch(true);
  radio.setCRC(2);
  radio.setPacketReceivedAction(on_dio1);
  radio.startReceive();
  Serial.printf("Radio up: %.3f MHz, SF%d, %.0f kHz. Type /help\n", RF_FREQ_MHZ, RF_SF, RF_BW_KHZ);
  show_home();
  prompt();
}

void loop() {
  poll_radio();
  poll_console();
  if (ui_button_pressed()) on_button();
  if (defer_at && (int32_t)(millis() - defer_at) >= 0) {
    defer_at = 0;
    if (button_msg && !button_at && !pqm_link_calling(&lnk)) cmd_connect();
  }
  if (reproof_at && (int32_t)(millis() - reproof_at) >= 0 && !channel_busy()) {
    reproof_at = 0;
    tx_begin();
    pqm_link_send(&lnk, NULL, 0); /* empty message: harmless if the first proof arrived */
    tx_end();
  }
  if (ack_due && (int32_t)(millis() - ack_due_at) >= 0) {
    ack_due = false;
    tx_begin();
    pqm_link_send(&lnk, (const uint8_t *)ACK, 1);
    tx_end();
  }
  if (ack_wait_at && (int32_t)(millis() - ack_wait_at) >= 0) {
    if (ack_tries < 4) {
      ack_tries++;
      ack_wait_at = send_button_text();
    } else {
      ack_wait_at = 0;
      Serial.println("\nNo confirmation from the peer. The message may not have arrived.");
      show("NOT\nCONFIRMED\n\ntry again");
      led(40, 0, 0);
      prompt();
    }
  }
  if (button_msg && button_at && (int32_t)(millis() - button_at) >= 0) {
    button_msg = false;
    ack_tries = 1;
    ack_wait_at = send_button_text();
    prompt();
  }
  /* Ask for lost pieces after a full timeout, or early if the answer started and then stopped. */
  bool stalled = pqm_link_answer_started(&lnk) && millis() - last_rx_ms > 700 && millis() - call_ms > 700;
  if (pqm_link_calling(&lnk) && (stalled || millis() - call_ms > call_wait_ms) && !channel_busy()) {
    if (call_tries < CALL_TRIES) {
      call_tries++;
      Serial.printf("\nAnswer incomplete, asking for what is missing (try %d/%d)...\n", call_tries, CALL_TRIES);
      tx_begin();
      pqm_link_recall(&lnk);
      tx_end();
      arm_retry();
    } else {
      pqm_link_hangup(&lnk);
      Serial.println("\nHandshake timed out. Is the peer powered and in range?");
      led(40, 0, 0);
      button_msg = false;
      show("NO ANSWER\n\nis the\nother one\non?");
    }
    prompt();
  }
  delay(1);
}
