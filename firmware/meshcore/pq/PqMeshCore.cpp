/* SPDX-License-Identifier: MIT */
#include "PqMeshCore.h"

#include <Preferences.h>
#include <new>

#include "../MyMesh.h"
#include "bootloader_random.h"
#include "esp_random.h"

SET_LOOP_TASK_STACK_SIZE(PQ_LOOP_STACK); /* ML-KEM-768 needs far more than the default 8 KB */

static Preferences nvs;

/* The hardware RNG is only a true RNG while a radio (Bluetooth or Wi-Fi) runs. Without one,
   borrow the ADC as the noise source for the moment we need it. */
static bool rf_on = false;
static void hw_random(void* out, size_t len) {
  if (!rf_on) bootloader_random_enable();
  esp_fill_random(out, len);
  if (!rf_on) bootloader_random_disable();
}
extern "C" int pqm_randombytes(uint8_t* out, size_t len) {
  hw_random(out, len);
  return 0;
}

uint32_t PqMeshCore::random32() { return esp_random(); } /* only used for timing */

static void highKey(char out[16], const uint8_t kid[PQM_KEYID_BYTES]) {
  out[0] = 'h'; /* NVS names are limited to 15 characters */
  for (int i = 0; i < 7; i++) snprintf(out + 1 + 2 * i, 3, "%02x", kid[i]);
}
static char peer_high[16];

void PqMeshCore::begin(MyMesh* mesh, const uint8_t self[32]) {
  _mesh = mesh;
  uint8_t seed[32], contact[32];
  static uint8_t pk[XWING_PK_BYTES];
  void* mem = psramFound() ? ps_malloc(sizeof(PqChat)) : nullptr;
  if (!mem) mem = malloc(sizeof(PqChat));
  if (!mem) return;
  chat = new (mem) PqChat;
  if (!nvs.begin("pqmc", false)) return; /* no storage: stay plain MeshCore, pair nobody */
  if (nvs.getBytes("seed", seed, 32) != 32) {
    hw_random(seed, 32);
    if (nvs.putBytes("seed", seed, 32) != 32) return;
  }
  bool paired = nvs.getBytes("peer", pk, sizeof pk) == sizeof pk && nvs.getBytes("contact", contact, 32) == 32;
  _ready = chat->begin(this, seed, self, nvs.getULong64("txctr", 0), paired ? pk : nullptr, paired ? contact : nullptr);
  memset(seed, 0, sizeof seed);
}

void PqMeshCore::loop() {
  if (!_ready) return;
#if defined(BLE_PIN_CODE)
  rf_on = true; /* setup() has started Bluetooth by the time loop() runs */
#endif
  bool idle = _mesh->pqRadioIdle();
  chat->tick(millis(), _mesh->pqFrameAirtime(), idle);
  if (idle) {
    uint8_t p[PQM_MTU + PQ_TRAILER];
    size_t n = chat->nextPacket(p);
    if (n) _mesh->pqSend(p, n);
  }
}

bool PqMeshCore::findContact(const uint8_t prefix[4], uint8_t contact[32]) {
  ContactInfo* c = _mesh->lookupContactByPubKey(prefix, 4);
  if (!c) return false;
  memcpy(contact, c->id.pub_key, 32);
  return true;
}

/* Long texts become several, because the companion protocol cuts anything over 160 bytes. */
void PqMeshCore::show(const uint8_t contact[32], uint32_t ts, const char* tag, const char* text) {
  char line[161];
  size_t t = strlen(tag), len = strlen(text), at = 0;
  do {
    size_t n = len - at, room = sizeof line - 1 - t;
    if (n > room) {
      n = room;
      while (n > room / 2 && text[at + n] != ' ') n--; /* break at a space */
      if (text[at + n] != ' ') {
        n = room;
        while (n && ((uint8_t)text[at + n] & 0xC0) == 0x80) n--; /* not inside a UTF-8 character */
      }
    }
    memcpy(line, tag, t);
    memcpy(line + t, text + at, n);
    line[t + n] = 0;
    _mesh->pqShow(contact, ts, line);
    at += n;
    while (text[at] == ' ') at++;
  } while (at < len);
}
void PqMeshCore::showNotice(const uint8_t contact[32], const char* text) { show(contact, 0, "[PQ info] ", text); }
void PqMeshCore::showMessage(const uint8_t contact[32], uint32_t ts, const char* text) { show(contact, ts, "[PQ] ", text); }
void PqMeshCore::confirm(uint32_t ack) { _mesh->pqConfirm(ack); }

/* Read back after writing: a counter that didn't stick must stop the call. */
bool PqMeshCore::saveCounters(uint64_t tx, uint64_t high) {
  if (nvs.getULong64("txctr", 0) != tx) nvs.putULong64("txctr", tx);
  if (nvs.getULong64(peer_high, 0) != high) nvs.putULong64(peer_high, high);
  return nvs.getULong64("txctr", 0) == tx && nvs.getULong64(peer_high, 0) == high;
}
uint64_t PqMeshCore::loadRxHigh(const uint8_t kid[PQM_KEYID_BYTES]) {
  highKey(peer_high, kid);
  return nvs.getULong64(peer_high, 0);
}
bool PqMeshCore::savePeer(const uint8_t* pk, const uint8_t* contact) {
  if (!pk) {
    nvs.remove("peer");
    return !nvs.isKey("peer");
  }
  return nvs.putBytes("contact", contact, 32) == 32 && nvs.putBytes("peer", pk, XWING_PK_BYTES) == XWING_PK_BYTES;
}

void PqMeshCore::debugInfo(char* out, size_t cap) {
  snprintf(out, cap, "Free memory %u KB (lowest %u), stack spare %u KB", (unsigned)(ESP.getFreeHeap() / 1024),
           (unsigned)(ESP.getMinFreeHeap() / 1024), (unsigned)(uxTaskGetStackHighWaterMark(NULL) / 1024));
}
