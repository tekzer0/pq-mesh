/* Connects PqChat to MeshCore's companion firmware (ESP32 only). SPDX-License-Identifier: MIT */
#pragma once
#include <Arduino.h>

#include "PqChat.h"

class MyMesh;

class PqMeshCore : public PqHost {
public:
  PqChat* chat = nullptr; /* about 50 KB, so it goes in PSRAM on boards that have it */
  void begin(MyMesh* mesh, const uint8_t self_pub_key[32]);
  void loop();
  bool ready() const { return _ready; }
  bool isPaired(const uint8_t contact[32]) const { return _ready && chat->isPaired(contact); }

  bool findContact(const uint8_t prefix[4], uint8_t contact[32]) override;
  void showNotice(const uint8_t contact[32], const char* text) override;
  void showMessage(const uint8_t contact[32], uint32_t timestamp, const char* text) override;
  void confirm(uint32_t ack) override;
  bool saveCounters(uint64_t tx, uint64_t rx_high) override;
  bool savePeer(const uint8_t* pk, const uint8_t* contact) override;
  uint64_t loadRxHigh(const uint8_t kid[PQM_KEYID_BYTES]) override;
  uint32_t random32() override;
  void debugInfo(char* out, size_t cap) override;

private:
  void show(const uint8_t contact[32], uint32_t ts, const char* tag, const char* text);
  MyMesh* _mesh = nullptr;
  bool _ready = false;
};
