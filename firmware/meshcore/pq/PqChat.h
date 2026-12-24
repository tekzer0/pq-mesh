/*
 * PqChat: post-quantum chat with one MeshCore contact, on top of src/pqm_link.
 *
 * No Arduino or MeshCore code in here, so tests/test_pqchat.cpp can run two of these over a
 * simulated lossy radio on a PC. The MeshCore side is in meshcore.patch and PqMeshCore.cpp.
 *
 * Rule: once a contact is paired, texts to that contact are sent post-quantum encrypted or
 * not at all. There is no fallback to MeshCore's own encryption.
 *
 * On the air: one MeshCore RAW_CUSTOM packet, zero hop = pq-mesh frame | sender[4] | salt.
 * sender is the start of the sender's MeshCore public key. It is unauthenticated and only
 * picks which chat a public key is shown in. The salt keeps MeshCore's duplicate filter
 * from eating resent frames.
 * SPDX-License-Identifier: MIT
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "pqm_link.h"

#define PQ_TRAILER 5
#define PQ_MAX_TEXT 150 /* leaves room for the "[PQ] " tag in the companion protocol */

class PqHost {
public:
  virtual ~PqHost() {}
  virtual bool findContact(const uint8_t prefix[4], uint8_t contact[32]) = 0;
  virtual void showNotice(const uint8_t contact[32], const char* text) = 0;  /* local, never sent */
  virtual void showMessage(const uint8_t contact[32], uint32_t timestamp, const char* text) = 0;
  virtual void confirm(uint32_t ack) = 0; /* tell the app this text was delivered */
  virtual bool saveCounters(uint64_t tx, uint64_t rx_high) = 0;
  virtual bool savePeer(const uint8_t* pk, const uint8_t* contact) = 0; /* NULL, NULL = forget */
  virtual uint64_t loadRxHigh(const uint8_t kid[PQM_KEYID_BYTES]) = 0;
  virtual uint32_t random32() = 0;
  virtual void debugInfo(char* out, size_t cap) { if (cap) out[0] = 0; }
};

class PqChat {
public:
  enum Result { NOT_MINE, ACCEPTED, REFUSED };

  bool begin(PqHost* host, const uint8_t seed[32], const uint8_t self_prefix[4], uint64_t tx_ctr,
             const uint8_t* peer_pk, const uint8_t* contact);
  /* Every text the user sends goes through here first. */
  Result onUserText(const uint8_t contact[32], uint32_t timestamp, const char* text, uint32_t* ack,
                    uint32_t* timeout_ms);
  void onRadio(const uint8_t* payload, size_t len);
  /* Call often. air_ms: airtime of one full frame. radio_idle: nothing of ours left to send. */
  void tick(uint32_t now, uint32_t air_ms, bool radio_idle);
  /* Next packet payload to transmit, or 0. out must hold PQM_MTU + PQ_TRAILER bytes. */
  size_t nextPacket(uint8_t* out);
  bool isPaired(const uint8_t contact[32]) const;
  bool secure() const { return pqm_link_secure(&_l); }

private:
  struct Out { bool used, renewed, wait_up; uint8_t tries; uint32_t id, ts, sent; char text[PQ_MAX_TEXT + 1]; };
  static const int MSGS = 4, QUEUE = 40, SEEN = 8, MAX_CALLS = 12;

  static void emitCb(const uint8_t* f, size_t n, void* ctx);
  static int saveCb(uint64_t tx, uint64_t high, void* ctx);
  void command(const uint8_t contact[32], const char* c);
  void notice(const char* text) { _h->showNotice(_contact, text); }
  void startCall();
  void onPlain(const uint8_t* m, size_t n);
  void sessionUp();
  void later(uint32_t ack);
  void drop(int i);
  void failAll(const char* why);
  uint32_t textId(uint32_t ts, const char* text) const;
  bool past(uint32_t since, uint32_t ms) const { return (uint32_t)(_now - since) > ms; }

  PqHost* _h;
  pqm_identity _me;
  pqm_link _l;
  uint8_t _self[4];
  uint8_t _salt;
  bool _paired;
  uint8_t _contact[32];
  bool _heard;
  uint8_t _heard_pk[XWING_PK_BYTES], _heard_from[32];
  uint32_t _now, _air, _quiet, _jitter, _staged_at;
  int _calls;
  bool _want_call, _reproof, _overflow;
  Out _out[MSGS];
  uint32_t _seen[SEEN]; int _seen_i;
  uint32_t _acks[MSGS]; int _n_acks;
  uint32_t _confirm[MSGS]; int _n_confirm;
  uint32_t _loss;
  uint32_t _done[SEEN]; int _done_i;
  int _q_head, _q_len;
  uint8_t _q_size[QUEUE];
  uint8_t _q[QUEUE][PQM_MTU];
};
