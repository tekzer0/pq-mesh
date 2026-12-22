/*
 * pq-mesh link: everything between "a radio frame arrived" and "show this message",
 * shared by the ESP32 firmware and the Meshtastic bridge.
 *
 * Rules it enforces:
 *  - Nothing unauthenticated can touch a working session. An incoming handshake is
 *    "staged" and only replaces the live session once the caller proves itself by
 *    sending one valid message (the initiator sends an empty one automatically).
 *  - The same HS1 always gets the same HS2, however often it is repeated.
 *  - A junk HS2 is ignored; the caller keeps waiting for the real one.
 *  - If both sides call at once, the lower key id wins and the other side answers.
 *  - Handshake msg_ids are a hash of the message, so a poisoned reassembly is thrown
 *    away and the next retry starts clean.
 *
 * NOT solved here:
 *  - A forged HS1 that names a known contact still makes us answer (12 frames).
 *  - More than 3 junk frames per real one at the very start of a handshake can crowd it out.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef PQM_LINK_H
#define PQM_LINK_H

#include "pqm.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PQM_STAGED 3
#define PQM_SEEN_HS1 8

typedef enum {
  PQM_EV_NONE = 0,
  PQM_EV_ANNOUNCE,       /* out = public key heard on the air (unverified!) */
  PQM_EV_CALL_ANSWERED,  /* sent HS2; caller not proven yet */
  PQM_EV_CALL_REPEATED,  /* peer repeated its HS1; sent the same HS2 again */
  PQM_EV_UP_CALLER,      /* our call was answered by the real peer: session up */
  PQM_EV_UP_CALLEE,      /* the caller proved itself: session up */
  PQM_EV_MESSAGE,        /* out = decrypted text */
  PQM_EV_UNKNOWN_CALLER, /* handshake from a key we don't trust */
  PQM_EV_BAD_HANDSHAKE,  /* forged or corrupted handshake ignored */
  PQM_EV_BAD_DATA,       /* data frame that matches no session ignored */
} pqm_event;

typedef struct {
  int used;
  uint32_t age;
  uint8_t h1[32];
  pqm_session s;
  uint8_t hs2[PQM_HS2_BYTES];
} pqm_staged;

typedef struct {
  const pqm_identity *me;
  int have_peer;
  uint8_t peer_pk[XWING_PK_BYTES];
  uint8_t my_kid[PQM_KEYID_BYTES], peer_kid[PQM_KEYID_BYTES];
  int has_live, has_prev, calling;
  int prev_left; /* messages on the new session before the old one is erased */
  pqm_session live, prev, call;
  uint8_t hs1[PQM_HS1_BYTES];
  uint8_t done_hs2[32]; /* hash of the HS2 that completed our last call */
  int has_done;
  pqm_staged staged[PQM_STAGED];
  uint8_t used_h1[PQM_SEEN_HS1][32]; /* calls that already became sessions */
  int used_n;
  uint32_t clock;
  pqm_reasm hs, data;
  uint8_t pt[PQM_MAX_MSG];
  pqm_emit_fn emit;
  void *ctx;
} pqm_link;

void pqm_link_init(pqm_link *l, const pqm_identity *me, pqm_emit_fn emit, void *ctx);
void pqm_link_set_peer(pqm_link *l, const uint8_t *peer_pk); /* NULL forgets; ends sessions */
int pqm_link_secure(const pqm_link *l);
int pqm_link_calling(const pqm_link *l);

int pqm_link_announce(pqm_link *l);
int pqm_link_call(pqm_link *l);   /* start a handshake; a live session keeps working meanwhile */
int pqm_link_recall(pqm_link *l); /* no answer yet: send the same HS1 again */
void pqm_link_hangup(pqm_link *l); /* stop waiting for an answer */
/* PQM_ERR_STATE: no session. If a caller is still unproven, HS2 is sent again as a nudge. */
int pqm_link_send(pqm_link *l, const uint8_t *pt, size_t len);

/* Feed every received frame. *out stays valid until the next call. */
pqm_event pqm_link_feed(pqm_link *l, const uint8_t *frame, size_t len, const uint8_t **out,
                        size_t *out_len);

#ifdef __cplusplus
}
#endif
#endif
