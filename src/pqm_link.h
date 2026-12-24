/*
 * pq-mesh link: everything between "a radio frame arrived" and "show this message",
 * shared by the ESP32 firmware and the Meshtastic bridge.
 *
 * Rules it enforces:
 *  - Nothing unauthenticated can touch a working session. An incoming handshake is
 *    "staged" and only replaces the live session once the caller proves itself by
 *    sending one valid message (the initiator sends an empty one automatically).
 *  - Both handshake messages carry a MAC only the two contacts can make. Anything else is
 *    dropped before any KEM work and gets no answer.
 *  - Every call carries a counter that only goes up. Recorded calls are ignored, even
 *    after a reboot, because both counters are saved before they are used.
 *  - The same HS1 always gets the same HS2, at most PQM_MAX_RESEND more times.
 *  - Lost pieces are resent on their own. The caller asks (SYNC) and the callee either
 *    resends what the caller lacks or says what it lacks (NEED). Both requests carry a
 *    MAC and a number that only goes up, so strangers and recordings get no answer.
 *  - A junk HS2 is ignored; the caller keeps waiting for the real one.
 *  - If both sides call at once, the lower key id wins and the other side answers.
 *  - Handshake msg_ids are a hash of the message, so a poisoned reassembly is thrown
 *    away and the next retry starts clean.
 *
 * NOT solved here:
 *  - More than 3 junk frames per real one at the very start of a handshake can crowd it out.
 *  - An attacker with a quantum computer could forge the MACs and make us answer calls.
 *    That wastes airtime; it does not open a session.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef PQM_LINK_H
#define PQM_LINK_H

#include "pqm.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PQM_MAX_RESEND 4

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
  PQM_EV_FILLING_IN,     /* sent only the pieces the peer said it was missing */
} pqm_event;

/* Store both counters so they survive power loss, before returning. Nonzero = failed, and
   the call is not made or answered. tx_ctr belongs to our identity, rx_high to this contact. */
typedef int (*pqm_save_fn)(uint64_t tx_ctr, uint64_t rx_high, void *ctx);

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
  int has_staged;
  int resent; /* HS2 frames sent again for this call; limited by PQM_MAX_RESEND */
  uint8_t my_seq;          /* requests made during our current call */
  uint8_t need_seen;       /* last of them answered with NEED */
  uint64_t sync_ctr;       /* newest request heard: call counter and number */
  uint8_t sync_seq;
  uint8_t staged_h1[32];
  uint32_t staged_id;
  pqm_session staged; /* answered, but the caller has not proven itself yet */
  uint8_t hs2[PQM_HS2_BYTES];
  pqm_gate gate;
  uint64_t tx_ctr, rx_high;
  pqm_reasm hs, data;
  uint8_t pt[PQM_MAX_MSG];
  pqm_emit_fn emit;
  pqm_save_fn save;
  void *ctx;
} pqm_link;

void pqm_link_init(pqm_link *l, const pqm_identity *me, pqm_emit_fn emit,
                   pqm_save_fn save, uint64_t tx_ctr, void *ctx);
/* NULL forgets the peer. Ends all sessions. rx_high: the value last saved for this contact,
   or 0 for a new one. */
int pqm_link_set_peer(pqm_link *l, const uint8_t *peer_pk, uint64_t rx_high);
int pqm_link_secure(const pqm_link *l);
int pqm_link_calling(const pqm_link *l);

int pqm_link_announce(pqm_link *l);
/* Start a handshake; a live session keeps working meanwhile. If you have a clock, pass Unix
   seconds as min_ctr: it recovers from a restored backup. Otherwise pass 0. */
int pqm_link_call(pqm_link *l, uint64_t min_ctr);
int pqm_link_recall(pqm_link *l); /* answer missing or incomplete: ask for just what was lost */
int pqm_link_answer_started(const pqm_link *l); /* some, but not all, of HS2 has arrived */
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
