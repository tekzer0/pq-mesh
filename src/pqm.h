/*
 * pq-mesh: post-quantum authenticated sessions + fragmentation for LoRa mesh links.
 *
 * Handshake (two messages, mutual authentication, forward secrecy), built only
 * from the X-Wing KEM, SHA3/SHAKE256 and XChaCha20-Poly1305:
 *
 *   A (initiator)                                      B (responder)
 *   knows pk_B                                          knows pk_A (contact list)
 *   (pk_e, sk_e) <- X-Wing keygen (fresh, ephemeral)
 *   (ct1, ss1)  <- Encaps(pk_B)
 *   HS1 = keyid(pk_A) || ctr || pk_e || ct1 || mac1 -->  check mac1, then ctr is new
 *                                                       ss1 <- Decaps(ct1, sk_B)
 *                                                       (ct2, ss2) <- Encaps(pk_e)
 *                                                       (ct3, ss3) <- Encaps(pk_A)
 *   check mac2                         <-------------   HS2 = ct2 || ct3 || confirm || mac2
 *   ss2 <- Decaps(ct2, sk_e); ss3 <- Decaps(ct3, sk_A); delete sk_e
 *
 *   gate: g1 || g2 || g3 || g4 = SHAKE256("pqm-v2-gate" || X25519(sk_A, pk_B) || pk_A || pk_B)
 *         mac1 = BLAKE2b-128(g1, HS1 without mac1)
 *         mac2 = BLAKE2b-128(g2, SHA3-256(HS1) || HS2 without mac2)
 *         g3 and g4 authenticate requests for missing pieces (see pqm_link.c)
 *   th   = SHA3-256("pqm-v2-th" || pk_A || pk_B || SHA3-256(HS1) || ct2 || ct3)
 *   keys = SHAKE256("pqm-v2-keys" || ss1 || ss2 || ss3 || th) -> k_a2b || k_b2a
 *   (the same SHAKE256 stream continues with f_a2b || f_b2a, the frame-tag keys)
 *   confirm = Poly1305 tag of XChaCha20-Poly1305(k_b2a, nonce=MAX, ad=th, "")
 *
 * The gate only stops strangers from wasting our airtime and CPU. It is classical
 * (X25519), and nothing secret depends on it: whoever breaks it is back to facing
 * the full post-quantum handshake.
 *
 * ss1 proves B, ss3 proves A, ss2 (ephemeral) gives forward secrecy.
 * This is the KEM-only "KK" pattern used by post-quantum Noise / KEMTLS designs.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef PQM_H
#define PQM_H

#include <stddef.h>
#include <stdint.h>

#include "xwing.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PQM_VERSION 2 /* v2: keyed tag on every data frame */
#define PQM_KEYID_BYTES 8
#define PQM_MAC_BYTES 16
#define PQM_HS1_BYTES (PQM_KEYID_BYTES + 8 + XWING_PK_BYTES + XWING_CT_BYTES + PQM_MAC_BYTES) /* 2368 */
#define PQM_HS2_BYTES (2 * XWING_CT_BYTES + 16 + PQM_MAC_BYTES) /* 2272 */
#define PQM_DATA_OVERHEAD (8 + 16) /* counter + tag */

/* ---- radio framing ---- */
#ifndef PQM_MTU              /* both ends must be built with the same value */
#define PQM_MTU 200          /* bytes per radio packet we allow ourselves (Meshtastic max ~233) */
#endif
#define PQM_FRAME_HDR 8      /* 'Q' | type | msg_id[4] | idx | count */
#define PQM_CHUNK (PQM_MTU - PQM_FRAME_HDR)
#define PQM_FTAG 4           /* data frames carry a keyed tag after the header */
#define PQM_DCHUNK (PQM_CHUNK - PQM_FTAG)
#define PQM_MAX_DATA (PQM_MAX_FRAGS * PQM_DCHUNK - PQM_DATA_OVERHEAD) /* longest plaintext */
#define PQM_MAX_FRAGS 32
#define PQM_MAX_MSG (PQM_MAX_FRAGS * PQM_CHUNK)
#ifndef PQM_REASM_SLOTS
#define PQM_REASM_SLOTS 4
#endif

enum {
  PQM_T_HS1 = 1, PQM_T_HS2 = 2, PQM_T_DATA = 3, PQM_T_ANNOUNCE = 4, /* public key broadcast */
  PQM_T_SYNC = 5, /* caller: "where are we? I am missing these pieces of HS2" */
  PQM_T_NEED = 6  /* callee: "I am missing these pieces of HS1" */
};

enum {
  PQM_OK = 0,
  PQM_ERR_ARG = -1,
  PQM_ERR_STATE = -2,
  PQM_ERR_AUTH = -3,   /* tag check failed: tampering, wrong peer or MITM */
  PQM_ERR_REPLAY = -4,
  PQM_ERR_RNG = -5,
  PQM_ERR_UNKNOWN_PEER = -6,
};

typedef struct {
  uint8_t pk[XWING_PK_BYTES];
  uint8_t sk[XWING_SK_BYTES];
} pqm_identity;

typedef struct {
  int role; /* 0 = initiator, 1 = responder */
  int state;
  const pqm_identity *me;
  uint8_t peer_pk[XWING_PK_BYTES];
  uint8_t eph_sk[XWING_SK_BYTES];
  uint8_t h1[32]; /* SHA3-256(HS1), kept by initiator until HS2 */
  uint8_t ss1[32];
  uint8_t k_send[32], k_recv[32];
  uint8_t f_send[32], f_recv[32]; /* keys for the per-frame tags */
  uint8_t sid[4];
  uint64_t send_ctr;
  uint64_t recv_top;    /* highest counter seen + 1 (0 = none yet) */
  uint64_t recv_window; /* bit i set => (recv_top-1-i) already seen */
} pqm_session;

int pqm_identity_new(pqm_identity *id);
void pqm_keyid(uint8_t out[PQM_KEYID_BYTES], const uint8_t pk[XWING_PK_BYTES]);
/* Human-checkable safety number, e.g. "3F2A-91C0-...". out must hold 40 bytes. */
void pqm_fingerprint(char out[40], const uint8_t pk[XWING_PK_BYTES]);

/* Per-contact keys for the handshake MACs. Compute once per contact (it is slow). */
typedef struct {
  uint8_t hs1_out[32], hs2_in[32], sync_out[32], need_in[32]; /* calls we make */
  uint8_t hs1_in[32], hs2_out[32], sync_in[32], need_out[32]; /* calls we receive */
} pqm_gate;
int pqm_gate_init(pqm_gate *g, const pqm_identity *me, const uint8_t peer_pk[XWING_PK_BYTES]);

/* ctr must be higher than in any earlier call by this identity, across reboots. */
int pqm_initiate(pqm_session *s, const pqm_identity *me, const uint8_t peer_pk[XWING_PK_BYTES],
                 const pqm_gate *g, uint64_t ctr, uint8_t hs1[PQM_HS1_BYTES]);
/* Responder: read who is calling (look this key id up in your contacts first). */
const uint8_t *pqm_hs1_keyid(const uint8_t hs1[PQM_HS1_BYTES]);
/* Cheap check before any KEM work. On PQM_OK the caller must still refuse a *ctr that
   is not higher than the last one accepted from this contact. */
int pqm_hs1_check(const pqm_gate *g, const uint8_t hs1[PQM_HS1_BYTES], uint64_t *ctr);
int pqm_respond(pqm_session *s, const pqm_identity *me, const uint8_t peer_pk[XWING_PK_BYTES],
                const pqm_gate *g, const uint8_t hs1[PQM_HS1_BYTES], uint8_t hs2[PQM_HS2_BYTES]);
/* PQM_ERR_AUTH with s untouched if mac2 is wrong (junk: keep waiting); s is wiped if the
   post-quantum confirmation fails. */
int pqm_finish(pqm_session *s, const pqm_gate *g, const uint8_t hs2[PQM_HS2_BYTES]);

int pqm_seal(pqm_session *s, const uint8_t *pt, size_t len, uint8_t *out, size_t *out_len);
int pqm_open(pqm_session *s, const uint8_t *in, size_t len, uint8_t *out, size_t *out_len);
void pqm_session_wipe(pqm_session *s);

/* ---- fragmentation over a lossy, reordering, duplicating mesh ---- */
typedef void (*pqm_emit_fn)(const uint8_t *frame, size_t len, void *ctx);
int pqm_fragment(uint8_t type, uint32_t msg_id, const uint8_t *msg, size_t len,
                 pqm_emit_fn emit, void *ctx);

typedef struct {
  int used;
  uint32_t msg_id;
  uint8_t type, count;
  uint32_t have; /* bitmap of received fragments */
  size_t last_len;
  uint32_t age;
  uint8_t buf[PQM_MAX_MSG];
} pqm_reasm_slot;

typedef struct {
  pqm_reasm_slot slot[PQM_REASM_SLOTS];
  uint32_t clock;
} pqm_reasm;

/* Returns 1 and sets type, msg and len when a message is complete, 0 if more frames
   are needed, <0 on a malformed frame. *msg stays valid until the next call. */
int pqm_reasm_feed(pqm_reasm *r, const uint8_t *frame, size_t len, uint8_t *type,
                   uint32_t *msg_id, const uint8_t **msg, size_t *msg_len);
/* Send only the fragments whose bit is set in `which`. */
int pqm_fragment_some(uint8_t type, uint32_t msg_id, const uint8_t *msg, size_t len,
                      uint32_t which, pqm_emit_fn emit, void *ctx);
/* Keyed BLAKE2b-128, for the link layer's requests. */
void pqm_mac16(uint8_t mac[PQM_MAC_BYTES], const uint8_t key[32], const uint8_t *msg, size_t len);
int pqm_mac16_ok(const uint8_t mac[PQM_MAC_BYTES], const uint8_t key[32], const uint8_t *msg,
                 size_t len);
/* Data frames: 'Q' | type | msg_id[4] | idx | count | tag[4] | chunk.
   msg_id is the low half of the message counter; the tag is keyed BLAKE2b over the
   header and the chunk. Forged or already-received frames never reach the buffer. */
int pqm_fragment_data(const pqm_session *s, const uint8_t *sealed, size_t len,
                      pqm_emit_fn emit, void *ctx);
int pqm_reasm_feed_data(pqm_reasm *r, const pqm_session *s, const uint8_t *frame, size_t len,
                        const uint8_t **msg, size_t *msg_len);
/* Which fragments are still missing (bit set = missing), for selective re-requests. */
uint32_t pqm_reasm_missing(const pqm_reasm *r, uint32_t msg_id);

#ifdef __cplusplus
}
#endif
#endif
