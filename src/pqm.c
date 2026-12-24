/* SPDX-License-Identifier: MIT */
#include "pqm.h"

#include <stddef.h>
#include <string.h>

#include "monocypher.h"
#include "sha3.h"

enum { ST_IDLE = 0, ST_WAIT_HS2 = 1, ST_ESTABLISHED = 2 };

static const char TH_LABEL[] = "pqm-v2-th";
static const char KEY_LABEL[] = "pqm-v2-keys";
static const char GATE_LABEL[] = "pqm-v2-gate";
static const char DATA_AD[] = "pqm-v2-data";

/* ------------------------------------------------------------------ identity */

int pqm_identity_new(pqm_identity *id) {
  return xwing_keypair(id->pk, id->sk) ? PQM_ERR_RNG : PQM_OK;
}

void pqm_keyid(uint8_t out[PQM_KEYID_BYTES], const uint8_t pk[XWING_PK_BYTES]) {
  uint8_t h[32];
  sha3(pk, XWING_PK_BYTES, h, 32);
  memcpy(out, h, PQM_KEYID_BYTES);
}

void pqm_fingerprint(char out[40], const uint8_t pk[XWING_PK_BYTES]) {
  static const char hx[] = "0123456789ABCDEF";
  uint8_t h[32];
  sha3(pk, XWING_PK_BYTES, h, 32);
  /* 16 bytes => 8 groups of 4 hex digits = 128-bit safety number */
  size_t o = 0;
  for (int i = 0; i < 16; i++) {
    if (i && i % 2 == 0) out[o++] = '-';
    out[o++] = hx[h[i] >> 4];
    out[o++] = hx[h[i] & 15];
  }
  out[o] = 0;
}

/* ------------------------------------------------------------------ key schedule */

static void transcript(uint8_t th[32], const uint8_t pk_a[XWING_PK_BYTES],
                       const uint8_t pk_b[XWING_PK_BYTES], const uint8_t h1[32],
                       const uint8_t *ct2, const uint8_t *ct3) {
  sha3_ctx_t c;
  sha3_init(&c, 32);
  sha3_update(&c, TH_LABEL, sizeof TH_LABEL - 1);
  sha3_update(&c, pk_a, XWING_PK_BYTES);
  sha3_update(&c, pk_b, XWING_PK_BYTES);
  sha3_update(&c, h1, 32);
  sha3_update(&c, ct2, XWING_CT_BYTES);
  sha3_update(&c, ct3, XWING_CT_BYTES);
  sha3_final(th, &c);
}

static void derive(pqm_session *s, const uint8_t ss1[32], const uint8_t ss2[32],
                   const uint8_t ss3[32], const uint8_t th[32]) {
  uint8_t okm[128];
  sha3_ctx_t c;
  shake256_init(&c);
  shake_update(&c, KEY_LABEL, sizeof KEY_LABEL - 1);
  shake_update(&c, ss1, 32);
  shake_update(&c, ss2, 32);
  shake_update(&c, ss3, 32);
  shake_update(&c, th, 32);
  shake_xof(&c);
  shake_out(&c, okm, sizeof okm);
  /* okm = message keys A->B, B->A, then frame-tag keys A->B, B->A */
  if (s->role == 0) {
    memcpy(s->k_send, okm, 32);
    memcpy(s->k_recv, okm + 32, 32);
    memcpy(s->f_send, okm + 64, 32);
    memcpy(s->f_recv, okm + 96, 32);
  } else {
    memcpy(s->k_send, okm + 32, 32);
    memcpy(s->k_recv, okm, 32);
    memcpy(s->f_send, okm + 96, 32);
    memcpy(s->f_recv, okm + 64, 32);
  }
  memcpy(s->sid, th, 4);
  s->send_ctr = 0;
  s->recv_top = 0;
  s->recv_window = 0;
  crypto_wipe(okm, sizeof okm);
  crypto_wipe(&c, sizeof c);
}

static void nonce_from_ctr(uint8_t n[24], uint64_t ctr) {
  memset(n, 0, 24);
  for (int i = 0; i < 8; i++) n[i] = (uint8_t)(ctr >> (8 * i));
}

#define CONFIRM_CTR UINT64_MAX /* never used for data */

static uint64_t rd64(const uint8_t *p) {
  uint64_t v = 0;
  for (int i = 0; i < 8; i++) v |= (uint64_t)p[i] << (8 * i);
  return v;
}

/* ------------------------------------------------------------------ gate */

static void gate_keys(uint8_t *k1, uint8_t *k2, uint8_t *k3, uint8_t *k4, const uint8_t dh[32],
                      const uint8_t *caller, const uint8_t *callee) {
  sha3_ctx_t c;
  shake256_init(&c);
  shake_update(&c, GATE_LABEL, sizeof GATE_LABEL - 1);
  shake_update(&c, dh, 32);
  shake_update(&c, caller, XWING_PK_BYTES);
  shake_update(&c, callee, XWING_PK_BYTES);
  shake_xof(&c);
  shake_out(&c, k1, 32);
  shake_out(&c, k2, 32);
  shake_out(&c, k3, 32);
  shake_out(&c, k4, 32);
  crypto_wipe(&c, sizeof c);
}

int pqm_gate_init(pqm_gate *g, const pqm_identity *me, const uint8_t peer_pk[XWING_PK_BYTES]) {
  uint8_t dh[32];
  if (xwing_static_dh(dh, me->sk, peer_pk)) {
    crypto_wipe(dh, 32);
    return PQM_ERR_ARG;
  }
  gate_keys(g->hs1_out, g->hs2_in, g->sync_out, g->need_in, dh, me->pk, peer_pk);
  gate_keys(g->hs1_in, g->hs2_out, g->sync_in, g->need_out, dh, peer_pk, me->pk);
  crypto_wipe(dh, 32);
  return PQM_OK;
}

static void hs_mac(uint8_t mac[PQM_MAC_BYTES], const uint8_t key[32], const uint8_t *h1,
                   const uint8_t *msg, size_t len) {
  crypto_blake2b_ctx c;
  crypto_blake2b_keyed_init(&c, PQM_MAC_BYTES, key, 32);
  if (h1) crypto_blake2b_update(&c, h1, 32);
  crypto_blake2b_update(&c, msg, len);
  crypto_blake2b_final(&c, mac);
}

void pqm_mac16(uint8_t mac[PQM_MAC_BYTES], const uint8_t key[32], const uint8_t *msg, size_t len) {
  hs_mac(mac, key, NULL, msg, len);
}

int pqm_mac16_ok(const uint8_t mac[PQM_MAC_BYTES], const uint8_t key[32], const uint8_t *msg,
                 size_t len) {
  uint8_t m[PQM_MAC_BYTES];
  hs_mac(m, key, NULL, msg, len);
  return crypto_verify16(m, mac) == 0;
}

/* ------------------------------------------------------------------ handshake */

int pqm_initiate(pqm_session *s, const pqm_identity *me, const uint8_t peer_pk[XWING_PK_BYTES],
                 const pqm_gate *g, uint64_t ctr, uint8_t hs1[PQM_HS1_BYTES]) {
  memset(s, 0, sizeof *s);
  s->role = 0;
  s->me = me;
  memcpy(s->peer_pk, peer_pk, XWING_PK_BYTES);

  uint8_t *pk_e = hs1 + PQM_KEYID_BYTES + 8, *ct1 = pk_e + XWING_PK_BYTES;
  pqm_keyid(hs1, me->pk);
  for (int i = 0; i < 8; i++) hs1[PQM_KEYID_BYTES + i] = (uint8_t)(ctr >> (8 * i));
  if (xwing_keypair(pk_e, s->eph_sk)) return PQM_ERR_RNG;
  if (xwing_encaps(ct1, s->ss1, peer_pk)) return PQM_ERR_RNG;
  hs_mac(ct1 + XWING_CT_BYTES, g->hs1_out, NULL, hs1, PQM_HS1_BYTES - PQM_MAC_BYTES);
  sha3(hs1, PQM_HS1_BYTES, s->h1, 32);
  s->state = ST_WAIT_HS2;
  return PQM_OK;
}

const uint8_t *pqm_hs1_keyid(const uint8_t hs1[PQM_HS1_BYTES]) { return hs1; }

int pqm_hs1_check(const pqm_gate *g, const uint8_t hs1[PQM_HS1_BYTES], uint64_t *ctr) {
  uint8_t mac[PQM_MAC_BYTES];
  hs_mac(mac, g->hs1_in, NULL, hs1, PQM_HS1_BYTES - PQM_MAC_BYTES);
  if (crypto_verify16(mac, hs1 + PQM_HS1_BYTES - PQM_MAC_BYTES)) return PQM_ERR_AUTH;
  *ctr = rd64(hs1 + PQM_KEYID_BYTES);
  return PQM_OK;
}

int pqm_respond(pqm_session *s, const pqm_identity *me, const uint8_t peer_pk[XWING_PK_BYTES],
                const pqm_gate *g, const uint8_t hs1[PQM_HS1_BYTES], uint8_t hs2[PQM_HS2_BYTES]) {
  uint8_t kid[PQM_KEYID_BYTES];
  pqm_keyid(kid, peer_pk);
  if (memcmp(kid, hs1, PQM_KEYID_BYTES) != 0) return PQM_ERR_UNKNOWN_PEER;
  uint64_t ctr;
  if (pqm_hs1_check(g, hs1, &ctr) != PQM_OK) return PQM_ERR_AUTH;

  memset(s, 0, sizeof *s);
  s->role = 1;
  s->me = me;
  memcpy(s->peer_pk, peer_pk, XWING_PK_BYTES);

  const uint8_t *pk_e = hs1 + PQM_KEYID_BYTES + 8, *ct1 = pk_e + XWING_PK_BYTES;
  uint8_t *ct2 = hs2, *ct3 = hs2 + XWING_CT_BYTES, *confirm = hs2 + 2 * XWING_CT_BYTES;
  uint8_t ss1[32], ss2[32], ss3[32], h1[32], th[32], n[24];

  if (xwing_decaps(ss1, ct1, me->sk)) return PQM_ERR_AUTH;
  if (xwing_encaps(ct2, ss2, pk_e)) return PQM_ERR_RNG;
  if (xwing_encaps(ct3, ss3, peer_pk)) return PQM_ERR_RNG;
  sha3(hs1, PQM_HS1_BYTES, h1, 32);
  transcript(th, peer_pk, me->pk, h1, ct2, ct3);
  derive(s, ss1, ss2, ss3, th);

  nonce_from_ctr(n, CONFIRM_CTR);
  crypto_aead_lock(NULL, confirm, s->k_send, n, th, 32, NULL, 0);
  hs_mac(confirm + 16, g->hs2_out, h1, hs2, PQM_HS2_BYTES - PQM_MAC_BYTES);

  crypto_wipe(ss1, 32);
  crypto_wipe(ss2, 32);
  crypto_wipe(ss3, 32);
  s->state = ST_ESTABLISHED; /* A is authenticated implicitly by its first valid message */
  return PQM_OK;
}

int pqm_finish(pqm_session *s, const pqm_gate *g, const uint8_t hs2[PQM_HS2_BYTES]) {
  if (s->state != ST_WAIT_HS2) return PQM_ERR_STATE;
  const uint8_t *ct2 = hs2, *ct3 = hs2 + XWING_CT_BYTES, *confirm = hs2 + 2 * XWING_CT_BYTES;
  uint8_t ss2[32], ss3[32], th[32], n[24];

  uint8_t mac[PQM_MAC_BYTES];
  hs_mac(mac, g->hs2_in, s->h1, hs2, PQM_HS2_BYTES - PQM_MAC_BYTES);
  if (crypto_verify16(mac, confirm + 16)) return PQM_ERR_AUTH;

  int bad = xwing_decaps(ss2, ct2, s->eph_sk);
  bad |= xwing_decaps(ss3, ct3, s->me->sk);
  transcript(th, s->me->pk, s->peer_pk, s->h1, ct2, ct3);
  derive(s, s->ss1, ss2, ss3, th);
  crypto_wipe(ss2, 32);
  crypto_wipe(ss3, 32);
  crypto_wipe(s->ss1, 32);
  crypto_wipe(s->eph_sk, sizeof s->eph_sk); /* forward secrecy: ephemeral key is gone */

  nonce_from_ctr(n, CONFIRM_CTR);
  if (crypto_aead_unlock(NULL, confirm, s->k_recv, n, th, 32, NULL, 0) != 0 || bad) {
    pqm_session_wipe(s);
    return PQM_ERR_AUTH;
  }
  s->state = ST_ESTABLISHED;
  return PQM_OK;
}

/* ------------------------------------------------------------------ data */

int pqm_seal(pqm_session *s, const uint8_t *pt, size_t len, uint8_t *out, size_t *out_len) {
  if (s->state != ST_ESTABLISHED) return PQM_ERR_STATE;
  if (s->send_ctr == CONFIRM_CTR) return PQM_ERR_STATE; /* rekey long before this */
  uint8_t n[24], ad[sizeof DATA_AD - 1 + 4];
  uint64_t ctr = s->send_ctr++;
  memcpy(ad, DATA_AD, sizeof DATA_AD - 1);
  memcpy(ad + sizeof DATA_AD - 1, s->sid, 4);
  for (int i = 0; i < 8; i++) out[i] = (uint8_t)(ctr >> (8 * i));
  nonce_from_ctr(n, ctr);
  crypto_aead_lock(out + 8, out + 8 + len, s->k_send, n, ad, sizeof ad, pt, len);
  *out_len = len + PQM_DATA_OVERHEAD;
  return PQM_OK;
}

static int seen(const pqm_session *s, uint64_t ctr) { /* 64-message sliding window */
  if (!s->recv_top || ctr >= s->recv_top) return 0;
  uint64_t back = s->recv_top - 1 - ctr;
  return back >= 64 || ((s->recv_window >> back) & 1);
}

int pqm_open(pqm_session *s, const uint8_t *in, size_t len, uint8_t *out, size_t *out_len) {
  if (s->state != ST_ESTABLISHED) return PQM_ERR_STATE;
  if (len < PQM_DATA_OVERHEAD) return PQM_ERR_ARG;
  uint64_t ctr = 0;
  for (int i = 0; i < 8; i++) ctr |= (uint64_t)in[i] << (8 * i);
  if (ctr == CONFIRM_CTR) return PQM_ERR_AUTH;

  if (seen(s, ctr)) return PQM_ERR_REPLAY; /* mesh floods deliver duplicates, out of order */

  size_t pt_len = len - PQM_DATA_OVERHEAD;
  uint8_t n[24], ad[sizeof DATA_AD - 1 + 4];
  memcpy(ad, DATA_AD, sizeof DATA_AD - 1);
  memcpy(ad + sizeof DATA_AD - 1, s->sid, 4);
  nonce_from_ctr(n, ctr);
  if (crypto_aead_unlock(out, in + 8 + pt_len, s->k_recv, n, ad, sizeof ad, in + 8, pt_len))
    return PQM_ERR_AUTH;

  if (ctr >= s->recv_top) {
    uint64_t shift = ctr + 1 - s->recv_top;
    s->recv_window = shift >= 64 ? 0 : s->recv_window << shift;
    s->recv_window |= 1;
    s->recv_top = ctr + 1;
  } else {
    s->recv_window |= (uint64_t)1 << (s->recv_top - 1 - ctr);
  }
  *out_len = pt_len;
  return PQM_OK;
}

void pqm_session_wipe(pqm_session *s) { crypto_wipe(s, sizeof *s); }

/* ------------------------------------------------------------------ fragmentation */

int pqm_fragment(uint8_t type, uint32_t msg_id, const uint8_t *msg, size_t len,
                 pqm_emit_fn emit, void *ctx) {
  return pqm_fragment_some(type, msg_id, msg, len, 0xFFFFFFFFu, emit, ctx);
}

int pqm_fragment_some(uint8_t type, uint32_t msg_id, const uint8_t *msg, size_t len,
                      uint32_t which, pqm_emit_fn emit, void *ctx) {
  if (len == 0 || len > PQM_MAX_MSG) return PQM_ERR_ARG;
  size_t count = (len + PQM_CHUNK - 1) / PQM_CHUNK;
  uint8_t frame[PQM_MTU];
  int sent = 0;
  for (size_t i = 0; i < count; i++) {
    if (!((which >> i) & 1)) continue;
    sent++;
    size_t off = i * PQM_CHUNK, n = len - off < PQM_CHUNK ? len - off : PQM_CHUNK;
    frame[0] = 'Q';
    frame[1] = (uint8_t)((PQM_VERSION << 4) | (type & 15));
    frame[2] = (uint8_t)msg_id;
    frame[3] = (uint8_t)(msg_id >> 8);
    frame[4] = (uint8_t)(msg_id >> 16);
    frame[5] = (uint8_t)(msg_id >> 24);
    frame[6] = (uint8_t)i;
    frame[7] = (uint8_t)count;
    memcpy(frame + PQM_FRAME_HDR, msg + off, n);
    emit(frame, PQM_FRAME_HDR + n, ctx);
  }
  return sent;
}

/* Fragments held, or 0 once a slot has gone quiet, so abandoned messages don't hog space. */
static int progress(const pqm_reasm *r, const pqm_reasm_slot *s) {
  int n = 0;
  if (r->clock - s->age > 96) return 0;
  for (uint32_t h = s->have; h; h &= h - 1) n++;
  return n;
}

static pqm_reasm_slot *find_slot(pqm_reasm *r, uint32_t id, int create) {
  pqm_reasm_slot *victim = NULL;
  for (int i = 0; i < PQM_REASM_SLOTS; i++)
    if (r->slot[i].used && r->slot[i].msg_id == id) return &r->slot[i];
  if (!create) return NULL;
  for (int i = 0; i < PQM_REASM_SLOTS; i++) {
    pqm_reasm_slot *c = &r->slot[i];
    if (!c->used) { victim = c; break; }
    if (!victim || progress(r, c) < progress(r, victim) ||
        (progress(r, c) == progress(r, victim) && c->age < victim->age))
      victim = c; /* evict the least complete, then the oldest: junk evicts junk */
  }
  memset(victim, 0, offsetof(pqm_reasm_slot, buf));
  victim->used = 1;
  victim->msg_id = id;
  return victim;
}

static int reasm_add(pqm_reasm *r, uint8_t t, uint32_t id, uint8_t idx, uint8_t count,
                     const uint8_t *chunk, size_t n, size_t full_chunk, const uint8_t **msg,
                     size_t *msg_len) {
  if (count == 0 || count > PQM_MAX_FRAGS || idx >= count) return PQM_ERR_ARG;
  if (n == 0 || n > full_chunk || (idx + 1 < count && n != full_chunk)) return PQM_ERR_ARG;
  pqm_reasm_slot *s = find_slot(r, id, 1);
  if (s->count == 0) {
    s->count = count;
    s->type = t;
  } else if (s->count != count || s->type != t) {
    return PQM_ERR_ARG;
  }
  s->age = ++r->clock;
  if (!((s->have >> idx) & 1)) {
    memcpy(s->buf + (size_t)idx * full_chunk, chunk, n);
    s->have |= 1u << idx;
    if (idx + 1 == count) s->last_len = n;
  }
  uint32_t full = count == 32 ? 0xFFFFFFFFu : ((1u << count) - 1);
  if (s->have != full) return 0;
  *msg = s->buf;
  *msg_len = (size_t)(count - 1) * full_chunk + s->last_len;
  s->used = 0;
  return 1;
}

static uint32_t rd32(const uint8_t *p) {
  return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

int pqm_reasm_feed(pqm_reasm *r, const uint8_t *f, size_t len, uint8_t *type, uint32_t *msg_id,
                   const uint8_t **msg, size_t *msg_len) {
  if (len <= PQM_FRAME_HDR || len > PQM_MTU || f[0] != 'Q' || (f[1] >> 4) != PQM_VERSION)
    return PQM_ERR_ARG;
  *type = f[1] & 15;
  *msg_id = rd32(f + 2);
  return reasm_add(r, *type, *msg_id, f[6], f[7], f + PQM_FRAME_HDR, len - PQM_FRAME_HDR,
                   PQM_CHUNK, msg, msg_len);
}

static void frame_tag(uint8_t tag[PQM_FTAG], const uint8_t key[32], const uint8_t *frame,
                      const uint8_t *chunk, size_t n) {
  crypto_blake2b_ctx c;
  crypto_blake2b_keyed_init(&c, 32, key, 32);
  crypto_blake2b_update(&c, frame, PQM_FRAME_HDR);
  crypto_blake2b_update(&c, chunk, n);
  uint8_t h[32];
  crypto_blake2b_final(&c, h);
  memcpy(tag, h, PQM_FTAG);
}

int pqm_fragment_data(const pqm_session *s, const uint8_t *msg, size_t len, pqm_emit_fn emit,
                      void *ctx) {
  if (s->state != ST_ESTABLISHED) return PQM_ERR_STATE;
  if (len < PQM_DATA_OVERHEAD || len > PQM_MAX_FRAGS * PQM_DCHUNK) return PQM_ERR_ARG;
  size_t count = (len + PQM_DCHUNK - 1) / PQM_DCHUNK;
  uint8_t f[PQM_MTU];
  for (size_t i = 0; i < count; i++) {
    size_t off = i * PQM_DCHUNK, n = len - off < PQM_DCHUNK ? len - off : PQM_DCHUNK;
    f[0] = 'Q';
    f[1] = (uint8_t)((PQM_VERSION << 4) | PQM_T_DATA);
    memcpy(f + 2, msg, 4); /* low half of the message counter */
    f[6] = (uint8_t)i;
    f[7] = (uint8_t)count;
    memcpy(f + PQM_FRAME_HDR + PQM_FTAG, msg + off, n);
    frame_tag(f + PQM_FRAME_HDR, s->f_send, f, msg + off, n);
    emit(f, PQM_FRAME_HDR + PQM_FTAG + n, ctx);
  }
  return (int)count;
}

int pqm_reasm_feed_data(pqm_reasm *r, const pqm_session *s, const uint8_t *f, size_t len,
                        const uint8_t **msg, size_t *msg_len) {
  const size_t hdr = PQM_FRAME_HDR + PQM_FTAG;
  if (s->state != ST_ESTABLISHED) return PQM_ERR_STATE;
  if (len <= hdr || len > PQM_MTU || f[0] != 'Q' || f[1] != ((PQM_VERSION << 4) | PQM_T_DATA))
    return PQM_ERR_ARG;
  uint8_t tag[PQM_FTAG], diff = 0;
  frame_tag(tag, s->f_recv, f, f + hdr, len - hdr);
  for (int i = 0; i < PQM_FTAG; i++) diff |= tag[i] ^ f[PQM_FRAME_HDR + i];
  if (diff) return PQM_ERR_AUTH;

  /* Rebuild the 64-bit counter nearest to the window, and drop frames of messages we
     already have, so recorded traffic can't be replayed to fill the buffer. */
  uint32_t lo = rd32(f + 2);
  uint64_t ctr = (s->recv_top & ~(uint64_t)0xFFFFFFFFu) | lo;
  if (ctr > s->recv_top && ctr - s->recv_top > 0x80000000u && ctr >> 32) ctr -= (uint64_t)1 << 32;
  else if (ctr < s->recv_top && s->recv_top - ctr > 0x80000000u) ctr += (uint64_t)1 << 32;
  if (seen(s, ctr)) return PQM_ERR_REPLAY;
  return reasm_add(r, PQM_T_DATA, lo ^ rd32(s->sid), f[6], f[7], f + hdr, len - hdr, PQM_DCHUNK,
                   msg, msg_len);
}

uint32_t pqm_reasm_missing(const pqm_reasm *r, uint32_t msg_id) {
  for (int i = 0; i < PQM_REASM_SLOTS; i++)
    if (r->slot[i].used && r->slot[i].msg_id == msg_id) {
      uint8_t c = r->slot[i].count;
      uint32_t full = c == 32 ? 0xFFFFFFFFu : ((1u << c) - 1);
      return full & ~r->slot[i].have;
    }
  return 0xFFFFFFFFu;
}
