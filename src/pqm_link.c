/* SPDX-License-Identifier: MIT */
#include "pqm_link.h"

#include <string.h>

#include "monocypher.h"
#include "sha3.h"

static uint32_t hs_id(uint8_t type, const uint8_t *msg, size_t len) {
  uint8_t h[32];
  sha3_ctx_t c;
  sha3_init(&c, 32);
  sha3_update(&c, &type, 1);
  sha3_update(&c, msg, len);
  sha3_final(h, &c);
  return (uint32_t)h[0] | (uint32_t)h[1] << 8 | (uint32_t)h[2] << 16 | (uint32_t)h[3] << 24;
}

static int send_hs(pqm_link *l, uint8_t type, const uint8_t *msg, size_t len) {
  return pqm_fragment(type, hs_id(type, msg, len), msg, len, l->emit, l->ctx);
}

void pqm_link_init(pqm_link *l, const pqm_identity *me, pqm_emit_fn emit,
                   pqm_save_fn save, uint64_t tx_ctr, void *ctx) {
  memset(l, 0, sizeof *l);
  l->me = me;
  l->emit = emit;
  l->save = save;
  l->tx_ctr = tx_ctr;
  l->ctx = ctx;
  pqm_keyid(l->my_kid, me->pk);
}

int pqm_link_set_peer(pqm_link *l, const uint8_t *pk, uint64_t rx_high) {
  const pqm_identity *me = l->me;
  pqm_emit_fn emit = l->emit;
  pqm_save_fn save = l->save;
  uint64_t tx_ctr = l->tx_ctr;
  void *ctx = l->ctx;
  crypto_wipe(l, sizeof *l);
  pqm_link_init(l, me, emit, save, tx_ctr, ctx);
  if (!pk) return PQM_OK;
  int rc = pqm_gate_init(&l->gate, me, pk);
  if (rc != PQM_OK) return rc;
  memcpy(l->peer_pk, pk, XWING_PK_BYTES);
  pqm_keyid(l->peer_kid, pk);
  l->rx_high = rx_high;
  l->have_peer = 1;
  return PQM_OK;
}

int pqm_link_secure(const pqm_link *l) { return l->has_live; }
int pqm_link_calling(const pqm_link *l) { return l->calling; }

int pqm_link_announce(pqm_link *l) {
  return send_hs(l, PQM_T_ANNOUNCE, l->me->pk, XWING_PK_BYTES);
}

int pqm_link_call(pqm_link *l, uint64_t min_ctr) {
  if (!l->have_peer) return PQM_ERR_UNKNOWN_PEER;
  if (l->tx_ctr == UINT64_MAX) return PQM_ERR_STATE;
  uint64_t ctr = l->tx_ctr + 1 > min_ctr ? l->tx_ctr + 1 : min_ctr;
  if (l->save(ctr, l->rx_high, l->ctx)) return PQM_ERR_STATE;
  l->tx_ctr = ctr;
  int rc = pqm_initiate(&l->call, l->me, l->peer_pk, &l->gate, ctr, l->hs1);
  if (rc != PQM_OK) {
    pqm_link_hangup(l);
    return rc;
  }
  l->calling = 1;
  return send_hs(l, PQM_T_HS1, l->hs1, sizeof l->hs1);
}

int pqm_link_recall(pqm_link *l) {
  return l->calling ? send_hs(l, PQM_T_HS1, l->hs1, sizeof l->hs1) : PQM_ERR_STATE;
}

void pqm_link_hangup(pqm_link *l) {
  l->calling = 0;
  pqm_session_wipe(&l->call);
}

static int send_on(pqm_link *l, pqm_session *s, const uint8_t *pt, size_t len) {
  uint8_t out[PQM_MAX_MSG];
  size_t n;
  if (len > PQM_MAX_DATA) return PQM_ERR_ARG;
  int rc = pqm_seal(s, pt, len, out, &n);
  return rc != PQM_OK ? rc : pqm_fragment_data(s, out, n, l->emit, l->ctx);
}

int pqm_link_send(pqm_link *l, const uint8_t *pt, size_t len) {
  if (l->has_live) return send_on(l, &l->live, pt, len);
  if (l->has_staged) send_hs(l, PQM_T_HS2, l->hs2, sizeof l->hs2);
  return PQM_ERR_STATE;
}

static void go_live(pqm_link *l, const pqm_session *s) {
  if (l->has_live) {
    l->prev = l->live;
    l->has_prev = 1;
    l->prev_left = 8; /* frames already in the air still open; then the old keys are erased */
  }
  l->live = *s;
  l->has_live = 1;
}

static pqm_event on_hs1(pqm_link *l, const uint8_t *m) {
  if (!l->have_peer || memcmp(pqm_hs1_keyid(m), l->peer_kid, PQM_KEYID_BYTES))
    return PQM_EV_UNKNOWN_CALLER;
  uint64_t ctr;
  if (pqm_hs1_check(&l->gate, m, &ctr) != PQM_OK) return PQM_EV_BAD_HANDSHAKE;
  /* From here on the message was really made by our peer, but it may be a recording. */
  uint8_t h1[32];
  sha3(m, PQM_HS1_BYTES, h1, 32);
  if (l->has_staged && !memcmp(l->staged_h1, h1, 32)) {
    if (l->resends >= PQM_MAX_RESEND) return PQM_EV_NONE;
    l->resends++;
    send_hs(l, PQM_T_HS2, l->hs2, sizeof l->hs2);
    return PQM_EV_CALL_REPEATED;
  }
  if (ctr <= l->rx_high) return PQM_EV_NONE;
  if (l->calling) { /* both called at once: the lower key id stays the caller */
    if (memcmp(l->my_kid, l->peer_kid, PQM_KEYID_BYTES) < 0) return PQM_EV_NONE;
    pqm_link_hangup(l);
  }
  if (l->save(l->tx_ctr, ctr, l->ctx)) return PQM_EV_NONE;
  l->rx_high = ctr;
  l->has_staged = 0;
  if (pqm_respond(&l->staged, l->me, l->peer_pk, &l->gate, m, l->hs2) != PQM_OK) {
    pqm_session_wipe(&l->staged);
    return PQM_EV_BAD_HANDSHAKE;
  }
  memcpy(l->staged_h1, h1, 32);
  l->has_staged = 1;
  l->resends = 0;
  send_hs(l, PQM_T_HS2, l->hs2, sizeof l->hs2);
  return PQM_EV_CALL_ANSWERED;
}

static pqm_event on_hs2(pqm_link *l, const uint8_t *m) {
  uint8_t h2[32];
  sha3(m, PQM_HS2_BYTES, h2, 32);
  if (l->has_done && l->has_live && !memcmp(h2, l->done_hs2, 32)) {
    send_on(l, &l->live, NULL, 0); /* the peer missed our proof: send another */
    return PQM_EV_NONE;
  }
  if (!l->calling) return PQM_EV_NONE;
  pqm_session t = l->call; /* work on a copy, so a forgery costs us nothing */
  if (pqm_finish(&t, &l->gate, m) != PQM_OK) {
    pqm_session_wipe(&t);
    return PQM_EV_BAD_HANDSHAKE;
  }
  go_live(l, &t);
  pqm_session_wipe(&t);
  pqm_link_hangup(l);
  memcpy(l->done_hs2, h2, 32);
  l->has_done = 1;
  send_on(l, &l->live, NULL, 0); /* proves us to the peer: explicit key confirmation */
  return PQM_EV_UP_CALLER;
}

/* Returns 1 if this frame belongs to session s (even if incomplete or a duplicate). */
static int try_data(pqm_link *l, pqm_session *s, const uint8_t *f, size_t len, int *opened,
                    size_t *n) {
  const uint8_t *m;
  size_t ml;
  int rc = pqm_reasm_feed_data(&l->data, s, f, len, &m, &ml);
  if (rc == PQM_ERR_AUTH || rc == PQM_ERR_ARG || rc == PQM_ERR_STATE) return 0;
  *opened = rc == 1 && pqm_open(s, m, ml, l->pt, n) == PQM_OK;
  return 1;
}

static pqm_event on_data(pqm_link *l, const uint8_t *f, size_t len, const uint8_t **out,
                         size_t *out_len) {
  int opened = 0;
  size_t n = 0;
  pqm_event ev = PQM_EV_MESSAGE;
  if (l->has_live && try_data(l, &l->live, f, len, &opened, &n)) {
    if (opened && l->has_prev && --l->prev_left <= 0) {
      pqm_session_wipe(&l->prev);
      l->has_prev = 0;
    }
  } else if (l->has_prev && try_data(l, &l->prev, f, len, &opened, &n)) {
  } else if (l->has_staged && try_data(l, &l->staged, f, len, &opened, &n)) {
    if (opened) { /* only the real peer can do this: promote */
      go_live(l, &l->staged);
      pqm_session_wipe(&l->staged);
      l->has_staged = 0;
      l->has_done = 0;
      ev = PQM_EV_UP_CALLEE;
    }
  } else {
    return PQM_EV_BAD_DATA;
  }
  if (!opened) return PQM_EV_NONE;
  *out = l->pt;
  *out_len = n;
  return ev == PQM_EV_MESSAGE && n == 0 ? PQM_EV_NONE : ev;
}

pqm_event pqm_link_feed(pqm_link *l, const uint8_t *f, size_t len, const uint8_t **out,
                        size_t *out_len) {
  *out = NULL;
  *out_len = 0;
  if (len <= PQM_FRAME_HDR || f[0] != 'Q' || (f[1] >> 4) != PQM_VERSION) return PQM_EV_NONE;
  size_t want;
  switch (f[1] & 15) {
    case PQM_T_DATA: return on_data(l, f, len, out, out_len);
    case PQM_T_HS1: want = PQM_HS1_BYTES; break;
    case PQM_T_HS2: want = PQM_HS2_BYTES; break;
    case PQM_T_ANNOUNCE: want = XWING_PK_BYTES; break;
    default: return PQM_EV_NONE;
  }
  if (f[7] != (want + PQM_CHUNK - 1) / PQM_CHUNK) return PQM_EV_NONE;

  uint8_t type;
  uint32_t id;
  const uint8_t *m;
  size_t ml;
  if (pqm_reasm_feed(&l->hs, f, len, &type, &id, &m, &ml) != 1) return PQM_EV_NONE;
  if (ml != want || hs_id(type, m, ml) != id) return PQM_EV_BAD_HANDSHAKE; /* poisoned */
  if (type == PQM_T_HS1) return on_hs1(l, m);
  if (type == PQM_T_HS2) return on_hs2(l, m);
  *out = m;
  *out_len = ml;
  return PQM_EV_ANNOUNCE;
}
