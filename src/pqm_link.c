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
  l->my_seq = l->need_seen = 0;
  return send_hs(l, PQM_T_HS1, l->hs1, sizeof l->hs1);
}

/* ---- requests for lost pieces ----
 * SYNC, caller to callee:  header | seq | ctr[8] | HS2 id[4] | missing HS2 pieces[4] | mac[16]
 * NEED, callee to caller:  header | seq | missing HS1 pieces[4] | mac[16]
 * The header's msg_id is the id of the HS1 in question. */
#define HS1_ALL ((1u << ((PQM_HS1_BYTES + PQM_CHUNK - 1) / PQM_CHUNK)) - 1)
#define HS2_ALL ((1u << ((PQM_HS2_BYTES + PQM_CHUNK - 1) / PQM_CHUNK)) - 1)
#define SYNC_LEN (PQM_FRAME_HDR + 17 + PQM_MAC_BYTES)
#define NEED_LEN (PQM_FRAME_HDR + 5 + PQM_MAC_BYTES)

static void wr32(uint8_t *p, uint32_t v) {
  for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}
static uint32_t rd32(const uint8_t *p) {
  return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static int bits(uint32_t v) {
  int n = 0;
  for (; v; v &= v - 1) n++;
  return n;
}

static void send_request(pqm_link *l, uint8_t type, uint32_t id, uint8_t *f, size_t len,
                         const uint8_t key[32]) {
  f[0] = 'Q';
  f[1] = (uint8_t)((PQM_VERSION << 4) | type);
  wr32(f + 2, id);
  f[6] = 0;
  f[7] = 1;
  pqm_mac16(f + len - PQM_MAC_BYTES, key, f, len - PQM_MAC_BYTES);
  l->emit(f, len, l->ctx);
}

static const pqm_reasm_slot *partial_hs2(const pqm_link *l) {
  const pqm_reasm_slot *best = NULL;
  for (int i = 0; i < PQM_REASM_SLOTS; i++) {
    const pqm_reasm_slot *s = &l->hs.slot[i];
    if (s->used && s->type == PQM_T_HS2 && (!best || bits(s->have) > bits(best->have))) best = s;
  }
  return best;
}

int pqm_link_answer_started(const pqm_link *l) { return l->calling && partial_hs2(l) != NULL; }

int pqm_link_recall(pqm_link *l) {
  if (!l->calling || l->my_seq == 255) return PQM_ERR_STATE;
  uint8_t f[SYNC_LEN];
  const pqm_reasm_slot *s = partial_hs2(l);
  f[8] = ++l->my_seq;
  memcpy(f + 9, l->hs1 + PQM_KEYID_BYTES, 8);
  wr32(f + 17, s ? s->msg_id : 0);
  wr32(f + 21, s ? HS2_ALL & ~s->have : HS2_ALL);
  send_request(l, PQM_T_SYNC, hs_id(PQM_T_HS1, l->hs1, sizeof l->hs1), f, sizeof f, l->gate.sync_out);
  return 1;
}

static pqm_event on_sync(pqm_link *l, const uint8_t *f, size_t len) {
  if (len != SYNC_LEN || f[6] != 0 || f[7] != 1 || !l->have_peer) return PQM_EV_NONE;
  if (!pqm_mac16_ok(f + len - PQM_MAC_BYTES, l->gate.sync_in, f, len - PQM_MAC_BYTES))
    return PQM_EV_BAD_HANDSHAKE;
  uint32_t id = rd32(f + 2);
  uint8_t seq = f[8];
  uint64_t ctr = (uint64_t)rd32(f + 9) | (uint64_t)rd32(f + 13) << 32;
  if (ctr < l->sync_ctr || (ctr == l->sync_ctr && seq <= l->sync_seq)) return PQM_EV_NONE;
  if (l->calling && memcmp(l->my_kid, l->peer_kid, PQM_KEYID_BYTES) < 0) return PQM_EV_NONE;
  l->sync_ctr = ctr;
  l->sync_seq = seq;

  if (l->has_staged && id == l->staged_id) { /* we have all of HS1; fill in HS2 */
    uint32_t hs2_id = hs_id(PQM_T_HS2, l->hs2, sizeof l->hs2);
    uint32_t which = rd32(f + 17) == hs2_id ? rd32(f + 21) & HS2_ALL : HS2_ALL;
    if (!which || l->resent + bits(which) > PQM_MAX_RESEND * bits(HS2_ALL)) return PQM_EV_NONE;
    l->resent += pqm_fragment_some(PQM_T_HS2, hs2_id, l->hs2, sizeof l->hs2, which, l->emit, l->ctx);
    return PQM_EV_FILLING_IN;
  }
  if (ctr <= l->rx_high) return PQM_EV_NONE; /* a call we already dealt with */
  uint8_t r[NEED_LEN];
  r[8] = seq;
  wr32(r + 9, pqm_reasm_missing(&l->hs, id) & HS1_ALL);
  send_request(l, PQM_T_NEED, id, r, sizeof r, l->gate.need_out);
  return PQM_EV_NONE;
}

static pqm_event on_need(pqm_link *l, const uint8_t *f, size_t len) {
  if (len != NEED_LEN || !l->calling) return PQM_EV_NONE;
  if (!pqm_mac16_ok(f + len - PQM_MAC_BYTES, l->gate.need_in, f, len - PQM_MAC_BYTES))
    return PQM_EV_BAD_HANDSHAKE;
  uint32_t id = hs_id(PQM_T_HS1, l->hs1, sizeof l->hs1);
  if (rd32(f + 2) != id || f[8] != l->my_seq || f[8] == l->need_seen) return PQM_EV_NONE;
  l->need_seen = f[8];
  uint32_t which = rd32(f + 9) & HS1_ALL;
  if (!which) return PQM_EV_NONE;
  pqm_fragment_some(PQM_T_HS1, id, l->hs1, sizeof l->hs1, which, l->emit, l->ctx);
  return PQM_EV_FILLING_IN;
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
    if (l->resent + bits(HS2_ALL) > PQM_MAX_RESEND * bits(HS2_ALL)) return PQM_EV_NONE;
    l->resent += bits(HS2_ALL);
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
  l->staged_id = hs_id(PQM_T_HS1, m, PQM_HS1_BYTES);
  l->resent = 0;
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
    case PQM_T_SYNC: return on_sync(l, f, len);
    case PQM_T_NEED: return on_need(l, f, len);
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
