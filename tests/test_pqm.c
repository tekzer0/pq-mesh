/* SPDX-License-Identifier: MIT
 * End-to-end tests over a simulated hostile LoRa mesh: packet loss, reordering,
 * duplicate floods, tampering, replay, impersonation and man-in-the-middle. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqm.h"

static int fails = 0;
#define CHECK(cond, name)                                       \
  do {                                                          \
    int ok_ = (cond);                                           \
    printf("  [%s] %s\n", ok_ ? "PASS" : "FAIL", name);         \
    fails += !ok_;                                              \
  } while (0)

/* ---------- deterministic "radio" ---------- */
static uint64_t rng_state = 0x9E3779B97F4A7C15ull;
static uint32_t rnd(void) {
  rng_state ^= rng_state << 13;
  rng_state ^= rng_state >> 7;
  rng_state ^= rng_state << 17;
  return (uint32_t)rng_state;
}

#define MAX_Q 256
typedef struct {
  uint8_t f[MAX_Q][PQM_MTU];
  size_t len[MAX_Q];
  int n;
} queue;

static void q_emit(const uint8_t *frame, size_t len, void *ctx) {
  queue *q = ctx;
  memcpy(q->f[q->n], frame, len);
  q->len[q->n++] = len;
}

typedef struct {
  int sent_frames, sent_bytes;
} radio_stats;

/* Push one message through a radio that drops ~30%, duplicates ~20% and shuffles.
   Missing fragments are re-sent (as a NACK/retry layer would) until it arrives. */
static int transmit(uint8_t type, uint32_t id, const uint8_t *msg, size_t len, pqm_reasm *rx,
                    uint8_t *out, size_t *out_len, radio_stats *st) {
  queue q = {0};
  pqm_fragment(type, id, msg, len, q_emit, &q);
  uint32_t missing = q.n == 32 ? 0xFFFFFFFFu : (1u << q.n) - 1;
  for (int round = 0; round < 50; round++) {
    int order[MAX_Q], k = 0;
    for (int i = 0; i < q.n; i++)
      if ((missing >> i) & 1) {
        order[k++] = i;
        if (rnd() % 5 == 0) order[k++] = i; /* duplicate flood */
      }
    for (int i = k - 1; i > 0; i--) { /* reorder */
      int j = rnd() % (i + 1), t = order[i];
      order[i] = order[j];
      order[j] = t;
    }
    for (int i = 0; i < k; i++) {
      int fi = order[i];
      st->sent_frames++;
      st->sent_bytes += (int)q.len[fi];
      if (rnd() % 10 < 3) continue; /* lost in the air */
      uint8_t t;
      uint32_t mid;
      const uint8_t *m;
      size_t ml;
      int r = pqm_reasm_feed(rx, q.f[fi], q.len[fi], &t, &mid, &m, &ml);
      if (r == 1 && t == type && mid == id) {
        memcpy(out, m, ml);
        *out_len = ml;
        return 1;
      }
    }
    missing = pqm_reasm_missing(rx, id);
  }
  return 0;
}

int main(void) {
  static pqm_identity alice, bob, mallory, fake_alice;
  static pqm_session sa, sb, sm, sm2;
  static pqm_reasm rx_a, rx_b;
  static uint8_t hs1[PQM_HS1_BYTES], hs2[PQM_HS2_BYTES], got[PQM_MAX_MSG];
  size_t got_len;
  radio_stats st = {0};
  char fp[40];

  pqm_identity_new(&alice);
  pqm_identity_new(&bob);
  pqm_identity_new(&mallory);
  static pqm_gate ga, gb, gm_as_bob, gm_as_alice;
  pqm_gate_init(&ga, &alice, bob.pk);
  pqm_gate_init(&gb, &bob, alice.pk);
  pqm_gate_init(&gm_as_bob, &mallory, alice.pk);
  uint64_t ctr;

  printf("pq-mesh protocol tests (MTU %d bytes, chunk %d)\n", PQM_MTU, PQM_CHUNK);
  pqm_fingerprint(fp, alice.pk);
  printf("  alice safety number: %s\n", fp);
  pqm_fingerprint(fp, bob.pk);
  printf("  bob   safety number: %s\n", fp);

  printf("\n1. Handshake over a lossy, reordering, duplicating mesh\n");
  CHECK(pqm_initiate(&sa, &alice, bob.pk, &ga, 7, hs1) == PQM_OK, "alice builds HS1");
  int ok = transmit(PQM_T_HS1, 1, hs1, sizeof hs1, &rx_b, got, &got_len, &st);
  CHECK(ok && got_len == PQM_HS1_BYTES && !memcmp(got, hs1, got_len), "HS1 reassembled intact at bob");
  uint8_t kid[PQM_KEYID_BYTES];
  pqm_keyid(kid, alice.pk);
  CHECK(!memcmp(pqm_hs1_keyid(got), kid, PQM_KEYID_BYTES), "bob identifies caller from contacts");
  CHECK(pqm_hs1_check(&gb, got, &ctr) == PQM_OK && ctr == 7, "bob checks the caller's MAC and counter");
  CHECK(pqm_respond(&sb, &bob, alice.pk, &gb, got, hs2) == PQM_OK, "bob answers with HS2");
  ok = transmit(PQM_T_HS2, 2, hs2, sizeof hs2, &rx_a, got, &got_len, &st);
  CHECK(ok && pqm_finish(&sa, &ga, got) == PQM_OK, "alice verifies bob's key confirmation");
  printf("  handshake cost: %d radio packets, %d bytes on air (incl. losses + retries)\n",
         st.sent_frames, st.sent_bytes);

  printf("\n2. Encrypted messages, both directions, out of order\n");
  const char *lines[10] = {"grid down, comms up", "meet at the ridge 1800", "bring water",
                           "2", "3", "4", "5", "6", "7", "all clear"};
  uint8_t ct[10][256], pt[256];
  size_t ctl[10], ptl;
  for (int i = 0; i < 10; i++)
    pqm_seal(&sa, (const uint8_t *)lines[i], strlen(lines[i]), ct[i], &ctl[i]);
  int order[10] = {3, 0, 9, 1, 2, 8, 4, 7, 5, 6}, all = 1;
  for (int i = 0; i < 10; i++) {
    int k = order[i];
    all &= pqm_open(&sb, ct[k], ctl[k], pt, &ptl) == PQM_OK && ptl == strlen(lines[k]) &&
           !memcmp(pt, lines[k], ptl);
  }
  CHECK(all, "10 messages alice->bob decrypt correctly despite reordering");
  CHECK(pqm_open(&sb, ct[2], ctl[2], pt, &ptl) == PQM_ERR_REPLAY, "replayed packet rejected");
  printf("  overhead per message: %d bytes (counter + Poly1305 tag)\n", PQM_DATA_OVERHEAD);
  uint8_t r[64];
  size_t rl;
  pqm_seal(&sb, (const uint8_t *)"copy", 4, r, &rl);
  CHECK(pqm_open(&sa, r, rl, pt, &ptl) == PQM_OK && ptl == 4 && !memcmp(pt, "copy", 4),
        "bob->alice reply decrypts");
  pqm_seal(&sa, (const uint8_t *)"tamper me", 9, r, &rl);
  r[12] ^= 0x01;
  CHECK(pqm_open(&sb, r, rl, pt, &ptl) == PQM_ERR_AUTH, "bit-flipped message rejected");
  pqm_seal(&sa, (const uint8_t *)"for bob only", 12, r, &rl);
  CHECK(pqm_open(&sa, r, rl, pt, &ptl) == PQM_ERR_AUTH, "own-direction key cannot open (no reflection)");

  printf("\n3. Man-in-the-middle: mallory answers alice's call pretending to be bob\n");
  pqm_initiate(&sa, &alice, bob.pk, &ga, 7, hs1);
  /* mallory cannot decapsulate ct1 (needs bob's secret), so she answers as if alice called her */
  CHECK(pqm_respond(&sm, &mallory, alice.pk, &gm_as_bob, hs1, hs2) == PQM_ERR_AUTH,
        "mallory's own keys don't even accept alice's call");
  /* Worst case: a quantum attacker has broken X25519 and owns every gate key. */
  CHECK(pqm_respond(&sm, &mallory, alice.pk, &gb, hs1, hs2) == PQM_OK,
        "with stolen gate keys, mallory can build an HS2");
  CHECK(pqm_finish(&sa, &ga, hs2) == PQM_ERR_AUTH, "alice still detects the forgery (post-quantum layer)");

  printf("\n4. Impersonation: mallory claims to be alice when calling bob\n");
  fake_alice = mallory;
  memcpy(fake_alice.pk, alice.pk, XWING_PK_BYTES); /* alice's public key, mallory's secret */
  pqm_gate_init(&gm_as_alice, &fake_alice, bob.pk);
  pqm_initiate(&sm2, &fake_alice, bob.pk, &gm_as_alice, 9, hs1);
  CHECK(pqm_respond(&sb, &bob, alice.pk, &gb, hs1, hs2) == PQM_ERR_AUTH, "bob gives no answer");
  pqm_initiate(&sm2, &fake_alice, bob.pk, &ga, 9, hs1);
  CHECK(pqm_respond(&sb, &bob, alice.pk, &gb, hs1, hs2) == PQM_OK, "with stolen gate keys, bob answers");
  CHECK(pqm_finish(&sm2, &ga, hs2) == PQM_ERR_AUTH, "mallory still cannot complete (post-quantum layer)");

  printf("\n5. Unknown callers and corrupted handshakes\n");
  pqm_initiate(&sm, &mallory, bob.pk, &gm_as_bob, 1, hs1);
  CHECK(pqm_respond(&sb, &bob, alice.pk, &gb, hs1, hs2) == PQM_ERR_UNKNOWN_PEER,
        "caller not in contacts is refused");
  pqm_initiate(&sa, &alice, bob.pk, &ga, 7, hs1);
  pqm_respond(&sb, &bob, alice.pk, &gb, hs1, hs2);
  hs2[500] ^= 0x80;
  CHECK(pqm_finish(&sa, &ga, hs2) == PQM_ERR_AUTH, "corrupted HS2 rejected");
  hs2[500] ^= 0x80;
  CHECK(pqm_finish(&sa, &ga, hs2) == PQM_OK, "and the untouched original still completes");
  pqm_initiate(&sa, &alice, bob.pk, &ga, 8, hs1);
  int refl = pqm_respond(&sm, &alice, bob.pk, &ga, hs1, hs2);
  CHECK(refl != PQM_OK, "alice's own call reflected back at her is refused");
  memcpy(got, hs1, sizeof hs1);
  got[PQM_KEYID_BYTES] ^= 1;
  CHECK(pqm_hs1_check(&gb, got, &ctr) == PQM_ERR_AUTH, "a recorded call with an edited counter is refused");

  printf("\n6. Reassembly robustness\n");
  queue q = {0};
  uint8_t junk[PQM_MTU] = {'Q', (PQM_VERSION << 4) | 3, 9, 0, 0, 0, 40, 41};
  uint8_t t;
  uint32_t mid;
  const uint8_t *m;
  size_t ml;
  CHECK(pqm_reasm_feed(&rx_a, junk, sizeof junk, &t, &mid, &m, &ml) < 0,
        "out-of-range fragment index rejected");
  CHECK(pqm_reasm_feed(&rx_a, (uint8_t *)"hello", 5, &t, &mid, &m, &ml) < 0,
        "non-pq-mesh traffic ignored");
  (void)q;

  printf("\n%s (%d failure%s)\n", fails ? "SOME TESTS FAILED" : "ALL TESTS PASSED", fails,
         fails == 1 ? "" : "s");
  return fails ? 1 : 0;
}
