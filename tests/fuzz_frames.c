/* SPDX-License-Identifier: MIT
 * libFuzzer target for everything that parses attacker-controlled bytes. `make fuzz` */
#include <string.h>

#include "pqm_link.h"

static pqm_identity ia, ib;
static pqm_link base, l;
static pqm_session sa, sb, t;
static int ready;
static void drop(const uint8_t *f, size_t n, void *c) { (void)f; (void)n; (void)c; }
static int save(uint64_t a, uint64_t b, void *c) { (void)a; (void)b; (void)c; return 0; }

static void setup(void) {
  static uint8_t s1[32] = {1}, s2[32] = {2}, hs1[PQM_HS1_BYTES], hs2[PQM_HS2_BYTES];
  static pqm_gate ga, gb;
  xwing_keypair_derand(ia.pk, ia.sk, s1);
  xwing_keypair_derand(ib.pk, ib.sk, s2);
  pqm_gate_init(&ga, &ia, ib.pk);
  pqm_gate_init(&gb, &ib, ia.pk);
  pqm_initiate(&sa, &ia, ib.pk, &ga, 1, hs1);
  pqm_respond(&sb, &ib, ia.pk, &gb, hs1, hs2);
  pqm_finish(&sa, &ga, hs2);
  pqm_link_init(&base, &ib, drop, save, 0, NULL);
  pqm_link_set_peer(&base, ia.pk, 0);
  base.live = sb;
  base.has_live = 1;
  ready = 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
  if (!ready) setup();
  static uint8_t out[PQM_MAX_MSG];
  static pqm_reasm r;
  size_t ol;
  t = sb;
  if (n <= sizeof out) pqm_open(&t, d, n, out, &ol);
  memset(&r, 0, sizeof r);
  l = base;
  while (n > 1) { /* the input is a series of [length][frame] */
    size_t k = d[0] < n - 1 ? d[0] : n - 1;
    const uint8_t *f = d + 1, *m;
    uint8_t type; uint32_t id; size_t ml;
    volatile uint8_t sum = 0;
    if (pqm_reasm_feed(&r, f, k, &type, &id, &m, &ml) == 1)
      for (size_t i = 0; i < ml; i++) sum ^= m[i];
    if (pqm_reasm_feed_data(&r, &sb, f, k, &m, &ml) == 1)
      for (size_t i = 0; i < ml; i++) sum ^= m[i];
    pqm_link_feed(&l, f, k, &m, &ml);
    d += k + 1;
    n -= k + 1;
  }
  return 0;
}
