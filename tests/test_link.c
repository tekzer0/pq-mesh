/* SPDX-License-Identifier: MIT
 * Link-layer attack tests. Each numbered attack broke v0.1. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqm_link.h"
#include "sha3.h"

static int fails;
static void check(int ok, const char *name) {
  printf("  [%s] %s\n", ok ? "PASS" : "FAIL", name);
  fails += !ok;
}

typedef struct { uint8_t b[PQM_MTU]; size_t n; } frame;
typedef struct { frame f[4096]; int n; } queue;
static queue to_a, to_b, saved, junk;
static void push(const uint8_t *f, size_t n, void *ctx) {
  queue *q = ctx;
  if (q->n < 4096) { memcpy(q->f[q->n].b, f, n); q->f[q->n++].n = n; }
}

static pqm_identity ia, ib;
static pqm_link a, b;
static char got_a[600], got_b[600];
static int bad_hs;

static void feed(pqm_link *l, const frame *f) {
  const uint8_t *m; size_t n;
  pqm_event e = pqm_link_feed(l, f->b, f->n, &m, &n);
  if (e == PQM_EV_BAD_HANDSHAKE) bad_hs++;
  if ((e == PQM_EV_MESSAGE || e == PQM_EV_UP_CALLEE) && n) {
    char *g = l == &a ? got_a : got_b;
    n = n < 599 ? n : 599; memcpy(g, m, n); g[n] = 0;
  }
}
static void feed_all(pqm_link *l, const queue *q) { for (int i = 0; i < q->n; i++) feed(l, &q->f[i]); }
static void pump(void) {
  static queue t;
  while (to_a.n || to_b.n) {
    t = to_b; to_b.n = 0; feed_all(&b, &t);
    t = to_a; to_a.n = 0; feed_all(&a, &t);
  }
}
/* "Flash memory" for the counters: slot 0 = a, 1 = b. */
static uint64_t nv_tx[2], nv_rx[2];
static int nv_fail;
static int store(uint64_t tx, uint64_t rx, void *ctx) {
  int w = ctx == &to_b ? 0 : 1; /* a transmits into to_b */
  if (nv_fail) return -1;
  nv_tx[w] = tx; nv_rx[w] = rx;
  return 0;
}
static void boot_a(void) { pqm_link_init(&a, &ia, push, store, nv_tx[0], &to_b); pqm_link_set_peer(&a, ib.pk, nv_rx[0]); }
static void boot_b(void) { pqm_link_init(&b, &ib, push, store, nv_tx[1], &to_a); pqm_link_set_peer(&b, ia.pk, nv_rx[1]); }
static void reset(void) {
  pqm_identity_new(&ia); pqm_identity_new(&ib);
  memset(nv_tx, 0, sizeof nv_tx); memset(nv_rx, 0, sizeof nv_rx); nv_fail = 0;
  boot_a(); boot_b();
  to_a.n = to_b.n = saved.n = junk.n = bad_hs = 0;
}
static int talk(void) { /* a real message crosses in both directions */
  got_a[0] = got_b[0] = 0;
  pqm_link_send(&a, (const uint8_t *)"ping", 4); pump();
  pqm_link_send(&b, (const uint8_t *)"pong", 4); pump();
  return !strcmp(got_b, "ping") && !strcmp(got_a, "pong");
}
static void up(void) { reset(); pqm_link_call(&a, 0); pump(); }
static uint32_t rnd32(void) { uint32_t r; pqm_randombytes((uint8_t *)&r, 4); return r; }

static void send_raw(uint8_t type, const uint8_t *msg, size_t n, queue *q) { /* valid msg_id */
  uint8_t h[32]; sha3_ctx_t c;
  sha3_init(&c, 32); sha3_update(&c, &type, 1); sha3_update(&c, msg, n); sha3_final(h, &c);
  pqm_fragment(type, (uint32_t)h[0] | (uint32_t)h[1] << 8 | (uint32_t)h[2] << 16 | (uint32_t)h[3] << 24, msg, n, push, q);
}
/* A stranger's best HS1 "from" ia: public keys only, or with stolen gate keys. */
static void forge_hs1(queue *q, const pqm_gate *stolen, uint64_t ctr) {
  static uint8_t hs1[PQM_HS1_BYTES]; static pqm_session s; static pqm_gate g;
  static pqm_identity im;
  pqm_identity_new(&im); pqm_gate_init(&g, &im, ib.pk);
  memcpy(im.pk, ia.pk, sizeof im.pk);
  pqm_initiate(&s, &im, ib.pk, stolen ? stolen : &g, ctr, hs1);
  send_raw(PQM_T_HS1, hs1, sizeof hs1, q);
}

int main(void) {
  printf("Baseline\n");
  up();
  check(pqm_link_secure(&a) && pqm_link_secure(&b), "one call brings both sides up");
  check(talk(), "messages flow both ways");

  printf("Finding 2: nothing unproven may touch a live session\n");
  up(); for (int i = 0; i < 20; i++) forge_hs1(&junk, NULL, 1000 + i);
  feed_all(&b, &junk);
  check(to_a.n == 0 && bad_hs == 20, "finding 1: 20 forged handshakes get zero packets back");
  check(talk(), "session survives 20 forged handshakes");
  static pqm_gate stolen; stolen = a.gate; junk.n = 0;
  for (int i = 0; i < 20; i++) forge_hs1(&junk, &stolen, 1000 + i);
  feed_all(&b, &junk); to_a.n = 0;
  check(talk(), "session survives even if the attacker broke X25519");
  reset(); pqm_link_call(&a, 0); saved = to_b; pump();
  feed_all(&b, &saved);
  check(to_a.n == 0, "replay of the finished handshake gets no reply");
  check(talk(), "session survives the replay");
  up(); pqm_link_call(&a, 0); saved = to_b; pump(); check(talk(), "real re-handshake replaces the session");
  for (int i = 0; i < 2; i++) { pqm_link_call(&a, 0); pump(); }
  feed_all(&b, &saved); to_a.n = 0;
  check(talk(), "older recorded handshake is harmless");

  printf("Recorded calls and reboots\n");
  up(); saved.n = 0; pqm_link_call(&a, 0); saved = to_b; pump();
  boot_b(); feed_all(&b, &saved);
  check(to_a.n == 0, "recorded call is still refused after the callee reboots");
  boot_a(); pqm_link_call(&a, 0); pump();
  check(talk(), "caller can still call after both reboot");
  nv_tx[0] = 0; boot_a(); pqm_link_call(&a, 0); pump();
  check(!pqm_link_calling(&b) && pqm_link_calling(&a), "caller with a lost counter is refused");
  pqm_link_call(&a, 1797950000); pump();
  check(talk(), "and recovers by using its clock");
  reset(); nv_fail = 1;
  check(pqm_link_call(&a, 0) < 0 && to_b.n == 0, "no call goes out if the counter can't be saved");
  nv_fail = 0; pqm_link_call(&a, 0); saved = to_b; to_b.n = 0; nv_fail = 1; feed_all(&b, &saved);
  check(to_a.n == 0, "no answer goes out if the counter can't be saved");
  reset(); pqm_link_call(&a, 0); saved = to_b;
  for (int i = 0; i < 50; i++) feed_all(&b, &saved);
  check(to_a.n == 12 * (1 + PQM_MAX_RESEND), "repeating an unfinished call 50 times gets at most 5 answers");
  printf("Finding 2: retransmission is idempotent\n");
  reset(); pqm_link_call(&a, 0); saved = to_b; feed_all(&b, &saved); feed_all(&b, &saved);
  int same = to_a.n == 24;
  for (int i = 0; same && i < 12; i++) same = !memcmp(to_a.f[i].b, to_a.f[i + 12].b, to_a.f[i].n);
  check(same, "repeated HS1 gets a byte-identical HS2");
  to_b.n = 0; pump(); check(talk(), "and the session works");
  reset(); pqm_link_call(&a, 0); { queue *t = &saved; *t = to_b; to_b.n = 0; feed_all(&b, t); }
  saved = to_a; to_a.n = 0; feed_all(&a, &saved); to_b.n = 0; /* proof lost */
  check(pqm_link_secure(&a) && !pqm_link_secure(&b), "callee waits for proof when it is lost");
  pqm_link_send(&b, (const uint8_t *)"x", 1); pump();
  check(pqm_link_secure(&b) && talk(), "callee nudges the caller and recovers");

  printf("Lost pieces are resent on their own\n");
  reset(); pqm_link_call(&a, 0); saved = to_b; to_b.n = 0;
  for (int i = 0; i < saved.n; i++) if (i != 3 && i != 9) feed(&b, &saved.f[i]);
  check(to_a.n == 0, "incomplete HS1 gets no answer by itself");
  pqm_link_recall(&a); check(to_b.n == 1, "caller asks with one frame");
  junk = to_b; feed_all(&b, &junk); to_b.n = 0; check(to_a.n == 1, "callee names the gaps with one frame");
  saved = to_a; to_a.n = 0; feed_all(&a, &saved); check(to_b.n == 2, "caller resends only the 2 lost pieces");
  feed_all(&a, &saved); check(to_b.n == 2, "a repeated NEED is ignored");
  feed_all(&b, &junk); check(to_a.n == 0, "a repeated SYNC is ignored");
  { static queue t; t = to_b; to_b.n = 0; feed_all(&b, &t); }
  check(to_a.n == 12, "HS1 now complete: HS2 sent");
  saved = to_a; to_a.n = 0;
  for (int i = 0; i < saved.n; i++) if (i % 3) feed(&a, &saved.f[i]);
  check(pqm_link_answer_started(&a), "caller knows an answer is partly here");
  pqm_link_recall(&a); junk = to_b; to_b.n = 0; feed_all(&b, &junk);
  check(to_a.n == 4, "callee resends only the 4 lost pieces");
  pump(); check(talk(), "session works");
  feed_all(&b, &junk); check(to_a.n == 0, "recorded SYNC is ignored after the call");
  { frame z = junk.f[0]; z.b[8] = 200; reset(); feed(&b, &z);
    check(to_a.n == 0 && bad_hs == 1, "forged SYNC gets no answer"); }
  reset(); pqm_link_call(&a, 0); to_b.n = 0; pqm_link_recall(&a); pump();
  check(talk(), "recovers when every piece of HS1 was lost");
  reset(); pqm_link_call(&a, 0); { static queue t; t = to_b; to_b.n = 0; feed_all(&b, &t); }
  to_a.n = 0; int total = 0;
  for (int i = 0; i < 100; i++) { pqm_link_recall(&a); static queue t; t = to_b; to_b.n = 0; feed_all(&b, &t); total += to_a.n; to_a.n = 0; }
  check(total == 12 * PQM_MAX_RESEND, "100 requests in a row still hit the resend limit");
  printf("Finding 3: fragment poisoning\n");
  for (int k = 0; k < 13; k++) {
    reset(); pqm_link_call(&a, 0); saved = to_b; to_b.n = 0;
    frame p = saved.f[k]; pqm_randombytes(p.b + 8, p.n - 8);
    feed(&b, &p); feed_all(&b, &saved); pump();
    if (!pqm_link_secure(&a)) { pqm_link_recall(&a); pump(); }
    if (!pqm_link_secure(&a)) { pqm_link_recall(&a); pump(); }
    if (!talk()) { check(0, "poisoned HS1 fragment recovers on retry"); break; }
    if (k == 12) check(1, "poisoned HS1 fragment (each of 13) recovers on retry");
  }
  up(); static uint8_t big[500]; memset(big, 'x', sizeof big);
  pqm_link_send(&a, big, sizeof big); saved = to_b; to_b.n = 0; got_b[0] = 0;
  for (int i = 0; i < saved.n; i++) { frame p = saved.f[i]; p.b[p.n - 1] ^= 1; feed(&b, &p);
    p = saved.f[i]; p.b[6] ^= 1; feed(&b, &p); }
  feed_all(&b, &saved);
  check(strlen(got_b) == 500, "poisoned data frames are dropped, message still arrives");
  static uint8_t max[PQM_MAX_DATA]; memset(max, 'y', sizeof max);
  check(pqm_link_send(&a, max, sizeof max) == 32, "longest message uses 32 frames"); pump();
  check(strlen(got_b) == 599 && got_b[0] == 'y', "longest message arrives");

  printf("Finding 3: buffer exhaustion\n");
  reset(); pqm_link_call(&a, 0); saved = to_b; to_b.n = 0;
  /* Limit: until its 2nd fragment lands, a handshake tolerates 3 junk frames per real one.
     After that junk can only evict junk. A heavier flood at the start still blocks it. */
  for (int i = 0; i < saved.n; i++) {
    feed(&b, &saved.f[i]);
    for (int j = 0; j < (i < 2 ? 3 : 20); j++) { frame p = saved.f[0]; uint32_t r = rnd32(); memcpy(p.b + 2, &r, 4); feed(&b, &p); }
  }
  pump(); check(talk(), "handshake completes through 226 junk fragments");
  up(); pqm_link_send(&a, big, sizeof big); saved = to_b; pump();
  pqm_link_send(&a, big, sizeof big); static queue q2; q2 = to_b; to_b.n = 0; got_b[0] = 0;
  for (int i = 0; i < q2.n; i++) { feed(&b, &q2.f[i]); feed_all(&b, &saved); }
  check(strlen(got_b) == 500, "replayed old data frames cannot crowd out new ones");

  printf("Junk answers and simultaneous calls\n");
  reset(); pqm_link_call(&a, 0);
  { static uint8_t z[PQM_HS2_BYTES]; pqm_randombytes(z, sizeof z); send_raw(PQM_T_HS2, z, sizeof z, &junk); }
  feed_all(&a, &junk);
  check(bad_hs == 1 && pqm_link_calling(&a), "junk HS2 is noticed and ignored");
  pump(); check(talk(), "real answer still completes the call");
  int ok = 1;
  for (int i = 0; i < 20; i++) { reset(); pqm_link_call(&a, 0); pqm_link_call(&b, 0); pump();
    ok &= talk() && !pqm_link_calling(&a) && !pqm_link_calling(&b); }
  check(ok, "both sides calling at once gives one working session (20 runs)");

  printf("Impersonation\n");
  reset(); stolen = a.gate; forge_hs1(&junk, &stolen, 5); feed_all(&b, &junk);
  check(!pqm_link_secure(&b), "forged caller never becomes a session, even with stolen gate keys");
  printf(fails ? "LINK TESTS FAILED (%d)\n" : "ALL LINK TESTS PASSED (%d failures)\n", fails);
  return fails != 0;
}
