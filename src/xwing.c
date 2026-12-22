/* SPDX-License-Identifier: MIT */
#include "xwing.h"

#include <string.h>

#include "mlkem_native.h"
#include "monocypher.h"
#include "sha3.h"

#define MLKEM_PK 1184
#define MLKEM_SK 2400
#define MLKEM_CT 1088

static const uint8_t XWING_LABEL[6] = {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c}; /* "\.//^\" */

/* mlkem-native wants a symbol named randombytes(). */
int randombytes(uint8_t *out, size_t len) { return pqm_randombytes(out, len); }

typedef struct {
  uint8_t sk_m[MLKEM_SK];
  uint8_t pk_m[MLKEM_PK];
  uint8_t sk_x[32];
  uint8_t pk_x[32];
} xwing_expanded;

static int expand(xwing_expanded *e, const uint8_t seed[32]) {
  uint8_t buf[96];
  sha3_ctx_t c;
  shake256_init(&c);
  shake_update(&c, seed, 32);
  shake_xof(&c);
  shake_out(&c, buf, sizeof buf);
  int rc = mlkem_keypair_derand(e->pk_m, e->sk_m, buf); /* d || z */
  memcpy(e->sk_x, buf + 64, 32);
  crypto_x25519_public_key(e->pk_x, e->sk_x);
  crypto_wipe(buf, sizeof buf);
  crypto_wipe(&c, sizeof c);
  return rc;
}

static void combiner(uint8_t ss[32], const uint8_t ss_m[32], const uint8_t ss_x[32],
                     const uint8_t ct_x[32], const uint8_t pk_x[32]) {
  sha3_ctx_t c;
  sha3_init(&c, 32);
  sha3_update(&c, ss_m, 32);
  sha3_update(&c, ss_x, 32);
  sha3_update(&c, ct_x, 32);
  sha3_update(&c, pk_x, 32);
  sha3_update(&c, XWING_LABEL, sizeof XWING_LABEL);
  sha3_final(ss, &c);
  crypto_wipe(&c, sizeof c);
}

int xwing_keypair_derand(uint8_t pk[XWING_PK_BYTES], uint8_t sk[XWING_SK_BYTES],
                         const uint8_t seed[32]) {
  xwing_expanded e;
  int rc = expand(&e, seed);
  memcpy(pk, e.pk_m, MLKEM_PK);
  memcpy(pk + MLKEM_PK, e.pk_x, 32);
  memcpy(sk, seed, 32);
  crypto_wipe(&e, sizeof e);
  return rc;
}

int xwing_keypair(uint8_t pk[XWING_PK_BYTES], uint8_t sk[XWING_SK_BYTES]) {
  uint8_t seed[32];
  if (pqm_randombytes(seed, 32)) return -1;
  int rc = xwing_keypair_derand(pk, sk, seed);
  crypto_wipe(seed, 32);
  return rc;
}

int xwing_encaps_derand(uint8_t ct[XWING_CT_BYTES], uint8_t ss[XWING_SS_BYTES],
                        const uint8_t pk[XWING_PK_BYTES], const uint8_t eseed[64]) {
  const uint8_t *pk_m = pk, *pk_x = pk + MLKEM_PK;
  uint8_t ss_m[32], ss_x[32], ct_x[32];
  int rc = mlkem_enc_derand(ct, ss_m, pk_m, eseed);
  crypto_x25519_public_key(ct_x, eseed + 32);
  crypto_x25519(ss_x, eseed + 32, pk_x);
  memcpy(ct + MLKEM_CT, ct_x, 32);
  combiner(ss, ss_m, ss_x, ct_x, pk_x);
  crypto_wipe(ss_m, 32);
  crypto_wipe(ss_x, 32);
  return rc;
}

int xwing_encaps(uint8_t ct[XWING_CT_BYTES], uint8_t ss[XWING_SS_BYTES],
                 const uint8_t pk[XWING_PK_BYTES]) {
  uint8_t eseed[64];
  if (pqm_randombytes(eseed, 64)) return -1;
  int rc = xwing_encaps_derand(ct, ss, pk, eseed);
  crypto_wipe(eseed, 64);
  return rc;
}

int xwing_decaps(uint8_t ss[XWING_SS_BYTES], const uint8_t ct[XWING_CT_BYTES],
                 const uint8_t sk[XWING_SK_BYTES]) {
  xwing_expanded e;
  uint8_t ss_m[32], ss_x[32];
  int rc = expand(&e, sk);
  /* ML-KEM decapsulation uses implicit rejection: never "fails" on a bad ct. */
  rc |= mlkem_dec(ss_m, ct, e.sk_m);
  crypto_x25519(ss_x, e.sk_x, ct + MLKEM_CT);
  combiner(ss, ss_m, ss_x, ct + MLKEM_CT, e.pk_x);
  crypto_wipe(&e, sizeof e);
  crypto_wipe(ss_m, 32);
  crypto_wipe(ss_x, 32);
  return rc;
}

int xwing_static_dh(uint8_t out[32], const uint8_t sk[XWING_SK_BYTES],
                    const uint8_t peer_pk[XWING_PK_BYTES]) {
  xwing_expanded e;
  uint8_t any = 0;
  int rc = expand(&e, sk);
  crypto_x25519(out, e.sk_x, peer_pk + MLKEM_PK);
  crypto_wipe(&e, sizeof e);
  for (int i = 0; i < 32; i++) any |= out[i];
  return rc || !any ? -1 : 0; /* all-zero = low-order peer key */
}
