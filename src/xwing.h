/*
 * X-Wing hybrid KEM (ML-KEM-768 + X25519), per draft-connolly-cfrg-xwing-kem-11.
 * Thin glue over audited building blocks:
 *   - mlkem-native (ML-KEM-768, FIPS 203)
 *   - Monocypher   (X25519)
 *   - tiny_sha3    (SHA3-256 / SHAKE256)
 * No new cryptography is defined here.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef PQM_XWING_H
#define PQM_XWING_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define XWING_SK_BYTES 32   /* decapsulation key = 32-byte seed   */
#define XWING_PK_BYTES 1216 /* ML-KEM-768 pk (1184) || X25519 (32) */
#define XWING_CT_BYTES 1120 /* ML-KEM-768 ct (1088) || X25519 (32) */
#define XWING_SS_BYTES 32

/* Deterministic variants (used by tests and by callers that supply randomness). */
int xwing_keypair_derand(uint8_t pk[XWING_PK_BYTES], uint8_t sk[XWING_SK_BYTES],
                         const uint8_t seed[32]);
int xwing_encaps_derand(uint8_t ct[XWING_CT_BYTES], uint8_t ss[XWING_SS_BYTES],
                        const uint8_t pk[XWING_PK_BYTES], const uint8_t eseed[64]);

/* Randomized variants (use the platform RNG, see pqm_random.c). */
int xwing_keypair(uint8_t pk[XWING_PK_BYTES], uint8_t sk[XWING_SK_BYTES]);
int xwing_encaps(uint8_t ct[XWING_CT_BYTES], uint8_t ss[XWING_SS_BYTES],
                 const uint8_t pk[XWING_PK_BYTES]);

int xwing_decaps(uint8_t ss[XWING_SS_BYTES], const uint8_t ct[XWING_CT_BYTES],
                 const uint8_t sk[XWING_SK_BYTES]);

/* Platform RNG hook: return 0 on success. */
int pqm_randombytes(uint8_t *out, size_t len);

/* Static-static X25519 between two X-Wing identities (raw; feed it to a KDF). X-Wing
   itself only ever does ephemeral-static X25519, so this value never appears there. */
int xwing_static_dh(uint8_t out[32], const uint8_t sk[XWING_SK_BYTES],
                    const uint8_t peer_pk[XWING_PK_BYTES]);

#ifdef __cplusplus
}
#endif
#endif
