/* SPDX-License-Identifier: MIT
 * Tiny helpers so scripting languages (Python ctypes, etc.) can use pq-mesh
 * without knowing C struct layouts: they allocate opaque buffers of these sizes. */
#include "pqm_link.h"

#if defined(_WIN32)
#define PQM_EXPORT __declspec(dllexport)
#else
#define PQM_EXPORT __attribute__((visibility("default")))
#endif

PQM_EXPORT size_t pqm_ffi_identity_size(void) { return sizeof(pqm_identity); }
PQM_EXPORT size_t pqm_ffi_session_size(void) { return sizeof(pqm_session); }
PQM_EXPORT size_t pqm_ffi_reasm_size(void) { return sizeof(pqm_reasm); }
PQM_EXPORT size_t pqm_ffi_link_size(void) { return sizeof(pqm_link); }
PQM_EXPORT int pqm_ffi_version(void) { return PQM_VERSION; }

/* Deterministic identity from a 32-byte seed the caller stores. */
PQM_EXPORT int pqm_ffi_identity_from_seed(pqm_identity *id, const uint8_t seed[32]) {
  return xwing_keypair_derand(id->pk, id->sk, seed);
}
PQM_EXPORT const uint8_t *pqm_ffi_identity_pk(const pqm_identity *id) { return id->pk; }
