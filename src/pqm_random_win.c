/* SPDX-License-Identifier: MIT
 * Windows RNG backend (BCryptGenRandom, system-preferred CSPRNG). */
#include <windows.h>
#include <bcrypt.h>
#include "xwing.h"
int pqm_randombytes(uint8_t *out, size_t len) {
  while (len) {
    ULONG n = len > 0x7fffffff ? 0x7fffffff : (ULONG)len;
    if (BCryptGenRandom(NULL, out, n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return -1;
    out += n; len -= n;
  }
  return 0;
}
