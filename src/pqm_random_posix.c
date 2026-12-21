/* SPDX-License-Identifier: MIT
 * POSIX RNG backend (Linux / PureOS / Librem 5). The ESP32 port swaps this for esp_fill_random(). */
#include <sys/random.h>
#include <errno.h>
#include "xwing.h"
int pqm_randombytes(uint8_t *out, size_t len) {
  while (len) {
    ssize_t n = getrandom(out, len, 0);
    if (n < 0) { if (errno == EINTR) continue; return -1; }
    out += n; len -= (size_t)n;
  }
  return 0;
}
