/* SPDX-License-Identifier: MIT
 * Timing + airtime budget. Real-hardware numbers come from running this on the target. */
#include <stdio.h>
#include <time.h>
#include "pqm.h"
static double now(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec*1e3+t.tv_nsec/1e6; }
int main(void){
  static pqm_identity a,b; static pqm_session sa,sb; static uint8_t hs1[PQM_HS1_BYTES],hs2[PQM_HS2_BYTES];
  pqm_identity_new(&a); pqm_identity_new(&b);
  static pqm_gate ga,gb; pqm_gate_init(&ga,&a,b.pk); pqm_gate_init(&gb,&b,a.pk);
  const int N=20; double t0=now();
  for(int i=0;i<N;i++){ pqm_initiate(&sa,&a,b.pk,&ga,i+1,hs1); pqm_respond(&sb,&b,a.pk,&gb,hs1,hs2); pqm_finish(&sa,&ga,hs2); }
  double ms=(now()-t0)/N;
  int f1=(PQM_HS1_BYTES+PQM_CHUNK-1)/PQM_CHUNK, f2=(PQM_HS2_BYTES+PQM_CHUNK-1)/PQM_CHUNK;
  int bytes=PQM_HS1_BYTES+PQM_HS2_BYTES+(f1+f2)*PQM_FRAME_HDR;
  printf("full mutual handshake (both sides, CPU): %.2f ms\n",ms);
  printf("handshake on air: HS1 %d B in %d packets, HS2 %d B in %d packets, total %d B\n",
         PQM_HS1_BYTES,f1,PQM_HS2_BYTES,f2,bytes);
  /* Meshtastic presets: approximate LoRa bit rates */
  struct {const char*n; double bps;} p[]={{"ShortFast",10940},{"MediumFast",3520},{"LongFast",1070}};
  for(int i=0;i<3;i++) printf("  ~%.0f s at %s's raw bit rate (%.2f kbps), before Meshtastic overhead, hops and retries\n",bytes*8/p[i].bps,p[i].n,p[i].bps/1000);
  printf("per-message overhead after handshake: %d bytes\n",PQM_DATA_OVERHEAD);
  return 0;
}
