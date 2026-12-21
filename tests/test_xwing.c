/* SPDX-License-Identifier: MIT */
#include <stdio.h>
#include <string.h>
#include "xwing.h"
#include "xwing_vectors.h"
static void unhex(uint8_t *o, const char *h, size_t n){ for(size_t i=0;i<n;i++){unsigned x; sscanf(h+2*i,"%2x",&x); o[i]=(uint8_t)x;} }
int main(void){
  int fails=0;
  for(int i=0;i<XWING_NVEC;i++){
    const xwing_vec *t=&XWING_VECS[i];
    uint8_t seed[32],eseed[64],pk[XWING_PK_BYTES],sk[32],ct[XWING_CT_BYTES],ss[32],ss2[32];
    uint8_t epk[XWING_PK_BYTES],ect[XWING_CT_BYTES],ess[32];
    unhex(seed,t->seed,32); unhex(eseed,t->eseed,64);
    unhex(epk,t->pk,sizeof epk); unhex(ect,t->ct,sizeof ect); unhex(ess,t->ss,32);
    xwing_keypair_derand(pk,sk,seed);
    xwing_encaps_derand(ct,ss,pk,eseed);
    xwing_decaps(ss2,ct,sk);
    int ok = !memcmp(pk,epk,sizeof pk) && !memcmp(ct,ect,sizeof ct) && !memcmp(ss,ess,32) && !memcmp(ss2,ess,32);
    printf("X-Wing IETF vector %d: %s\n",i,ok?"PASS":"FAIL"); fails+=!ok;
  }
  /* randomized round trip + tamper check */
  for(int i=0;i<20;i++){
    uint8_t pk[XWING_PK_BYTES],sk[32],ct[XWING_CT_BYTES],a[32],b[32];
    xwing_keypair(pk,sk); xwing_encaps(ct,a,pk); xwing_decaps(b,ct,sk);
    if(memcmp(a,b,32)){fails++;printf("roundtrip %d FAIL\n",i);}
    ct[i*37%XWING_CT_BYTES]^=1; xwing_decaps(b,ct,sk);
    if(!memcmp(a,b,32)){fails++;printf("tamper %d FAIL\n",i);}
  }
  printf("random round-trips + tamper rejection: %s\n", fails?"FAIL":"PASS");
  return fails?1:0;
}
