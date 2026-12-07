// SPDX-FileCopyrightText: 2026 Muhammad H. Ali
// SPDX-License-Identifier: MIT
// Private test-link instrumentation, restricted to the P-256 module's allocations.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
typedef struct { void *address; size_t wipe; } Entry;
static Entry tracked[64];
static unsigned calls, failed, wipes, entropy_calls;
static int slot(void *p) {
    for (int i=0;i<64;i++) if (tracked[i].address==p) return i;
    return -1;
}
static void *keep(void *p,size_t wipe) {
    if (p) {
        int i=slot(NULL);
        if (i<0 || slot(p)>=0) _exit(91);
        tracked[i]=(Entry){p,wipe};
    }
    return p;
}
static int reject(void) {
    unsigned at=(unsigned)strtoul(getenv("P256_FAIL_ALLOC"),NULL,10);
    if (++calls!=at) return 0;
    ++failed;
    return 1;
}
static size_t protected_size(size_t n) { return n==32 || n==64 || n==1800?n:0; }
void *tested_malloc(size_t n) { return reject()?NULL:keep(malloc(n),protected_size(n)); }
void *tested_calloc(size_t n,size_t s) {
    if (reject()) return NULL;
    return keep(calloc(n,s),n==1?protected_size(s):0);
}
static void *resize(void *p,size_t n,int source) {
    int i=p?slot(p):-1;
    void *q=realloc(p,n);
    if(q && i>=0) tracked[i].address=q;
    else if (q && source) keep(q,0);
    return q;
}
void *tested_realloc(void *p,size_t n) { return reject()?NULL:resize(p,n,1); }
void *customer_realloc(void *p,size_t n) { return resize(p,n,0); }
void tested_free(void *p) {
    int i=p?slot(p):-1;
    if (i>=0) {
        if (tracked[i].wipe) {
            volatile unsigned char *q=p;
            for (size_t j=0;j<tracked[i].wipe;j++) if(q[j]) _exit(92);
            ++wipes;
        }
        tracked[i]=(Entry){0};
    }
    free(p);
}
int tested_entropy(void *p,size_t n) {
    const char *mode=getenv("P256_ENTROPY");
    ++entropy_calls;
    if (!strcmp(mode,"fail")) return -1;
    unsigned char value=0x39;
    if (!strcmp(mode,"zero") || (!strcmp(mode,"retry") && entropy_calls==1)) value=0;
    if (!strcmp(mode,"high")) value=255;
    memset(p,value,n);
    return 0;
}
__attribute__((destructor)) static void check(void) {
    for (int i=0;i<64;i++) if (tracked[i].address) _exit(93);
    fprintf(stderr,"allocations=%u failed=%u wiped=%u entropy=%u live=0\n",calls,failed,wipes,entropy_calls);
}
