// SPDX-FileCopyrightText: 2022 Muhammad H. Ali (mali5820k)
// SPDX-License-Identifier: MIT
// Only the module under observation calls observed_{malloc,calloc,realloc}.
// Calls to free and realloc from its consumers also retire transferred storage.
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>

static void *live[512];
static unsigned calls, failures, wipes, entropy_calls;
static size_t widths[512];

static size_t locate(void *p) {
    for (size_t i = 0; i < sizeof live / sizeof live[0]; ++i)
        if (live[i] == p) return i;
    return sizeof live / sizeof live[0];
}

static void *track(void *p) {
    if (p) {
        size_t i = locate(NULL);
        if (i == sizeof live / sizeof live[0] || locate(p) != sizeof live / sizeof live[0]) _exit(91);
        live[i] = p;
    }
    return p;
}

static int fail(void) {
    const char *at = getenv("CLYTH_FAIL_MODULE_ALLOCATION");
    if (++calls == (at ? strtoul(at, NULL, 10) : 0)) {
        ++failures;
        return 1;
    }
    return 0;
}

void *observed_malloc(size_t bytes) {
    if (fail()) return NULL;
    void *p=track(malloc(bytes));
    if(p && (bytes==28 || bytes==128 || bytes==256 || bytes==264 || bytes==288 || bytes==520 || bytes==4096))
        widths[locate(p)]=bytes;
    return p;
}
void *observed_calloc(size_t count, size_t bytes) {
    if (fail()) return NULL;
    void *p=track(calloc(count,bytes));
    if(p && count==1 && (bytes==28 || bytes==128 || bytes==256 || bytes==264 || bytes==288 || bytes==520 || bytes==4096))
        widths[locate(p)]=bytes;
    return p;
}
int test_entropy(void *data, size_t len) {
    const char *at=getenv("RSA_FAIL_ENTROPY");
    if (++entropy_calls==(at ? strtoul(at,NULL,10):0)) return -1;
    // Public deterministic test RNG enables every ordinal on the same path.
    memset(data,0x39,len);
    return 0;
}

static void *resize(void *p, size_t bytes, int origin) {
    if (!bytes) _exit(92);
    size_t i = p ? locate(p) : sizeof live / sizeof live[0];
    void *next = realloc(p, bytes);
    if (next && i < sizeof live / sizeof live[0]) live[i] = next;
    else if (origin) track(next);
    return next;
}
void *observed_realloc(void *p, size_t bytes) { return fail() ? NULL : resize(p, bytes, 1); }
void *consumer_realloc(void *p, size_t bytes) { return resize(p, bytes, 0); }

void observed_free(void *p) {
    if (p) {
        size_t i = locate(p);
        if (i < sizeof live / sizeof live[0]) {
            if (widths[i]) {
                volatile unsigned char *bytes=p;
                for(size_t j=0;j<widths[i];j++) if(bytes[j]) _exit(95);
                ++wipes; widths[i]=0;
            }
            live[i]=NULL;
        }
    }
    free(p);
}

__attribute__((destructor)) static void finish(void) {
    unsigned remaining = 0;
    for (size_t i = 0; i < sizeof live / sizeof live[0]; ++i)
        if (live[i]) ++remaining;
    fprintf(stderr, "module allocations=%u injected=%u live=%u wipes=%u entropy=%u\n", calls, failures, remaining, wipes, entropy_calls);
    if (remaining) _exit(93);
}
