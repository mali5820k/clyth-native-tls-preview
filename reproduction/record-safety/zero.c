// SPDX-FileCopyrightText: 2026 Muhammad H. Ali (mali5820k)
// SPDX-License-Identifier: MIT
// Test-only extension of the repository's executable module allocator observer.
#define observed_malloc base_malloc
#define observed_calloc base_calloc
#define observed_free base_free
#include "module-allocator.c"
#undef observed_malloc
#undef observed_calloc
#undef observed_free
#include <stdint.h>
struct observed_secret { void *address; size_t length; };
static struct observed_secret secrets[64];
static unsigned secret_count, wiped;
static void *classify(void *p, size_t size, uintptr_t caller) {
    if (!p) return p;
    const char *sites = getenv("WIPE_SITES");
    while (sites && *sites) {
        char *end;
        uintptr_t address = (uintptr_t)strtoull(sites, &end, 16);
        if (address == caller) {
            if (secret_count >= 64) abort();
            secrets[secret_count++] = (struct observed_secret){p, size};
            break;
        }
        if (end == sites || !*end) break;
        sites = end + 1;
    }
    return p;
}
void *observed_malloc(size_t n) {
    return classify(base_malloc(n), n, (uintptr_t)__builtin_return_address(0));
}
void *observed_calloc(size_t n, size_t len) {
    return classify(base_calloc(n, len), n * len, (uintptr_t)__builtin_return_address(0));
}
void observed_free(void *p) {
    if (p) for (unsigned i = 0; i < secret_count; ++i) {
        if (p != secrets[i].address) continue;
        const volatile unsigned char *bytes = p;
        for (size_t j = 0; j < secrets[i].length; ++j)
            if (bytes[j]) _exit(95);
        secrets[i].address = NULL;
        ++wiped;
        break;
    }
    base_free(p);
}
__attribute__((destructor)) static void report_zeros(void) {
    fprintf(stderr, "secret allocated=%u wiped=%u\n", secret_count, wiped);
    if (secret_count != wiped) _exit(96);
}
