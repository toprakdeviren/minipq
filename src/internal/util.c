/*
 * src/internal/util.c — Secure zeroization and constant-time equality.
 *
 * Derived from LC (LibCrypto) commit 828b09597e099916baefd9f2d6be6a98e0281902.
 * Copyright (c) 2026 Ugur Toprakdeviren
 * SPDX-License-Identifier: MIT
 */

#include "internal.h"

void minipq_zeroize(void *buf, size_t len) {
    if (!buf || len == 0) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)buf;
    while (len--) {
        *p++ = 0;
    }
}

MPQ_INTERNAL int mpq_ct_eq(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    unsigned diff = 0;
    for (size_t i = 0; i < n; i++) {
        diff |= (unsigned)(pa[i] ^ pb[i]);
    }
    return (int)((diff - 1u) >> 8) & 1;
}
