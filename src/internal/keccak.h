/*
 * src/internal/keccak.h — Internal Keccak helper for proven-public sponges.
 */
#ifndef MINIPQ_INTERNAL_KECCAK_H
#define MINIPQ_INTERNAL_KECCAK_H

#include "internal.h"

static inline void mpq_keccak_public_unwiped(mpq_keccak_ctx *ctx) {
    ctx->wipe = 0;
}

#endif /* MINIPQ_INTERNAL_KECCAK_H */
