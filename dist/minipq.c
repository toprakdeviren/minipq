/*
 * dist/minipq.c — Amalgamated 2-file distribution of minipq v0.1.
 * GENERATED FILE — DO NOT EDIT DIRECTLY. Edit include/ and src/ and run `make dist`.
 *
 * FIPS 203 (ML-KEM-512/768/1024) · FIPS 204 (ML-DSA-44/65/87)
 * An open-source engineering project from SML (https://sml.chat).
 * Derived from LC (LibCrypto) commit 828b09597e099916baefd9f2d6be6a98e0281902.
 * Copyright (c) 2026 Ugur Toprakdeviren
 * SPDX-License-Identifier: MIT
 */

#define MINIPQ_AMALGAMATED 1
#include "minipq.h"
#include <string.h>

/*
 * src/internal/internal.h — Internal declarations for modular minipq builds.
 * Not part of the public API; in dist/minipq.c all internal symbols are static.
 */

#ifdef MINIPQ_AMALGAMATED
#  define MPQ_INTERNAL static
#else
#  if defined(__GNUC__) || defined(__clang__)
#    define MPQ_INTERNAL __attribute__((visibility("hidden")))
#  else
#    define MPQ_INTERNAL
#  endif
#endif

/* Constant-time byte equality (returns 1 if equal, 0 otherwise). */
MPQ_INTERNAL int mpq_ct_eq(const void *a, const void *b, size_t n);

/* Internal FIPS 202 (SHA-3 / SHAKE) */
#define MPQ_SHA3_256_DIGEST_SIZE 32
#define MPQ_SHA3_512_DIGEST_SIZE 64
#define MPQ_SHAKE128_RATE        168
#define MPQ_SHAKE256_RATE        136

typedef struct {
    uint64_t state[25];
    size_t   pos;
    size_t   rate;
    uint8_t  domain;
    uint8_t  squeezing;
    uint8_t  wipe;
} mpq_keccak_ctx;

MPQ_INTERNAL void mpq_sha3_256(uint8_t out[32], const void *data, size_t len);
MPQ_INTERNAL void mpq_sha3_512(uint8_t out[64], const void *data, size_t len);
MPQ_INTERNAL void mpq_shake128_init(mpq_keccak_ctx *ctx);
MPQ_INTERNAL void mpq_shake128_absorb(mpq_keccak_ctx *ctx, const void *data, size_t len);
MPQ_INTERNAL void mpq_shake128_finalize(mpq_keccak_ctx *ctx);
MPQ_INTERNAL void mpq_shake128_squeeze(mpq_keccak_ctx *ctx, void *out, size_t len);
MPQ_INTERNAL void mpq_shake256_init(mpq_keccak_ctx *ctx);
MPQ_INTERNAL void mpq_shake256_absorb(mpq_keccak_ctx *ctx, const void *data, size_t len);
MPQ_INTERNAL void mpq_shake256_finalize(mpq_keccak_ctx *ctx);
MPQ_INTERNAL void mpq_shake256_squeeze(mpq_keccak_ctx *ctx, void *out, size_t len);

/* Internal FIPS 203 (ML-KEM-512 / 768 / 1024) */
MPQ_INTERNAL void mpq_kem512_keypair_derand(uint8_t pk[800], uint8_t sk[1632], const uint8_t d[32], const uint8_t z[32]);
MPQ_INTERNAL void mpq_kem512_encaps_derand(uint8_t ct[768], uint8_t ss[32], const uint8_t pk[800], const uint8_t m[32]);
MPQ_INTERNAL int  mpq_kem512_decaps(uint8_t ss[32], const uint8_t ct[768], const uint8_t sk[1632]);
MPQ_INTERNAL int  mpq_kem512_check_ek(const uint8_t ek[800]);
MPQ_INTERNAL int  mpq_kem512_check_dk(const uint8_t dk[1632]);

MPQ_INTERNAL void mpq_kem768_keypair_derand(uint8_t pk[1184], uint8_t sk[2400], const uint8_t d[32], const uint8_t z[32]);
MPQ_INTERNAL void mpq_kem768_encaps_derand(uint8_t ct[1088], uint8_t ss[32], const uint8_t pk[1184], const uint8_t m[32]);
MPQ_INTERNAL int  mpq_kem768_decaps(uint8_t ss[32], const uint8_t ct[1088], const uint8_t sk[2400]);
MPQ_INTERNAL int  mpq_kem768_check_ek(const uint8_t ek[1184]);
MPQ_INTERNAL int  mpq_kem768_check_dk(const uint8_t dk[2400]);

MPQ_INTERNAL void mpq_kem1024_keypair_derand(uint8_t pk[1568], uint8_t sk[3168], const uint8_t d[32], const uint8_t z[32]);
MPQ_INTERNAL void mpq_kem1024_encaps_derand(uint8_t ct[1568], uint8_t ss[32], const uint8_t pk[1568], const uint8_t m[32]);
MPQ_INTERNAL int  mpq_kem1024_decaps(uint8_t ss[32], const uint8_t ct[1568], const uint8_t sk[3168]);
MPQ_INTERNAL int  mpq_kem1024_check_ek(const uint8_t ek[1568]);
MPQ_INTERNAL int  mpq_kem1024_check_dk(const uint8_t dk[3168]);

/* Internal FIPS 204 (ML-DSA-44 / 65 / 87) */
MPQ_INTERNAL void mpq_dsa44_keypair_derand(uint8_t pk[1312], uint8_t sk[2560], const uint8_t seed[32]);
MPQ_INTERNAL int  mpq_dsa44_sign_derand(uint8_t sig[2420], const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, const uint8_t sk[2560], const uint8_t rnd[32]);
MPQ_INTERNAL int  mpq_dsa44_verify(const uint8_t sig[2420], const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, const uint8_t pk[1312]);

MPQ_INTERNAL void mpq_dsa65_keypair_derand(uint8_t pk[1952], uint8_t sk[4032], const uint8_t seed[32]);
MPQ_INTERNAL int  mpq_dsa65_sign_derand(uint8_t sig[3309], const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, const uint8_t sk[4032], const uint8_t rnd[32]);
MPQ_INTERNAL int  mpq_dsa65_verify(const uint8_t sig[3309], const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, const uint8_t pk[1952]);

MPQ_INTERNAL void mpq_dsa87_keypair_derand(uint8_t pk[2592], uint8_t sk[4896], const uint8_t seed[32]);
MPQ_INTERNAL int  mpq_dsa87_sign_derand(uint8_t sig[4627], const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, const uint8_t sk[4896], const uint8_t rnd[32]);
MPQ_INTERNAL int  mpq_dsa87_verify(const uint8_t sig[4627], const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, const uint8_t pk[2592]);


/* Constant-time helpers (internal only; not exposed in the public header).
 *
 * mpq_ct_barrier_u32: hides a value from compiler value-range analysis. If a
 * mask derived from secret data (0 or ~0) is used directly, an optimizer may
 * deduce that the operation is a no-op when mask == 0 and emit a secret-
 * dependent conditional branch (e.g., tbz on arm64 or andl+je on x86_64 at
 * -O3 / -flto). Passing the mask through this barrier prevents such branch
 * generation across GCC and Clang optimization levels.
 *
 * GCC/Clang: empty inline asm ("+r") emits no instructions and only breaks
 * value propagation. Other compilers fall back to a volatile round-trip. */
#if defined(__GNUC__) || defined(__clang__)
static inline uint32_t mpq_ct_barrier_u32(uint32_t x) {
    __asm__("" : "+r"(x));
    return x;
}

#else
static inline uint32_t mpq_ct_barrier_u32(uint32_t x) {
    volatile uint32_t v = x;
    return v;
}

#endif

/* Map bit (0 or 1) to 0x00 or 0xff, opaque to the optimizer. */
static inline uint8_t mpq_ct_mask8(uint32_t bit) {
    return (uint8_t)mpq_ct_barrier_u32(0u - (bit & 1u));
}

/*
 * src/internal/keccak.h — Internal Keccak helper for proven-public sponges.
 */

static inline void mpq_keccak_public_unwiped(mpq_keccak_ctx *ctx) {
    ctx->wipe = 0;
}

/*
 * src/internal/util.c — Secure zeroization and constant-time equality.
 *
 * Derived from LC (LibCrypto) commit 828b09597e099916baefd9f2d6be6a98e0281902.
 * Copyright (c) 2026 Ugur Toprakdeviren
 * SPDX-License-Identifier: MIT
 */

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

/**
 * @file sha3.c
 * @brief SHA-3 and SHAKE (Keccak) implementation for libCrypto.
 *
 * This file contains the implementation of the SHA-3 hash functions
 * and the SHAKE extendable-output functions (XOF) as described in FIPS 202.
 *
 * @author Ugur Toprakdeviren
 * @date 2026-04-30
 */

/**
 * @brief Performs a 64-bit left rotation.
 */
#define MPQ_ROL64(x, n) (((x) << ((n) & 63)) | ((x) >> ((64 - (n)) & 63)))

#if defined(_MSC_VER)
#  define MPQ_KECCAK_RESTRICT __restrict
#else
#  define MPQ_KECCAK_RESTRICT restrict
#endif

#if defined(__GNUC__) || defined(__clang__)
#  define MPQ_KECCAK_NOINLINE __attribute__((noinline))
#elif defined(_MSC_VER)
#  define MPQ_KECCAK_NOINLINE __declspec(noinline)
#else
#  define MPQ_KECCAK_NOINLINE
#endif

/**
 * @brief Keccak round constants (MPQ_KECCAK_RC).
 */
static const uint64_t MPQ_KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL,
    0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL,
    0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL,
    0x0000000080000001ULL, 0x8000000080008008ULL
};

/**
 * @brief Keccak Rho rotation offsets.
 */
static const int MPQ_KECCAK_RHO[25] = {
     0,  1, 62, 28, 27,
    36, 44,  6, 55, 20,
     3, 10, 43, 25, 39,
    41, 45, 15, 21,  8,
    18,  2, 61, 56, 14
};

/**
 * @brief Explicit Katman-1 permutation workspace (280 bytes: b_temp, c_xor, d_xor).
 *
 * When ctx->wipe != 0 (the default for all public SHA3/SHAKE calls and all
 * internal secret/candidate sponges), each phase (absorb / finalize / squeeze)
 * reuses one caller-frame workspace across its block loop and wipes all three
 * temporary arrays once via minipq_zeroize before returning (B20).
 */
typedef struct {
    uint64_t b_temp[25];
    uint64_t c_xor[5];
    uint64_t d_xor[5];
} mpq_keccak_ws;

/**
 * @brief Fast register-local Keccak-f[1600] for proven-public internal sponges.
 */
MPQ_KECCAK_NOINLINE
static void mpq_keccak_f(uint64_t state[25]) {
    uint64_t b_temp[25];
    for (int round = 0; round < 24; round++) {
        uint64_t c_xor[5], d_xor[5];

        /* Theta step */
        for (int x = 0; x < 5; x++) {
            c_xor[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for (int x = 0; x < 5; x++) {
            d_xor[x] = c_xor[(x + 4) % 5] ^ MPQ_ROL64(c_xor[(x + 1) % 5], 1);
        }
        for (int i = 0; i < 25; i++) {
            state[i] ^= d_xor[i % 5];
        }

        /* Rho and Pi steps */
        for (int y = 0; y < 5; y++) {
            for (int x = 0; x < 5; x++) {
                int new_y = (2 * x + 3 * y) % 5;
                b_temp[y + 5 * new_y] = MPQ_ROL64(state[x + 5 * y], MPQ_KECCAK_RHO[x + 5 * y]);
            }
        }

        /* Chi step */
        for (int y = 0; y < 5; y++) {
            for (int x = 0; x < 5; x++) {
                state[x + 5 * y] = b_temp[x + 5 * y] ^
                                   ((~b_temp[((x + 1) % 5) + 5 * y]) & b_temp[((x + 2) % 5) + 5 * y]);
            }
        }

        /* Iota step */
        state[0] ^= MPQ_KECCAK_RC[round];
    }
}

/**
 * @brief Keccak-f[1600] operating on an explicit caller-owned workspace.
 */
MPQ_KECCAK_NOINLINE
static void mpq_keccak_f_ws(uint64_t * MPQ_KECCAK_RESTRICT state,
                        mpq_keccak_ws * MPQ_KECCAK_RESTRICT ws) {
    for (int round = 0; round < 24; round++) {
        /* Theta step */
        for (int x = 0; x < 5; x++) {
            ws->c_xor[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for (int x = 0; x < 5; x++) {
            ws->d_xor[x] = ws->c_xor[(x + 4) % 5] ^ MPQ_ROL64(ws->c_xor[(x + 1) % 5], 1);
        }
        for (int i = 0; i < 25; i++) {
            state[i] ^= ws->d_xor[i % 5];
        }

        /* Rho and Pi steps */
        for (int y = 0; y < 5; y++) {
            for (int x = 0; x < 5; x++) {
                int new_y = (2 * x + 3 * y) % 5;
                ws->b_temp[y + 5 * new_y] = MPQ_ROL64(state[x + 5 * y], MPQ_KECCAK_RHO[x + 5 * y]);
            }
        }

        /* Chi step */
        for (int y = 0; y < 5; y++) {
            for (int x = 0; x < 5; x++) {
                state[x + 5 * y] = ws->b_temp[x + 5 * y] ^
                                   ((~ws->b_temp[((x + 1) % 5) + 5 * y]) & ws->b_temp[((x + 2) % 5) + 5 * y]);
            }
        }

        /* Iota step */
        state[0] ^= MPQ_KECCAK_RC[round];
    }
}

/**
 * @brief Loads a 64-bit word from memory in little-endian format.
 */
static uint64_t load_le64(const uint8_t *src) {
    return ((uint64_t)src[0])       | ((uint64_t)src[1] <<  8) |
           ((uint64_t)src[2] << 16) | ((uint64_t)src[3] << 24) |
           ((uint64_t)src[4] << 32) | ((uint64_t)src[5] << 40) |
           ((uint64_t)src[6] << 48) | ((uint64_t)src[7] << 56);
}

/**
 * @brief Initializes the Keccak context (defaults to ctx->wipe = 1; B20).
 */
static void mpq_keccak_init(mpq_keccak_ctx *ctx, size_t rate, uint8_t domain) {
    memset(ctx->state, 0, sizeof(ctx->state));
    ctx->pos       = 0;
    ctx->rate      = rate;
    ctx->domain    = domain;
    ctx->squeezing = 0;
    ctx->wipe      = 1;
}

/**
 * @brief XORs a single byte into the Keccak state.
 */
static void state_xor_byte(uint64_t state[25], size_t pos, uint8_t value) {
    size_t lane = pos / 8;
    size_t bit  = (pos % 8) * 8;
    state[lane] ^= ((uint64_t)value) << bit;
}

/**
 * @brief Extracts a single byte from the Keccak state.
 */
static uint8_t state_get_byte(const uint64_t state[25], size_t pos) {
    size_t lane = pos / 8;
    size_t bit  = (pos % 8) * 8;
    return (uint8_t)(state[lane] >> bit);
}

/**
 * @brief Absorbs data into the sponge using an optional explicit workspace.
 */
static void keccak_absorb_with_ws(mpq_keccak_ctx *ctx, const uint8_t *data, size_t len,
                                  mpq_keccak_ws *ws) {
    int used_ws = 0;
    while (len > 0) {
        size_t available = ctx->rate - ctx->pos;
        size_t take = (available < len) ? available : len;

        if (ctx->pos == 0 && take == ctx->rate) {
            for (size_t i = 0; i < ctx->rate; i += 8) {
                ctx->state[i / 8] ^= load_le64(data + i);
            }
        } else {
            for (size_t i = 0; i < take; i++) {
                state_xor_byte(ctx->state, ctx->pos + i, data[i]);
            }
        }

        ctx->pos += take;
        data += take;
        len  -= take;

        if (ctx->pos == ctx->rate) {
            if (ws != NULL) {
                mpq_keccak_f_ws(ctx->state, ws);
                used_ws = 1;
            } else {
                mpq_keccak_f(ctx->state);
            }
            ctx->pos = 0;
        }
    }
    if (used_ws) {
        minipq_zeroize(ws, sizeof(*ws));
    }
}

static void mpq_keccak_absorb(mpq_keccak_ctx *ctx, const uint8_t *data, size_t len) {
    if (ctx->wipe) {
        mpq_keccak_ws ws;
        keccak_absorb_with_ws(ctx, data, len, &ws);
    } else {
        keccak_absorb_with_ws(ctx, data, len, NULL);
    }
}

/**
 * @brief Finalizes the absorption phase (padding) using an optional explicit workspace.
 */
static void keccak_finalize_with_ws(mpq_keccak_ctx *ctx, mpq_keccak_ws *ws) {
    /* Second call is a no-op; padding is applied only once. */
    if (ctx->squeezing)
        return;
    state_xor_byte(ctx->state, ctx->pos, ctx->domain);
    state_xor_byte(ctx->state, ctx->rate - 1, 0x80);
    if (ws != NULL) {
        mpq_keccak_f_ws(ctx->state, ws);
        minipq_zeroize(ws, sizeof(*ws));
    } else {
        mpq_keccak_f(ctx->state);
    }
    ctx->pos = 0;
    ctx->squeezing = 1;
}

static void mpq_keccak_finalize(mpq_keccak_ctx *ctx) {
    if (ctx->wipe) {
        mpq_keccak_ws ws;
        keccak_finalize_with_ws(ctx, &ws);
    } else {
        keccak_finalize_with_ws(ctx, NULL);
    }
}

/**
 * @brief Squeezes data from the sponge using an optional explicit workspace.
 */
static void keccak_squeeze_with_ws(mpq_keccak_ctx *ctx, uint8_t *out, size_t len,
                                   mpq_keccak_ws *ws) {
    /* Auto-finalize on first squeeze if not finalized yet. */
    if (!ctx->squeezing)
        keccak_finalize_with_ws(ctx, ws);
    int used_ws = 0;
    while (len > 0) {
        if (ctx->pos == ctx->rate) {
            if (ws != NULL) {
                mpq_keccak_f_ws(ctx->state, ws);
                used_ws = 1;
            } else {
                mpq_keccak_f(ctx->state);
            }
            ctx->pos = 0;
        }
        size_t available = ctx->rate - ctx->pos;
        size_t take = (available < len) ? available : len;

        for (size_t i = 0; i < take; i++) {
            out[i] = state_get_byte(ctx->state, ctx->pos + i);
        }
        ctx->pos += take;
        out      += take;
        len      -= take;
    }
    if (used_ws) {
        minipq_zeroize(ws, sizeof(*ws));
    }
}

static void mpq_keccak_squeeze(mpq_keccak_ctx *ctx, uint8_t *out, size_t len) {
    if (ctx->wipe) {
        mpq_keccak_ws ws;
        keccak_squeeze_with_ws(ctx, out, len, &ws);
    } else {
        keccak_squeeze_with_ws(ctx, out, len, NULL);
    }
}

/**
 * @brief One-shot SHA3-256 on caller-provided context and workspace.
 */
static void sha3_256_with_ws(uint8_t out[MPQ_SHA3_256_DIGEST_SIZE],
                             const void *data, size_t len,
                             mpq_keccak_ctx *ctx, mpq_keccak_ws *ws) {
    mpq_keccak_init(ctx, 136, 0x06);
    keccak_absorb_with_ws(ctx, (const uint8_t *)data, len, ws);
    keccak_finalize_with_ws(ctx, ws);
    keccak_squeeze_with_ws(ctx, out, MPQ_SHA3_256_DIGEST_SIZE, ws);
    minipq_zeroize(ctx, sizeof(*ctx));
}

MPQ_INTERNAL void mpq_sha3_256(uint8_t out[MPQ_SHA3_256_DIGEST_SIZE], const void *data, size_t len) {
    mpq_keccak_ctx ctx;
    mpq_keccak_ws ws;
    sha3_256_with_ws(out, data, len, &ctx, &ws);
}

/**
 * @brief One-shot SHA3-512 on caller-provided context and workspace.
 */
static void sha3_512_with_ws(uint8_t out[MPQ_SHA3_512_DIGEST_SIZE],
                             const void *data, size_t len,
                             mpq_keccak_ctx *ctx, mpq_keccak_ws *ws) {
    mpq_keccak_init(ctx, 72, 0x06);
    keccak_absorb_with_ws(ctx, (const uint8_t *)data, len, ws);
    keccak_finalize_with_ws(ctx, ws);
    keccak_squeeze_with_ws(ctx, out, MPQ_SHA3_512_DIGEST_SIZE, ws);
    minipq_zeroize(ctx, sizeof(*ctx));
}

MPQ_INTERNAL void mpq_sha3_512(uint8_t out[MPQ_SHA3_512_DIGEST_SIZE], const void *data, size_t len) {
    mpq_keccak_ctx ctx;
    mpq_keccak_ws ws;
    sha3_512_with_ws(out, data, len, &ctx, &ws);
}

/**
 * @brief Initializes a SHAKE-128 XOF context (rate = 168, domain = 0x1f).
 */
MPQ_INTERNAL void mpq_shake128_init(mpq_keccak_ctx *ctx) {
    mpq_keccak_init(ctx, MPQ_SHAKE128_RATE, 0x1f);
}

/**
 * @brief Absorbs message bytes into a SHAKE-128 context (before finalize).
 */
MPQ_INTERNAL void mpq_shake128_absorb(mpq_keccak_ctx *ctx, const void *data, size_t len) {
    mpq_keccak_absorb(ctx, (const uint8_t *)data, len);
}

/**
 * @brief Finalizes the absorb phase, switching the context to squeeze mode.
 */
MPQ_INTERNAL void mpq_shake128_finalize(mpq_keccak_ctx *ctx) {
    mpq_keccak_finalize(ctx);
}

/**
 * @brief Squeezes @p len bytes of XOF output. May be called multiple times.
 */
MPQ_INTERNAL void mpq_shake128_squeeze(mpq_keccak_ctx *ctx, void *out, size_t len) {
    mpq_keccak_squeeze(ctx, (uint8_t *)out, len);
}

/**
 * @brief Initializes a SHAKE-256 XOF context (rate = 136, domain = 0x1f).
 */
MPQ_INTERNAL void mpq_shake256_init(mpq_keccak_ctx *ctx) {
    mpq_keccak_init(ctx, MPQ_SHAKE256_RATE, 0x1f);
}

/**
 * @brief Absorbs message bytes into a SHAKE-256 context (before finalize).
 */
MPQ_INTERNAL void mpq_shake256_absorb(mpq_keccak_ctx *ctx, const void *data, size_t len) {
    mpq_keccak_absorb(ctx, (const uint8_t *)data, len);
}

/**
 * @brief Finalizes the absorb phase of a SHAKE-256 context.
 */
MPQ_INTERNAL void mpq_shake256_finalize(mpq_keccak_ctx *ctx) {
    mpq_keccak_finalize(ctx);
}

/**
 * @brief Squeezes @p len bytes of SHAKE-256 output. May be called multiple times.
 */
MPQ_INTERNAL void mpq_shake256_squeeze(mpq_keccak_ctx *ctx, void *out, size_t len) {
    mpq_keccak_squeeze(ctx, (uint8_t *)out, len);
}

/*
 * Private ML-KEM arithmetic, encoding, and sampling primitives.
 * Shared by the parameter-set implementation template.
 */

#define KEM_N            256
#define KEM_Q            3329
#define KEM_QINV         62209
#define KEM_SYMBYTES     32
#define KEM_POLYBYTES    (KEM_N * 12 / 8)

/**
 * @brief A degree-255 polynomial over Z_q with signed 16-bit coefficients.
 */
typedef struct {
    int16_t coeffs[KEM_N];
} mpq_kem_poly;

/**
 * @brief NTT twiddle factors in Montgomery domain.
 *
 * @c mpq_kem_ZETAS[i] = zeta^BitRev7(i) * R mod q, signed in [-q/2, q/2),
 * with zeta = 17 and R = 2^16 (the Montgomery radix).
 */
static const int16_t mpq_kem_ZETAS[128] = {
    -1044,  -758,  -359, -1517,  1493,  1422,   287,   202,
     -171,   622,  1577,   182,   962, -1202, -1474,  1468,
      573, -1325,   264,   383,  -829,  1458, -1602,  -130,
     -681,  1017,   732,   608, -1542,   411,  -205, -1571,
     1223,   652,  -552,  1015, -1293,  1491,  -282, -1544,
      516,    -8,  -320,  -666, -1618, -1162,   126,  1469,
     -853,   -90,  -271,   830,   107, -1421,  -247,  -951,
     -398,   961, -1508,  -725,   448, -1065,   677, -1275,
    -1103,   430,   555,   843, -1251,   871,  1550,   105,
      422,   587,   177,  -235,  -291,  -460,  1574,  1653,
     -246,   778,  1159,  -147,  -777,  1483,  -602,  1119,
    -1590,   644,  -872,   349,   418,   329,  -156,   -75,
      817,  1097,   603,   610,  1322, -1285, -1465,   384,
    -1215,  -136,  1218, -1335,  -874,   220, -1187, -1659,
    -1185, -1530, -1278,   794, -1510,  -854,  -870,   478,
     -108,  -308,   996,   991,   958, -1460,  1522,  1628
};

/* ========================================================================
 *  Modular reduction primitives
 * ====================================================================== */

/**
 * @brief Montgomery reduction: returns @c (a / R) mod q in [-q, q).
 *
 * Used to bring partial products of NTT butterflies and mpq_kem_basemul back
 * into a manageable range.
 *
 * @param a 32-bit signed integer to reduce.
 */
static int16_t mpq_kem_montgomery_reduce(int32_t a) {
    int16_t t = (int16_t)((int16_t)a * (int16_t)KEM_QINV);
    t = (int16_t)((a - (int32_t)t * KEM_Q) >> 16);
    return t;
}

/**
 * @brief Barrett reduction: returns a representative of @c a mod q in (-q/2, q/2].
 *
 * Used to keep coefficients small after NTT and additions, when no
 * Montgomery factor is involved.
 */
static int16_t mpq_kem_barrett_reduce(int16_t a) {
    /* Precomputed floor((2^26 + q/2) / q); avoids division even at -O0. */
    const int16_t v = 20159;
    int16_t t = (int16_t)(((int32_t)v * a + (1 << 25)) >> 26);
    return (int16_t)(a - (int32_t)t * KEM_Q);
}

/**
 * @brief Maps a signed coefficient in [-q+1, q-1] to its canonical
 *        unsigned representative in [0, q).
 */
static uint16_t mpq_kem_to_unsigned(int16_t a) {
    int16_t t = (int16_t)(a + (((int16_t)(a >> 15)) & KEM_Q));
    return (uint16_t)t;
}

/* Exact compression for canonical coefficients u in [0, q).
 * Division-free reciprocal arithmetic.
 */

static inline uint16_t mpq_kem_compress_d1(uint16_t u) {
    return (uint16_t)(
        (((uint64_t)(((uint32_t)u << 1) + 1664u)
          * 315u) >> 20) & 1u);
}

static inline uint16_t mpq_kem_compress_d4(uint16_t u) {
    return (uint16_t)(
        (((uint64_t)(((uint32_t)u << 4) + 1664u)
          * 315u) >> 20) & 15u);
}

static inline uint16_t mpq_kem_compress_d10(uint16_t u) {
    return (uint16_t)(
        (((uint64_t)(((uint32_t)u << 10) + 1664u)
          * 161271u) >> 29) & 0x3ffu);
}

static inline uint16_t mpq_kem_compress_d5(uint16_t u) {
    return (uint16_t)(
        (((uint64_t)(((uint32_t)u << 5) + 1664u)
          * 315u) >> 20) & 0x1fu);
}

static inline uint16_t mpq_kem_compress_d11(uint16_t u) {
    return (uint16_t)(
        (((uint64_t)(((uint32_t)u << 11) + 1664u)
          * 161271u) >> 29) & 0x7ffu);
}

/* Decompression for d-bit values in [0, 2^d).
 * Exact rounded multiplication by q / 2^d.
 */

static inline int16_t mpq_kem_decompress_d4(uint16_t t) {
    return (int16_t)(((uint32_t)t * KEM_Q + 8u) >> 4);
}

static inline int16_t mpq_kem_decompress_d5(uint16_t t) {
    return (int16_t)(((uint32_t)t * KEM_Q + 16u) >> 5);
}

static inline int16_t mpq_kem_decompress_d10(uint16_t t) {
    return (int16_t)(((uint32_t)t * KEM_Q + 512u) >> 10);
}

static inline int16_t mpq_kem_decompress_d11(uint16_t t) {
    return (int16_t)(((uint32_t)t * KEM_Q + 1024u) >> 11);
}

/* Fixed-width little-endian bit packing.
 * Input values must fit within the specified bit width.
 * Unpacking returns values masked to that width.
 */

static inline void mpq_kem_pack_d4(
    uint8_t r[1],
    const uint16_t t[2]
) {
    r[0] = (uint8_t)(t[0] | (t[1] << 4));
}

static inline void mpq_kem_unpack_d4(
    uint16_t t[2],
    const uint8_t a[1]
) {
    t[0] = (uint16_t)(a[0] & 15u);
    t[1] = (uint16_t)(a[0] >> 4);
}

static inline void mpq_kem_pack_d10(
    uint8_t r[5],
    const uint16_t t[4]
) {
    r[0] = (uint8_t)t[0];
    r[1] = (uint8_t)((t[0] >> 8) | (t[1] << 2));
    r[2] = (uint8_t)((t[1] >> 6) | (t[2] << 4));
    r[3] = (uint8_t)((t[2] >> 4) | (t[3] << 6));
    r[4] = (uint8_t)(t[3] >> 2);
}

static inline void mpq_kem_unpack_d10(
    uint16_t t[4],
    const uint8_t a[5]
) {
    t[0] = (uint16_t)(
        ((uint32_t)a[0] |
         ((uint32_t)a[1] << 8)) & 0x3ffu);

    t[1] = (uint16_t)(
        (((uint32_t)a[1] >> 2) |
         ((uint32_t)a[2] << 6)) & 0x3ffu);

    t[2] = (uint16_t)(
        (((uint32_t)a[2] >> 4) |
         ((uint32_t)a[3] << 4)) & 0x3ffu);

    t[3] = (uint16_t)(
        (((uint32_t)a[3] >> 6) |
         ((uint32_t)a[4] << 2)) & 0x3ffu);
}

static inline void mpq_kem_pack_d5(
    uint8_t r[5],
    const uint16_t t[8]
) {
    r[0] = (uint8_t)(
        (uint32_t)t[0] |
        ((uint32_t)t[1] << 5));

    r[1] = (uint8_t)(
        ((uint32_t)t[1] >> 3) |
        ((uint32_t)t[2] << 2) |
        ((uint32_t)t[3] << 7));

    r[2] = (uint8_t)(
        ((uint32_t)t[3] >> 1) |
        ((uint32_t)t[4] << 4));

    r[3] = (uint8_t)(
        ((uint32_t)t[4] >> 4) |
        ((uint32_t)t[5] << 1) |
        ((uint32_t)t[6] << 6));

    r[4] = (uint8_t)(
        ((uint32_t)t[6] >> 2) |
        ((uint32_t)t[7] << 3));
}

static inline void mpq_kem_unpack_d5(
    uint16_t t[8],
    const uint8_t a[5]
) {
    t[0] = (uint16_t)((uint32_t)a[0] & 0x1fu);

    t[1] = (uint16_t)(
        (((uint32_t)a[0] >> 5) |
         ((uint32_t)a[1] << 3)) & 0x1fu);

    t[2] = (uint16_t)(
        ((uint32_t)a[1] >> 2) & 0x1fu);

    t[3] = (uint16_t)(
        (((uint32_t)a[1] >> 7) |
         ((uint32_t)a[2] << 1)) & 0x1fu);

    t[4] = (uint16_t)(
        (((uint32_t)a[2] >> 4) |
         ((uint32_t)a[3] << 4)) & 0x1fu);

    t[5] = (uint16_t)(
        ((uint32_t)a[3] >> 1) & 0x1fu);

    t[6] = (uint16_t)(
        (((uint32_t)a[3] >> 6) |
         ((uint32_t)a[4] << 2)) & 0x1fu);

    t[7] = (uint16_t)(
        ((uint32_t)a[4] >> 3) & 0x1fu);
}

static inline void mpq_kem_pack_d11(
    uint8_t r[11],
    const uint16_t t[8]
) {
    r[0] = (uint8_t)t[0];

    r[1] = (uint8_t)(
        ((uint32_t)t[0] >> 8) |
        ((uint32_t)t[1] << 3));

    r[2] = (uint8_t)(
        ((uint32_t)t[1] >> 5) |
        ((uint32_t)t[2] << 6));

    r[3] = (uint8_t)(
        (uint32_t)t[2] >> 2);

    r[4] = (uint8_t)(
        ((uint32_t)t[2] >> 10) |
        ((uint32_t)t[3] << 1));

    r[5] = (uint8_t)(
        ((uint32_t)t[3] >> 7) |
        ((uint32_t)t[4] << 4));

    r[6] = (uint8_t)(
        ((uint32_t)t[4] >> 4) |
        ((uint32_t)t[5] << 7));

    r[7] = (uint8_t)(
        (uint32_t)t[5] >> 1);

    r[8] = (uint8_t)(
        ((uint32_t)t[5] >> 9) |
        ((uint32_t)t[6] << 2));

    r[9] = (uint8_t)(
        ((uint32_t)t[6] >> 6) |
        ((uint32_t)t[7] << 5));

    r[10] = (uint8_t)(
        (uint32_t)t[7] >> 3);
}

static inline void mpq_kem_unpack_d11(
    uint16_t t[8],
    const uint8_t a[11]
) {
    t[0] = (uint16_t)(
        ((uint32_t)a[0] |
         ((uint32_t)a[1] << 8)) & 0x7ffu);

    t[1] = (uint16_t)(
        (((uint32_t)a[1] >> 3) |
         ((uint32_t)a[2] << 5)) & 0x7ffu);

    t[2] = (uint16_t)(
        (((uint32_t)a[2] >> 6) |
         ((uint32_t)a[3] << 2) |
         ((uint32_t)a[4] << 10)) & 0x7ffu);

    t[3] = (uint16_t)(
        (((uint32_t)a[4] >> 1) |
         ((uint32_t)a[5] << 7)) & 0x7ffu);

    t[4] = (uint16_t)(
        (((uint32_t)a[5] >> 4) |
         ((uint32_t)a[6] << 4)) & 0x7ffu);

    t[5] = (uint16_t)(
        (((uint32_t)a[6] >> 7) |
         ((uint32_t)a[7] << 1) |
         ((uint32_t)a[8] << 9)) & 0x7ffu);

    t[6] = (uint16_t)(
        (((uint32_t)a[8] >> 2) |
         ((uint32_t)a[9] << 6)) & 0x7ffu);

    t[7] = (uint16_t)(
        (((uint32_t)a[9] >> 5) |
         ((uint32_t)a[10] << 3)) & 0x7ffu);
}

/* ========================================================================
 *  Number Theoretic Transform
 *
 *  The ring R_q = Z_q[X]/(X^256 + 1) splits as a product of 128
 *  quadratic factors X^2 - zeta_i; the NTT maps a polynomial to its
 *  residues modulo these factors, where multiplication becomes a
 *  pointwise base-case multiply (see @c mpq_kem_basemul).
 * ====================================================================== */

/**
 * @brief In-place forward NTT.
 *
 * Cooley-Tukey decimation-in-time butterflies, scanning layers from
 * @c len = 128 down to 2.
 */
static void mpq_kem_poly_ntt(mpq_kem_poly *r) {
    unsigned k = 1;

    for (unsigned len = 128; len >= 2; len >>= 1) {
        unsigned j;

        for (unsigned start = 0; start < KEM_N; start = j + len) {
            const int16_t zeta = mpq_kem_ZETAS[k++];

            for (j = start; j < start + len; j++) {
                const int16_t t = mpq_kem_montgomery_reduce(
                    (int32_t)zeta * r->coeffs[j + len]
                );

                r->coeffs[j + len] = (int16_t)(r->coeffs[j] - t);
                r->coeffs[j] = (int16_t)(r->coeffs[j] + t);
            }
        }
    }

    for (unsigned j = 0; j < KEM_N; j++) {
        r->coeffs[j] = mpq_kem_barrett_reduce(r->coeffs[j]);
    }
}

/**
 * @brief In-place inverse NTT, leaving the result multiplied by R (Montgomery).
 *
 * Final scaling uses R^2 / 128 modulo q. Montgomery reduction
 * supplies the inverse-transform normalization and leaves one factor R.
 */
static void mpq_kem_poly_invntt_tomont(mpq_kem_poly *r) {
    unsigned int start, len, j, k;
    int16_t t, zeta;
    const int16_t f = 1441; /* mont^2 / 128 */

    k = 127;
    for (len = 2; len <= 128; len <<= 1) {
        for (start = 0; start < KEM_N; start = j + len) {
            zeta = mpq_kem_ZETAS[k--];
            for (j = start; j < start + len; j++) {
                t = r->coeffs[j];
                r->coeffs[j]       = mpq_kem_barrett_reduce((int16_t)(t + r->coeffs[j + len]));
                r->coeffs[j + len] = (int16_t)(r->coeffs[j + len] - t);
                r->coeffs[j + len] = mpq_kem_montgomery_reduce((int32_t)zeta * r->coeffs[j + len]);
            }
        }
    }

    for (j = 0; j < KEM_N; j++) {
        r->coeffs[j] = mpq_kem_montgomery_reduce((int32_t)f * r->coeffs[j]);
    }
}

/**
 * @brief Base-case NTT multiplication on a single Z_q[X]/(X^2 - zeta) factor.
 *
 * Computes @c (a0 + a1*X) * (b0 + b1*X) mod (X^2 - zeta), divided by R
 * because of the Montgomery reduction. The output remains in NTT form
 * with the corresponding Montgomery scaling.
 */
static void mpq_kem_basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta) {
    r[0] = mpq_kem_montgomery_reduce((int32_t)a[1] * b[1]);
    r[0] = mpq_kem_montgomery_reduce((int32_t)r[0] * zeta);
    r[0] = (int16_t)(r[0] + mpq_kem_montgomery_reduce((int32_t)a[0] * b[0]));
    r[1] = mpq_kem_montgomery_reduce((int32_t)a[0] * b[1]);
    r[1] = (int16_t)(r[1] + mpq_kem_montgomery_reduce((int32_t)a[1] * b[0]));
}

/**
 * @brief Pointwise multiplication of two polynomials in NTT form.
 *
 * Iterates over the 128 quadratic factors, alternating @c +zeta and
 * @c -zeta so that adjacent base-case multiplications operate on
 * conjugate factors (X^2 - zeta) and (X^2 + zeta).
 */
static void mpq_kem_poly_basemul_acc(mpq_kem_poly *r, const mpq_kem_poly *a, const mpq_kem_poly *b) {
    for (unsigned i = 0; i < KEM_N / 4; i++) {
        mpq_kem_basemul(&r->coeffs[4 * i],     &a->coeffs[4 * i],     &b->coeffs[4 * i],      mpq_kem_ZETAS[64 + i]);
        mpq_kem_basemul(&r->coeffs[4 * i + 2], &a->coeffs[4 * i + 2], &b->coeffs[4 * i + 2], (int16_t)(-mpq_kem_ZETAS[64 + i]));
    }
}

/* ========================================================================
 *  Polynomial arithmetic
 * ====================================================================== */

/**
 * @brief r = a + b (coefficient-wise, no reduction).
 */
static void mpq_kem_poly_add(mpq_kem_poly *r, const mpq_kem_poly *a, const mpq_kem_poly *b) {
    for (unsigned i = 0; i < KEM_N; i++) {
        r->coeffs[i] = (int16_t)(a->coeffs[i] + b->coeffs[i]);
    }
}

/**
 * @brief r = a - b (coefficient-wise, no reduction).
 */
static void mpq_kem_poly_sub(mpq_kem_poly *r, const mpq_kem_poly *a, const mpq_kem_poly *b) {
    for (unsigned i = 0; i < KEM_N; i++) {
        r->coeffs[i] = (int16_t)(a->coeffs[i] - b->coeffs[i]);
    }
}

/**
 * @brief Reduces every coefficient via Barrett.
 */
static void mpq_kem_poly_reduce(mpq_kem_poly *r) {
    for (unsigned i = 0; i < KEM_N; i++) {
        r->coeffs[i] = mpq_kem_barrett_reduce(r->coeffs[i]);
    }
}

/**
 * @brief Multiplies each coefficient by R = 2^16 mod q (enters Montgomery domain).
 *
 * Done by multiplying with @c R^2 mod q = 1353 and applying one
 * Montgomery reduction.
 */
static void mpq_kem_poly_tomont(mpq_kem_poly *r) {
    const int16_t f = 1353; /* 2^32 mod q */
    for (unsigned i = 0; i < KEM_N; i++) {
        r->coeffs[i] = mpq_kem_montgomery_reduce((int32_t)r->coeffs[i] * f);
    }
}

/* ========================================================================
 *  Lossless serialization (12-bit-per-coefficient packing)
 *
 *  Used for the public key (t) and secret key (s) where the original
 *  coefficient distribution must be preserved.
 * ====================================================================== */

/**
 * @brief Packs a polynomial as 12 bits per coefficient (384 bytes total).
 */
static void mpq_kem_poly_tobytes(uint8_t r[KEM_POLYBYTES], const mpq_kem_poly *a) {
    for (unsigned i = 0; i < KEM_N / 2; i++) {
        uint16_t t0 = mpq_kem_to_unsigned(a->coeffs[2 * i + 0]);
        uint16_t t1 = mpq_kem_to_unsigned(a->coeffs[2 * i + 1]);
        r[3 * i + 0] = (uint8_t)(t0);
        r[3 * i + 1] = (uint8_t)((t0 >> 8) | (t1 << 4));
        r[3 * i + 2] = (uint8_t)(t1 >> 4);
    }
}

/**
 * @brief Decodes 12-bit coefficients without checking their canonical range.
 */
static void mpq_kem_poly_frombytes(mpq_kem_poly *r, const uint8_t a[KEM_POLYBYTES]) {
    for (unsigned i = 0; i < KEM_N / 2; i++) {
        r->coeffs[2 * i + 0] = (int16_t)(((uint16_t)a[3 * i + 0]) | ((uint16_t)(a[3 * i + 1] & 0x0f) << 8));
        r->coeffs[2 * i + 1] = (int16_t)(((uint16_t)(a[3 * i + 1] >> 4)) | ((uint16_t)a[3 * i + 2] << 4));
    }
}

/**
 * @brief Maps each message bit to either zero or (q + 1) / 2.
 *
 * The message bit b ∈ {0, 1} is encoded as b * (q+1)/2 so that decoding
 * via single-bit Compress recovers it even after small noise from the
 * Module-LWE scheme.
 */
static void mpq_kem_poly_frommsg(mpq_kem_poly *r, const uint8_t msg[KEM_SYMBYTES]) {
    for (unsigned i = 0; i < KEM_N / 8; i++) {
        for (unsigned j = 0; j < 8; j++) {
            uint32_t bit = (msg[i] >> j) & 1u;
            /* Use a full-width mask: (q + 1) / 2 = 1665 does not fit in 8 bits. */
            uint32_t mask = mpq_ct_barrier_u32(0u - bit);
            r->coeffs[8 * i + j] = (int16_t)(mask & 1665u);
        }
    }
}

/**
 * @brief Inverse of @c mpq_kem_poly_frommsg: recovers a 32-byte message from a mpq_kem_poly.
 *
 * Each coefficient is rounded to its nearest message bit; the
 * Module-LWE noise budget permits correct decoding with overwhelming
 * probability for honestly generated ciphertexts.
 */
static void mpq_kem_poly_tomsg(uint8_t msg[KEM_SYMBYTES], const mpq_kem_poly *a) {
    for (unsigned i = 0; i < KEM_N / 8; i++) {
        msg[i] = 0;
        for (unsigned j = 0; j < 8; j++) {
            uint16_t t = mpq_kem_to_unsigned(a->coeffs[8 * i + j]);
            t = mpq_kem_compress_d1(t);
            msg[i] |= (uint8_t)(t << j);
        }
    }
}

/* ========================================================================
 *  Centered-binomial-distribution (CBD) samplers
 *
 *  Each coefficient is the difference of two eta-bit population counts.
 *  CBD-2 produces values in [-2, 2]; CBD-3 produces values in [-3, 3].
 * ====================================================================== */

/**
 * @brief Samples a mpq_kem_poly from CBD with eta = 2.
 *
 * Consumes 4 input bytes per 8 output coefficients (2 * eta * N / 8
 * bytes total).
 */
static void mpq_kem_poly_cbd2(mpq_kem_poly *r, const uint8_t buf[2 * KEM_N / 4]) {
    for (unsigned i = 0; i < KEM_N / 8; i++) {
        uint32_t t = (uint32_t)buf[4 * i] | ((uint32_t)buf[4 * i + 1] << 8) |
                     ((uint32_t)buf[4 * i + 2] << 16) | ((uint32_t)buf[4 * i + 3] << 24);
        uint32_t d = t & 0x55555555u;
        d += (t >> 1) & 0x55555555u;
        for (unsigned j = 0; j < 8; j++) {
            int16_t a = (int16_t)((d >> (4 * j))     & 0x3);
            int16_t b = (int16_t)((d >> (4 * j + 2)) & 0x3);
            r->coeffs[8 * i + j] = (int16_t)(a - b);
        }
    }
}

/**
 * @brief Samples a mpq_kem_poly from CBD with eta = 3.
 *
 * Consumes 3 input bytes per 4 output coefficients
 * (192 bytes for a 256-coefficient polynomial).
 */
static inline void mpq_kem_poly_cbd3(
    mpq_kem_poly *r,
    const uint8_t buf[3 * KEM_N / 4]
) {
    for (unsigned i = 0; i < KEM_N / 4; i++) {
        uint32_t t =
            (uint32_t)buf[3 * i + 0] |
            ((uint32_t)buf[3 * i + 1] << 8) |
            ((uint32_t)buf[3 * i + 2] << 16);

        uint32_t d = t & 0x00249249u;
        d += (t >> 1) & 0x00249249u;
        d += (t >> 2) & 0x00249249u;

        for (unsigned j = 0; j < 4; j++) {
            int16_t a = (int16_t)(
                (d >> (6 * j)) & 7u
            );

            int16_t b = (int16_t)(
                (d >> (6 * j + 3)) & 7u
            );

            r->coeffs[4 * i + j] =
                (int16_t)(a - b);
        }
    }
}

/* ========================================================================
 *  Hash and XOF helpers
 *
 *  ML-KEM uses SHA3-256 (H), SHA3-512 (G), SHAKE-128 (XOF for matrix A)
 *  and SHAKE-256 (PRF for noise sampling).
 * ====================================================================== */

/**
 * @brief PRF for noise sampling: SHAKE-256(seed || nonce) of @p outlen bytes.
 *
 * mpq_shake256_init defaults to ctx.wipe = 1, so every noise-sampling call
 * clears its explicit Keccak permutation workspace as well as input and ctx (B20).
 */
static void mpq_kem_prf_eta(uint8_t *out, size_t outlen, const uint8_t key[KEM_SYMBYTES], uint8_t nonce) {
    uint8_t input[KEM_SYMBYTES + 1];
    memcpy(input, key, KEM_SYMBYTES);
    input[KEM_SYMBYTES] = nonce;
    mpq_keccak_ctx ctx;
    mpq_shake256_init(&ctx);
    mpq_shake256_absorb(&ctx, input, sizeof(input));
    mpq_shake256_finalize(&ctx);
    mpq_shake256_squeeze(&ctx, out, outlen);
    minipq_zeroize(input, sizeof input);
    minipq_zeroize(&ctx, sizeof ctx);
}

/**
 * @brief Rejection-samples uniform mod q from a SHAKE-128 byte stream.
 *
 * Reads triples of bytes, splits each into two 12-bit candidates and
 * keeps the ones < q. Returns the number of accepted samples written
 * to @p r.
 */
static unsigned int mpq_kem_rej_uniform(int16_t *r, unsigned len, const uint8_t *buf, unsigned buflen) {
    unsigned ctr = 0, pos = 0;
    while (ctr < len && pos + 3 <= buflen) {
        uint16_t v0 = (uint16_t)((buf[pos] | ((uint16_t)buf[pos + 1] << 8)) & 0x0fff);
        uint16_t v1 = (uint16_t)(((buf[pos + 1] >> 4) | ((uint16_t)buf[pos + 2] << 4)) & 0x0fff);
        pos += 3;
        if (v0 < KEM_Q) {
            r[ctr++] = (int16_t)v0;
        }
        if (ctr < len && v1 < KEM_Q) {
            r[ctr++] = (int16_t)v1;
        }
    }
    return ctr;
}

/*
 * src/mlkem/mlkem512.c — ML-KEM-512 (FIPS 203, k = 2) instantiation.
 * Derived from LC commit 828b09597e099916baefd9f2d6be6a98e0281902.
 * Copyright (c) 2026 Ugur Toprakdeviren
 * SPDX-License-Identifier: MIT
 */

#define KEM_K    2
#define KEM_ETA1 3
#define KEM_ETA2 2
#define KEM_DU   10
#define KEM_DV   4

#define KEM_FN_KEYPAIR_DERAND      mpq_kem512_keypair_derand
#define KEM_FN_ENCAPS_DERAND       mpq_kem512_encaps_derand
#define KEM_FN_DECAPS              mpq_kem512_decaps
#define KEM_FN_CHECK_EK            mpq_kem512_check_ek
#define KEM_FN_CHECK_DK            mpq_kem512_check_dk
#define KEM_API_PUBLIC_KEY_SIZE    800
#define KEM_API_SECRET_KEY_SIZE    1632
#define KEM_API_CIPHERTEXT_SIZE    768
#define KEM_API_SHARED_SECRET_SIZE 32

// ReSharper disable CppNonInlineFunctionDefinitionInHeaderFile

/*
 * This is a parameterized implementation template, not a public header.
 * Each including translation unit defines its own external API symbols.
 * External function definitions are intentional.
 *
 * Include once per translation unit after defining the parameter set
 * and public API aliases. ML-KEM-512, ML-KEM-768, and ML-KEM-1024 are enabled.
 */

#define KEM_POLYVECBYTES            (KEM_K * KEM_POLYBYTES)
#define KEM_POLYCOMPRESSEDBYTES     (KEM_N * KEM_DV / 8)
#define KEM_POLYVECCOMPRESSEDBYTES  (KEM_K * KEM_N * KEM_DU / 8)

#define KEM_INDCPA_PUBLICKEYBYTES (KEM_POLYVECBYTES + KEM_SYMBYTES)
#define KEM_INDCPA_SECRETKEYBYTES KEM_POLYVECBYTES
#define KEM_INDCPA_CIPHERTEXTBYTES (KEM_POLYVECCOMPRESSEDBYTES + KEM_POLYCOMPRESSEDBYTES)

#define KEM_PUBLICKEYBYTES KEM_INDCPA_PUBLICKEYBYTES

#define KEM_SECRETKEYBYTES \
    (KEM_INDCPA_SECRETKEYBYTES + \
     KEM_PUBLICKEYBYTES + 2 * KEM_SYMBYTES)

#define KEM_CIPHERTEXTBYTES KEM_INDCPA_CIPHERTEXTBYTES

/* Public API size invariants. */
_Static_assert(KEM_PUBLICKEYBYTES == KEM_API_PUBLIC_KEY_SIZE,
               "ML-KEM public key size mismatch");

_Static_assert(KEM_SECRETKEYBYTES == KEM_API_SECRET_KEY_SIZE,
               "ML-KEM secret key size mismatch");

_Static_assert(KEM_CIPHERTEXTBYTES == KEM_API_CIPHERTEXT_SIZE,
               "ML-KEM ciphertext size mismatch");

_Static_assert(KEM_SYMBYTES == KEM_API_SHARED_SECRET_SIZE,
               "ML-KEM shared secret size mismatch");

/* Supported FIPS 203 parameter combinations. */
_Static_assert(KEM_ETA1 == 2 || KEM_ETA1 == 3, "Unsupported eta1");
_Static_assert(KEM_ETA2 == 2, "Unsupported eta2");
_Static_assert((KEM_K == 2 && KEM_ETA1 == 3 && KEM_ETA2 == 2 && KEM_DU == 10 && KEM_DV == 4) ||
               (KEM_K == 3 && KEM_ETA1 == 2 && KEM_ETA2 == 2 && KEM_DU == 10 && KEM_DV == 4) ||
               (KEM_K == 4 && KEM_ETA1 == 2 && KEM_ETA2 == 2 && KEM_DU == 11 && KEM_DV == 5),
               "Unsupported ML-KEM parameter combination");

/**
 * @brief A k-vector of polynomials (used for s, e, t, u, A rows, …).
 */
typedef struct {
    mpq_kem_poly vec[KEM_K];
} mpq_kem512_polyvec;

/* ========================================================================
 *  Polyvec helpers (mpq_kem_poly arithmetic lifted to k-vectors)
 * ====================================================================== */

static void mpq_kem512_polyvec_add(mpq_kem512_polyvec *r, const mpq_kem512_polyvec *a, const mpq_kem512_polyvec *b) {
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem_poly_add(&r->vec[i], &a->vec[i], &b->vec[i]);
    }
}

static void mpq_kem512_polyvec_ntt(mpq_kem512_polyvec *r) {
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem_poly_ntt(&r->vec[i]);
    }
}

static void mpq_kem512_polyvec_invntt_tomont(mpq_kem512_polyvec *r) {
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem_poly_invntt_tomont(&r->vec[i]);
    }
}

static void mpq_kem512_polyvec_reduce(mpq_kem512_polyvec *r) {
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem_poly_reduce(&r->vec[i]);
    }
}

/**
 * @brief Inner product in NTT domain: r = sum_i a[i] * b[i] (in Montgomery form).
 */
static void mpq_kem512_polyvec_basemul_acc_montgomery(mpq_kem_poly *r, const mpq_kem512_polyvec *a, const mpq_kem512_polyvec *b) {
    mpq_kem_poly t;
    mpq_kem_poly_basemul_acc(r, &a->vec[0], &b->vec[0]);
    for (unsigned i = 1; i < KEM_K; i++) {
        mpq_kem_poly_basemul_acc(&t, &a->vec[i], &b->vec[i]);
        for (unsigned j = 0; j < KEM_N; j++) {
            r->coeffs[j] = (int16_t)(r->coeffs[j] + t.coeffs[j]);
        }
    }
    mpq_kem_poly_reduce(r);
    minipq_zeroize(&t, sizeof t);
}

/* ========================================================================
 *  Compression / decompression of ciphertext components
 *
 *  Compress_d(x) = round(x * 2^d / q), Decompress_d(y) = round(y * q / 2^d).
 *  The ciphertext widths are selected by KEM_DU and KEM_DV.
 * ====================================================================== */

/**
 * @brief Compresses a mpq_kem_poly with d = KEM_DV (used for the ciphertext component v).
 */
static void mpq_kem512_poly_compress_dv(
    uint8_t r[KEM_POLYCOMPRESSEDBYTES],
    const mpq_kem_poly *a
) {
#if KEM_DV == 4
    uint16_t t[2];

    for (unsigned i = 0; i < KEM_N / 2; i++) {
        t[0] = mpq_kem_compress_d4(
            mpq_kem_to_unsigned(a->coeffs[2 * i + 0]));

        t[1] = mpq_kem_compress_d4(
            mpq_kem_to_unsigned(a->coeffs[2 * i + 1]));

        mpq_kem_pack_d4(r + i, t);
    }
#elif KEM_DV == 5
    uint16_t t[8];

    for (unsigned i = 0; i < KEM_N / 8; i++) {
        for (unsigned m = 0; m < 8; m++) {
            t[m] = mpq_kem_compress_d5(mpq_kem_to_unsigned(a->coeffs[8 * i + m]));
        }
        mpq_kem_pack_d5(r + 5 * i, t);
    }
#else
#error "Unsupported KEM_DV"
#endif
}

/**
 * @brief Decompresses the packed ciphertext component v (lossy reconstruction).
 */
static void mpq_kem512_poly_decompress_dv(
    mpq_kem_poly *r,
    const uint8_t a[KEM_POLYCOMPRESSEDBYTES]
) {
#if KEM_DV == 4
    uint16_t t[2];

    for (unsigned i = 0; i < KEM_N / 2; i++) {
        mpq_kem_unpack_d4(t, a + i);

        r->coeffs[2 * i + 0] = mpq_kem_decompress_d4(t[0]);
        r->coeffs[2 * i + 1] = mpq_kem_decompress_d4(t[1]);
    }
#elif KEM_DV == 5
    uint16_t t[8];

    for (unsigned i = 0; i < KEM_N / 8; i++) {
        mpq_kem_unpack_d5(t, a + 5 * i);
        for (unsigned m = 0; m < 8; m++) {
            r->coeffs[8 * i + m] = mpq_kem_decompress_d5(t[m]);
        }
    }
#else
#error "Unsupported KEM_DV"
#endif
}

/**
 * @brief Compresses a mpq_kem512_polyvec with d = KEM_DU (used for the ciphertext component u).
 */
static void mpq_kem512_polyvec_compress_du(
    uint8_t r[KEM_POLYVECCOMPRESSEDBYTES],
    const mpq_kem512_polyvec *a
) {
#if KEM_DU == 10
    uint16_t t[4];

    for (unsigned i = 0; i < KEM_K; i++) {
        for (unsigned j = 0; j < KEM_N / 4; j++) {
            for (unsigned m = 0; m < 4; m++) {
                uint16_t u = mpq_kem_to_unsigned(a->vec[i].coeffs[4 * j + m]);
                t[m] = mpq_kem_compress_d10(u);
            }
            mpq_kem_pack_d10(r, t);
            r += 5;
        }
    }
#elif KEM_DU == 11
    uint16_t t[8];

    for (unsigned i = 0; i < KEM_K; i++) {
        for (unsigned j = 0; j < KEM_N / 8; j++) {
            for (unsigned m = 0; m < 8; m++) {
                uint16_t u = mpq_kem_to_unsigned(a->vec[i].coeffs[8 * j + m]);
                t[m] = mpq_kem_compress_d11(u);
            }
            mpq_kem_pack_d11(r, t);
            r += 11;
        }
    }
#else
#error "Unsupported KEM_DU"
#endif
}

/**
 * @brief Decompresses the packed ciphertext component u (lossy reconstruction).
 */
static void mpq_kem512_polyvec_decompress_du(
    mpq_kem512_polyvec *r,
    const uint8_t a[KEM_POLYVECCOMPRESSEDBYTES]
) {
#if KEM_DU == 10
    uint16_t t[4];

    for (unsigned i = 0; i < KEM_K; i++) {
        for (unsigned j = 0; j < KEM_N / 4; j++) {
            mpq_kem_unpack_d10(t, a);
            for (unsigned m = 0; m < 4; m++) {
                r->vec[i].coeffs[4 * j + m] = mpq_kem_decompress_d10(t[m]);
            }
            a += 5;
        }
    }
#elif KEM_DU == 11
    uint16_t t[8];

    for (unsigned i = 0; i < KEM_K; i++) {
        for (unsigned j = 0; j < KEM_N / 8; j++) {
            mpq_kem_unpack_d11(t, a);
            for (unsigned m = 0; m < 8; m++) {
                r->vec[i].coeffs[8 * j + m] = mpq_kem_decompress_d11(t[m]);
            }
            a += 11;
        }
    }
#else
#error "Unsupported KEM_DU"
#endif
}

static void mpq_kem512_polyvec_tobytes(uint8_t r[KEM_POLYVECBYTES], const mpq_kem512_polyvec *a) {
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem_poly_tobytes(r + i * KEM_POLYBYTES, &a->vec[i]);
    }
}

static void mpq_kem512_polyvec_frombytes(mpq_kem512_polyvec *r, const uint8_t a[KEM_POLYVECBYTES]) {
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem_poly_frombytes(&r->vec[i], a + i * KEM_POLYBYTES);
    }
}

/**
 * @brief Samples a noise polynomial with parameter eta1 (used for s, e, and r).
 */
static void mpq_kem512_poly_getnoise_eta1(mpq_kem_poly *r, const uint8_t seed[KEM_SYMBYTES], uint8_t nonce) {
    uint8_t buf[KEM_ETA1 * KEM_N / 4];
    _Static_assert(sizeof(buf) == 64u * KEM_ETA1, "Invalid eta1 PRF buffer size");
    mpq_kem_prf_eta(buf, sizeof(buf), seed, nonce);
#if KEM_ETA1 == 2
    mpq_kem_poly_cbd2(r, buf);
#elif KEM_ETA1 == 3
    mpq_kem_poly_cbd3(r, buf);
#else
#error "Unsupported KEM_ETA1"
#endif
    minipq_zeroize(buf, sizeof buf);
}

/**
 * @brief Samples a noise polynomial with parameter eta2 (used for e1 and e2).
 */
static void mpq_kem512_poly_getnoise_eta2(mpq_kem_poly *r, const uint8_t seed[KEM_SYMBYTES], uint8_t nonce) {
    uint8_t buf[KEM_ETA2 * KEM_N / 4];
    _Static_assert(sizeof(buf) == 64u * KEM_ETA2, "Invalid eta2 PRF buffer size");
    mpq_kem_prf_eta(buf, sizeof(buf), seed, nonce);
#if KEM_ETA2 == 2
    mpq_kem_poly_cbd2(r, buf);
#else
#error "Unsupported KEM_ETA2"
#endif
    minipq_zeroize(buf, sizeof buf);
}

/**
 * @brief Expands the public seed @p rho into the k×k matrix A in NTT form.
 *
 * Each entry is generated using SHAKE-128 with the public seed
 * and its corresponding matrix indices, followed by rejection sampling.
 *
 * @param[out] a Generated k×k polynomial matrix in NTT form.
 * @param[in] rho Public 32-byte matrix generation seed.
 * @param[in] transposed If non-zero, samples A^T instead — used during
 *                       encryption (which needs A^T * r, not A * r).
 */
static void mpq_kem512_gen_matrix(mpq_kem512_polyvec a[KEM_K],
                       const uint8_t rho[KEM_SYMBYTES],
                       const int transposed) {
    uint8_t buf[168];
    for (unsigned i = 0; i < KEM_K; i++) {
        for (unsigned j = 0; j < KEM_K; j++) {
            uint8_t input[KEM_SYMBYTES + 2];
            memcpy(input, rho, KEM_SYMBYTES);
            if (transposed) {
                input[KEM_SYMBYTES + 0] = (uint8_t)i;
                input[KEM_SYMBYTES + 1] = (uint8_t)j;
            } else {
                input[KEM_SYMBYTES + 0] = (uint8_t)j;
                input[KEM_SYMBYTES + 1] = (uint8_t)i;
            }
            mpq_keccak_ctx ctx;
            mpq_shake128_init(&ctx);
            mpq_keccak_public_unwiped(&ctx);
            mpq_shake128_absorb(&ctx, input, sizeof(input));
            mpq_shake128_finalize(&ctx);

            unsigned ctr = 0;
            while (ctr < KEM_N) {
                mpq_shake128_squeeze(&ctx, buf, sizeof(buf));
                unsigned got = mpq_kem_rej_uniform(a[i].vec[j].coeffs + ctr, KEM_N - ctr, buf, sizeof(buf));
                ctr += got;
            }
        }
    }
}

/* ========================================================================
 *  K-PKE: the underlying IND-CPA-secure public-key encryption
 *
 *  These routines implement the lattice-based encryption that ML-KEM
 *  builds on top of via the Fujisaki-Okamoto transform.
 * ====================================================================== */

/**
 * @brief K-PKE.KeyGen: deterministically derives a public/secret key pair from @p coins.
 *
 *  - rho   = G(coins || k)[0..32]    public seed for matrix A
 *  - sigma = G(coins || k)[32..64]   secret seed for noise sampling
 *  - s, e ~ CBD(eta1, sigma) → t = A*s + e in NTT form
 *  - pk = pack(t) || rho, sk = pack(s)
 */
static void mpq_kem512_indcpa_keypair_derand(uint8_t pk[KEM_INDCPA_PUBLICKEYBYTES],
                                  uint8_t sk[KEM_INDCPA_SECRETKEYBYTES],
                                  const uint8_t coins[KEM_SYMBYTES]) {
    uint8_t buf[2 * KEM_SYMBYTES];
    uint8_t input[KEM_SYMBYTES + 1];
    memcpy(input, coins, KEM_SYMBYTES);
    input[KEM_SYMBYTES] = (uint8_t)KEM_K;
    mpq_sha3_512(buf, input, sizeof(input));

    const uint8_t *rho = buf;
    const uint8_t *sigma = buf + KEM_SYMBYTES;

    mpq_kem512_polyvec a[KEM_K];
    mpq_kem512_gen_matrix(a, rho, 0);

    mpq_kem512_polyvec s, e;
    uint8_t nonce = 0;
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem512_poly_getnoise_eta1(&s.vec[i], sigma, nonce++);
    }
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem512_poly_getnoise_eta1(&e.vec[i], sigma, nonce++);
    }

    mpq_kem512_polyvec_ntt(&s);
    mpq_kem512_polyvec_ntt(&e);

    mpq_kem512_polyvec t_hat;
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem512_polyvec_basemul_acc_montgomery(&t_hat.vec[i], &a[i], &s);
        mpq_kem_poly_tomont(&t_hat.vec[i]);
    }
    mpq_kem512_polyvec_add(&t_hat, &t_hat, &e);
    mpq_kem512_polyvec_reduce(&t_hat);

    mpq_kem512_polyvec_tobytes(pk, &t_hat);
    memcpy(pk + KEM_POLYVECBYTES, rho, KEM_SYMBYTES);
    mpq_kem512_polyvec_tobytes(sk, &s);

    minipq_zeroize(input, sizeof input);
    minipq_zeroize(buf, sizeof buf);
    minipq_zeroize(&s, sizeof s);
    minipq_zeroize(&e, sizeof e);
}

/**
 * @brief K-PKE.Encrypt: encrypts a 32-byte message under @p pk using random @p coins.
 *
 *  - r ~ CBD(eta1, coins), e1 ~ CBD(eta2, coins), e2 ~ CBD(eta2, coins)
 *  - u = A^T * r + e1                 (in coefficient form, after invNTT)
 *  - v = t^T * r + e2 + Decompress_1(m)
 *  - ct = Compress_du(u) || Compress_dv(v)
 */
static void mpq_kem512_indcpa_enc(uint8_t c[KEM_INDCPA_CIPHERTEXTBYTES],
                       const uint8_t m[KEM_SYMBYTES],
                       const uint8_t pk[KEM_INDCPA_PUBLICKEYBYTES],
                       const uint8_t coins[KEM_SYMBYTES]) {
    mpq_kem512_polyvec t_hat;
    mpq_kem512_polyvec_frombytes(&t_hat, pk);

    const uint8_t *rho = pk + KEM_POLYVECBYTES;

    mpq_kem512_polyvec at[KEM_K];
    mpq_kem512_gen_matrix(at, rho, 1);

    mpq_kem512_polyvec rvec, e1;
    mpq_kem_poly e2;
    uint8_t nonce = 0;
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem512_poly_getnoise_eta1(&rvec.vec[i], coins, nonce++);
    }
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem512_poly_getnoise_eta2(&e1.vec[i], coins, nonce++);
    }
    mpq_kem512_poly_getnoise_eta2(&e2, coins, nonce);

    mpq_kem512_polyvec_ntt(&rvec);

    mpq_kem512_polyvec u;
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem512_polyvec_basemul_acc_montgomery(&u.vec[i], &at[i], &rvec);
    }
    mpq_kem512_polyvec_invntt_tomont(&u);
    mpq_kem512_polyvec_add(&u, &u, &e1);
    mpq_kem512_polyvec_reduce(&u);

    mpq_kem_poly v;
    mpq_kem512_polyvec_basemul_acc_montgomery(&v, &t_hat, &rvec);
    mpq_kem_poly_invntt_tomont(&v);
    mpq_kem_poly_add(&v, &v, &e2);

    mpq_kem_poly mp;
    mpq_kem_poly_frommsg(&mp, m);
    mpq_kem_poly_add(&v, &v, &mp);
    mpq_kem_poly_reduce(&v);

    mpq_kem512_polyvec_compress_du(c, &u);
    mpq_kem512_poly_compress_dv(c + KEM_POLYVECCOMPRESSEDBYTES, &v);

    minipq_zeroize(&mp, sizeof mp);
    minipq_zeroize(&rvec, sizeof rvec);
    minipq_zeroize(&e1, sizeof e1);
    minipq_zeroize(&e2, sizeof e2);
}

/**
 * @brief K-PKE.Decrypt: recovers the 32-byte message from a ciphertext.
 *
 * Computes m' ≈ v - s^T * u, rounds each coefficient to the nearest
 * message bit. Correct decryption requires the accumulated noise to remain within
 * the decoding threshold; ML-KEM has a negligible failure probability.
 */
static void mpq_kem512_indcpa_dec(uint8_t m[KEM_SYMBYTES],
                       const uint8_t c[KEM_INDCPA_CIPHERTEXTBYTES],
                       const uint8_t sk[KEM_INDCPA_SECRETKEYBYTES]) {
    mpq_kem512_polyvec u, s;
    mpq_kem512_polyvec_decompress_du(&u, c);
    mpq_kem_poly v;
    mpq_kem512_poly_decompress_dv(&v, c + KEM_POLYVECCOMPRESSEDBYTES);

    mpq_kem512_polyvec_frombytes(&s, sk);

    mpq_kem512_polyvec_ntt(&u);

    mpq_kem_poly mp;
    mpq_kem512_polyvec_basemul_acc_montgomery(&mp, &s, &u);
    mpq_kem_poly_invntt_tomont(&mp);

    mpq_kem_poly_sub(&mp, &v, &mp);
    mpq_kem_poly_reduce(&mp);

    mpq_kem_poly_tomsg(m, &mp);
    minipq_zeroize(&s, sizeof s);
    minipq_zeroize(&mp, sizeof mp);
}

/* ========================================================================
 *  ML-KEM public API: IND-CCA via Fujisaki-Okamoto on top of K-PKE
 * ====================================================================== */

/**
 * @brief Deterministic key generation from two 32-byte seeds.
 *
 * Bundles the K-PKE secret with a copy of the public key, the public
 * key's hash and an implicit-rejection seed @p z, in the layout
 * @c sk = sk_pke || ek || H(ek) || z mandated by FIPS 203.
 *
 * @param pk Output public key (KEM_API_PUBLIC_KEY_SIZE bytes).
 * @param sk Output secret key (KEM_API_SECRET_KEY_SIZE bytes).
 * @param d  Seed for the underlying K-PKE key generation.
 * @param z  Seed for the implicit-rejection secret in decapsulation.
 */
MPQ_INTERNAL void KEM_FN_KEYPAIR_DERAND(uint8_t pk[KEM_API_PUBLIC_KEY_SIZE],
                           uint8_t sk[KEM_API_SECRET_KEY_SIZE],
                           const uint8_t d[32], const uint8_t z[32]) {
    mpq_kem512_indcpa_keypair_derand(pk, sk, d);

    /* sk = sk_pke || ek || H(ek) || z */
    memcpy(sk + KEM_INDCPA_SECRETKEYBYTES, pk, KEM_INDCPA_PUBLICKEYBYTES);
    mpq_sha3_256(sk + KEM_INDCPA_SECRETKEYBYTES + KEM_INDCPA_PUBLICKEYBYTES,
                pk, KEM_INDCPA_PUBLICKEYBYTES);
    memcpy(sk + KEM_INDCPA_SECRETKEYBYTES + KEM_INDCPA_PUBLICKEYBYTES + KEM_SYMBYTES,
           z, KEM_SYMBYTES);
}



/**
 * @brief Deterministic encapsulation given an external 32-byte message.
 *
 *  - (K, r) = G(m || H(ek))      derive shared secret and PKE coins together
 *  - ct = K-PKE.Encrypt(ek, m, r)
 *  - return (K, ct)
 *
 * Useful for KAT-style tests; production code should call @c KEM_FN_ENCAPS.
 */
MPQ_INTERNAL void KEM_FN_ENCAPS_DERAND(uint8_t ct[KEM_API_CIPHERTEXT_SIZE],
                          uint8_t ss[KEM_API_SHARED_SECRET_SIZE],
                          const uint8_t pk[KEM_API_PUBLIC_KEY_SIZE],
                          const uint8_t m[32]) {
    uint8_t buf[2 * KEM_SYMBYTES];
    memcpy(buf, m, KEM_SYMBYTES);
    mpq_sha3_256(buf + KEM_SYMBYTES, pk, KEM_INDCPA_PUBLICKEYBYTES);

    uint8_t kr[2 * KEM_SYMBYTES];
    mpq_sha3_512(kr, buf, sizeof(buf));

    mpq_kem512_indcpa_enc(ct, m, pk, kr + KEM_SYMBYTES);
    memcpy(ss, kr, KEM_SYMBYTES);

    minipq_zeroize(buf, sizeof(buf));
    minipq_zeroize(kr, sizeof(kr));
}



/**
 * @brief Decapsulation with FO-CCA implicit rejection.
 *
 *  1. m' = K-PKE.Decrypt(sk_pke, ct)
 *  2. (K', r') = G(m' || h)            where h is the stored H(ek)
 *  3. ct' = K-PKE.Encrypt(ek, m', r')
 *  4. K_bar = J(z || ct)               implicit-rejection branch
 *  5. ss = K' if ct == ct' else K_bar  (constant-time selection)
 *
 * The implicit-rejection step ensures that an attacker who tampers
 * with the ciphertext gets a pseudorandom shared secret, not a clear
 * decryption error — a critical building block of the FO transform.
 */
MPQ_INTERNAL int KEM_FN_DECAPS(uint8_t ss[KEM_API_SHARED_SECRET_SIZE],
                  const uint8_t ct[KEM_API_CIPHERTEXT_SIZE],
                  const uint8_t sk[KEM_API_SECRET_KEY_SIZE]) {
    const uint8_t *sk_pke = sk;
    const uint8_t *pk_pke = sk + KEM_INDCPA_SECRETKEYBYTES;
    const uint8_t *h      = sk + KEM_INDCPA_SECRETKEYBYTES + KEM_INDCPA_PUBLICKEYBYTES;
    const uint8_t *z      = sk + KEM_INDCPA_SECRETKEYBYTES + KEM_INDCPA_PUBLICKEYBYTES + KEM_SYMBYTES;

    uint8_t m_prime[KEM_SYMBYTES];
    mpq_kem512_indcpa_dec(m_prime, ct, sk_pke);

    uint8_t buf[2 * KEM_SYMBYTES];
    memcpy(buf, m_prime, KEM_SYMBYTES);
    memcpy(buf + KEM_SYMBYTES, h, KEM_SYMBYTES);

    uint8_t kr[2 * KEM_SYMBYTES];
    mpq_sha3_512(kr, buf, sizeof(buf));

    /* Recompute c' = K-PKE.Encrypt(pk, m', r') */
    uint8_t c_prime[KEM_INDCPA_CIPHERTEXTBYTES];
    mpq_kem512_indcpa_enc(c_prime, m_prime, pk_pke, kr + KEM_SYMBYTES);

    /* Implicit rejection: if ct != c', output J(z || ct) instead of K' */
    int ok = mpq_ct_eq(ct, c_prime, KEM_INDCPA_CIPHERTEXTBYTES);

    uint8_t k_bar[KEM_SYMBYTES];
    {
        uint8_t input[KEM_SYMBYTES + KEM_INDCPA_CIPHERTEXTBYTES];
        memcpy(input, z, KEM_SYMBYTES);
        memcpy(input + KEM_SYMBYTES, ct, KEM_INDCPA_CIPHERTEXTBYTES);
        mpq_keccak_ctx kctx;
        mpq_shake256_init(&kctx);
        mpq_shake256_absorb(&kctx, input, sizeof(input));
        mpq_shake256_finalize(&kctx);
        mpq_shake256_squeeze(&kctx, k_bar, KEM_SYMBYTES);
        minipq_zeroize(input, sizeof(input));
        minipq_zeroize(&kctx, sizeof kctx);
    }

    uint8_t mask = mpq_ct_mask8((uint32_t)ok);
    for (unsigned i = 0; i < KEM_SYMBYTES; i++) {
        ss[i] = (uint8_t)((kr[i] & mask) | (k_bar[i] & ~mask));
    }

    minipq_zeroize(m_prime, sizeof(m_prime));
    minipq_zeroize(buf, sizeof(buf));
    minipq_zeroize(kr, sizeof(kr));
    minipq_zeroize(c_prime, sizeof(c_prime));
    minipq_zeroize(k_bar, sizeof(k_bar));

    return 0;
}

/* ─── Input validation (FIPS 203 §7.2 / §7.3) ──────────────────────────── */

/**
 * @brief Encapsulation key check (FIPS 203 §7.2, "modulus check").
 *
 * ByteEncode12(ByteDecode12(ek[0 : 384k])) == ek[0 : 384k], i.e. every packed
 * 12-bit coefficient of t̂ is < q. Reads public data only. The length ("type")
 * check is the caller's (fixed-size array here; the operation layer checks it).
 *
 * @return 0 if valid, -1 otherwise.
 */
MPQ_INTERNAL int KEM_FN_CHECK_EK(const uint8_t ek[KEM_API_PUBLIC_KEY_SIZE]) {
    unsigned bad = 0;
    for (size_t i = 0; i < KEM_POLYVECBYTES; i += 3) {
        unsigned c0 = (unsigned)ek[i] | ((unsigned)(ek[i + 1] & 0x0f) << 8);
        unsigned c1 = ((unsigned)ek[i + 1] >> 4) | ((unsigned)ek[i + 2] << 4);
        bad |= (unsigned)(c0 >= KEM_Q) | (unsigned)(c1 >= KEM_Q);
    }
    return bad ? -1 : 0;
}

/**
 * @brief Decapsulation key check (FIPS 203 §7.3, "hash check").
 *
 * H(dk[384k : 768k + 32]) == dk[768k + 32 : 768k + 64], i.e. the stored hash
 * matches the embedded encapsulation key. Reads ONLY the public parts of dk
 * (embedded ek and H(ek)); the secret dk_PKE and z are not touched. The
 * length check is the caller's.
 *
 * @return 0 if valid, -1 otherwise.
 */
MPQ_INTERNAL int KEM_FN_CHECK_DK(const uint8_t dk[KEM_API_SECRET_KEY_SIZE]) {
    uint8_t h[KEM_SYMBYTES];
    mpq_sha3_256(h, dk + KEM_INDCPA_SECRETKEYBYTES, KEM_INDCPA_PUBLICKEYBYTES);
    int ok = mpq_ct_eq(h, dk + KEM_INDCPA_SECRETKEYBYTES + KEM_INDCPA_PUBLICKEYBYTES, KEM_SYMBYTES);
    return ok ? 0 : -1;
}

#undef KEM_K
#undef KEM_ETA1
#undef KEM_ETA2
#undef KEM_DU
#undef KEM_DV
#undef KEM_FN_KEYPAIR_DERAND
#undef KEM_FN_ENCAPS_DERAND
#undef KEM_FN_DECAPS
#undef KEM_FN_CHECK_EK
#undef KEM_FN_CHECK_DK
#undef KEM_API_PUBLIC_KEY_SIZE
#undef KEM_API_SECRET_KEY_SIZE
#undef KEM_API_CIPHERTEXT_SIZE
#undef KEM_API_SHARED_SECRET_SIZE
#undef KEM_POLYVECBYTES
#undef KEM_POLYCOMPRESSEDBYTES
#undef KEM_POLYVECCOMPRESSEDBYTES
#undef KEM_INDCPA_PUBLICKEYBYTES
#undef KEM_INDCPA_SECRETKEYBYTES
#undef KEM_INDCPA_CIPHERTEXTBYTES
#undef KEM_PUBLICKEYBYTES
#undef KEM_SECRETKEYBYTES
#undef KEM_CIPHERTEXTBYTES

/*
 * src/mlkem/mlkem768.c — ML-KEM-768 (FIPS 203, k = 3) instantiation.
 * Derived from LC commit 828b09597e099916baefd9f2d6be6a98e0281902.
 * Copyright (c) 2026 Ugur Toprakdeviren
 * SPDX-License-Identifier: MIT
 */

#define KEM_K    3
#define KEM_ETA1 2
#define KEM_ETA2 2
#define KEM_DU   10
#define KEM_DV   4

#define KEM_FN_KEYPAIR_DERAND      mpq_kem768_keypair_derand
#define KEM_FN_ENCAPS_DERAND       mpq_kem768_encaps_derand
#define KEM_FN_DECAPS              mpq_kem768_decaps
#define KEM_FN_CHECK_EK            mpq_kem768_check_ek
#define KEM_FN_CHECK_DK            mpq_kem768_check_dk
#define KEM_API_PUBLIC_KEY_SIZE    1184
#define KEM_API_SECRET_KEY_SIZE    2400
#define KEM_API_CIPHERTEXT_SIZE    1088
#define KEM_API_SHARED_SECRET_SIZE 32

// ReSharper disable CppNonInlineFunctionDefinitionInHeaderFile

/*
 * This is a parameterized implementation template, not a public header.
 * Each including translation unit defines its own external API symbols.
 * External function definitions are intentional.
 *
 * Include once per translation unit after defining the parameter set
 * and public API aliases. ML-KEM-512, ML-KEM-768, and ML-KEM-1024 are enabled.
 */

#define KEM_POLYVECBYTES            (KEM_K * KEM_POLYBYTES)
#define KEM_POLYCOMPRESSEDBYTES     (KEM_N * KEM_DV / 8)
#define KEM_POLYVECCOMPRESSEDBYTES  (KEM_K * KEM_N * KEM_DU / 8)

#define KEM_INDCPA_PUBLICKEYBYTES (KEM_POLYVECBYTES + KEM_SYMBYTES)
#define KEM_INDCPA_SECRETKEYBYTES KEM_POLYVECBYTES
#define KEM_INDCPA_CIPHERTEXTBYTES (KEM_POLYVECCOMPRESSEDBYTES + KEM_POLYCOMPRESSEDBYTES)

#define KEM_PUBLICKEYBYTES KEM_INDCPA_PUBLICKEYBYTES

#define KEM_SECRETKEYBYTES \
    (KEM_INDCPA_SECRETKEYBYTES + \
     KEM_PUBLICKEYBYTES + 2 * KEM_SYMBYTES)

#define KEM_CIPHERTEXTBYTES KEM_INDCPA_CIPHERTEXTBYTES

/* Public API size invariants. */
_Static_assert(KEM_PUBLICKEYBYTES == KEM_API_PUBLIC_KEY_SIZE,
               "ML-KEM public key size mismatch");

_Static_assert(KEM_SECRETKEYBYTES == KEM_API_SECRET_KEY_SIZE,
               "ML-KEM secret key size mismatch");

_Static_assert(KEM_CIPHERTEXTBYTES == KEM_API_CIPHERTEXT_SIZE,
               "ML-KEM ciphertext size mismatch");

_Static_assert(KEM_SYMBYTES == KEM_API_SHARED_SECRET_SIZE,
               "ML-KEM shared secret size mismatch");

/* Supported FIPS 203 parameter combinations. */
_Static_assert(KEM_ETA1 == 2 || KEM_ETA1 == 3, "Unsupported eta1");
_Static_assert(KEM_ETA2 == 2, "Unsupported eta2");
_Static_assert((KEM_K == 2 && KEM_ETA1 == 3 && KEM_ETA2 == 2 && KEM_DU == 10 && KEM_DV == 4) ||
               (KEM_K == 3 && KEM_ETA1 == 2 && KEM_ETA2 == 2 && KEM_DU == 10 && KEM_DV == 4) ||
               (KEM_K == 4 && KEM_ETA1 == 2 && KEM_ETA2 == 2 && KEM_DU == 11 && KEM_DV == 5),
               "Unsupported ML-KEM parameter combination");

/**
 * @brief A k-vector of polynomials (used for s, e, t, u, A rows, …).
 */
typedef struct {
    mpq_kem_poly vec[KEM_K];
} mpq_kem768_polyvec;

/* ========================================================================
 *  Polyvec helpers (mpq_kem_poly arithmetic lifted to k-vectors)
 * ====================================================================== */

static void mpq_kem768_polyvec_add(mpq_kem768_polyvec *r, const mpq_kem768_polyvec *a, const mpq_kem768_polyvec *b) {
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem_poly_add(&r->vec[i], &a->vec[i], &b->vec[i]);
    }
}

static void mpq_kem768_polyvec_ntt(mpq_kem768_polyvec *r) {
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem_poly_ntt(&r->vec[i]);
    }
}

static void mpq_kem768_polyvec_invntt_tomont(mpq_kem768_polyvec *r) {
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem_poly_invntt_tomont(&r->vec[i]);
    }
}

static void mpq_kem768_polyvec_reduce(mpq_kem768_polyvec *r) {
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem_poly_reduce(&r->vec[i]);
    }
}

/**
 * @brief Inner product in NTT domain: r = sum_i a[i] * b[i] (in Montgomery form).
 */
static void mpq_kem768_polyvec_basemul_acc_montgomery(mpq_kem_poly *r, const mpq_kem768_polyvec *a, const mpq_kem768_polyvec *b) {
    mpq_kem_poly t;
    mpq_kem_poly_basemul_acc(r, &a->vec[0], &b->vec[0]);
    for (unsigned i = 1; i < KEM_K; i++) {
        mpq_kem_poly_basemul_acc(&t, &a->vec[i], &b->vec[i]);
        for (unsigned j = 0; j < KEM_N; j++) {
            r->coeffs[j] = (int16_t)(r->coeffs[j] + t.coeffs[j]);
        }
    }
    mpq_kem_poly_reduce(r);
    minipq_zeroize(&t, sizeof t);
}

/* ========================================================================
 *  Compression / decompression of ciphertext components
 *
 *  Compress_d(x) = round(x * 2^d / q), Decompress_d(y) = round(y * q / 2^d).
 *  The ciphertext widths are selected by KEM_DU and KEM_DV.
 * ====================================================================== */

/**
 * @brief Compresses a mpq_kem_poly with d = KEM_DV (used for the ciphertext component v).
 */
static void mpq_kem768_poly_compress_dv(
    uint8_t r[KEM_POLYCOMPRESSEDBYTES],
    const mpq_kem_poly *a
) {
#if KEM_DV == 4
    uint16_t t[2];

    for (unsigned i = 0; i < KEM_N / 2; i++) {
        t[0] = mpq_kem_compress_d4(
            mpq_kem_to_unsigned(a->coeffs[2 * i + 0]));

        t[1] = mpq_kem_compress_d4(
            mpq_kem_to_unsigned(a->coeffs[2 * i + 1]));

        mpq_kem_pack_d4(r + i, t);
    }
#elif KEM_DV == 5
    uint16_t t[8];

    for (unsigned i = 0; i < KEM_N / 8; i++) {
        for (unsigned m = 0; m < 8; m++) {
            t[m] = mpq_kem_compress_d5(mpq_kem_to_unsigned(a->coeffs[8 * i + m]));
        }
        mpq_kem_pack_d5(r + 5 * i, t);
    }
#else
#error "Unsupported KEM_DV"
#endif
}

/**
 * @brief Decompresses the packed ciphertext component v (lossy reconstruction).
 */
static void mpq_kem768_poly_decompress_dv(
    mpq_kem_poly *r,
    const uint8_t a[KEM_POLYCOMPRESSEDBYTES]
) {
#if KEM_DV == 4
    uint16_t t[2];

    for (unsigned i = 0; i < KEM_N / 2; i++) {
        mpq_kem_unpack_d4(t, a + i);

        r->coeffs[2 * i + 0] = mpq_kem_decompress_d4(t[0]);
        r->coeffs[2 * i + 1] = mpq_kem_decompress_d4(t[1]);
    }
#elif KEM_DV == 5
    uint16_t t[8];

    for (unsigned i = 0; i < KEM_N / 8; i++) {
        mpq_kem_unpack_d5(t, a + 5 * i);
        for (unsigned m = 0; m < 8; m++) {
            r->coeffs[8 * i + m] = mpq_kem_decompress_d5(t[m]);
        }
    }
#else
#error "Unsupported KEM_DV"
#endif
}

/**
 * @brief Compresses a mpq_kem768_polyvec with d = KEM_DU (used for the ciphertext component u).
 */
static void mpq_kem768_polyvec_compress_du(
    uint8_t r[KEM_POLYVECCOMPRESSEDBYTES],
    const mpq_kem768_polyvec *a
) {
#if KEM_DU == 10
    uint16_t t[4];

    for (unsigned i = 0; i < KEM_K; i++) {
        for (unsigned j = 0; j < KEM_N / 4; j++) {
            for (unsigned m = 0; m < 4; m++) {
                uint16_t u = mpq_kem_to_unsigned(a->vec[i].coeffs[4 * j + m]);
                t[m] = mpq_kem_compress_d10(u);
            }
            mpq_kem_pack_d10(r, t);
            r += 5;
        }
    }
#elif KEM_DU == 11
    uint16_t t[8];

    for (unsigned i = 0; i < KEM_K; i++) {
        for (unsigned j = 0; j < KEM_N / 8; j++) {
            for (unsigned m = 0; m < 8; m++) {
                uint16_t u = mpq_kem_to_unsigned(a->vec[i].coeffs[8 * j + m]);
                t[m] = mpq_kem_compress_d11(u);
            }
            mpq_kem_pack_d11(r, t);
            r += 11;
        }
    }
#else
#error "Unsupported KEM_DU"
#endif
}

/**
 * @brief Decompresses the packed ciphertext component u (lossy reconstruction).
 */
static void mpq_kem768_polyvec_decompress_du(
    mpq_kem768_polyvec *r,
    const uint8_t a[KEM_POLYVECCOMPRESSEDBYTES]
) {
#if KEM_DU == 10
    uint16_t t[4];

    for (unsigned i = 0; i < KEM_K; i++) {
        for (unsigned j = 0; j < KEM_N / 4; j++) {
            mpq_kem_unpack_d10(t, a);
            for (unsigned m = 0; m < 4; m++) {
                r->vec[i].coeffs[4 * j + m] = mpq_kem_decompress_d10(t[m]);
            }
            a += 5;
        }
    }
#elif KEM_DU == 11
    uint16_t t[8];

    for (unsigned i = 0; i < KEM_K; i++) {
        for (unsigned j = 0; j < KEM_N / 8; j++) {
            mpq_kem_unpack_d11(t, a);
            for (unsigned m = 0; m < 8; m++) {
                r->vec[i].coeffs[8 * j + m] = mpq_kem_decompress_d11(t[m]);
            }
            a += 11;
        }
    }
#else
#error "Unsupported KEM_DU"
#endif
}

static void mpq_kem768_polyvec_tobytes(uint8_t r[KEM_POLYVECBYTES], const mpq_kem768_polyvec *a) {
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem_poly_tobytes(r + i * KEM_POLYBYTES, &a->vec[i]);
    }
}

static void mpq_kem768_polyvec_frombytes(mpq_kem768_polyvec *r, const uint8_t a[KEM_POLYVECBYTES]) {
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem_poly_frombytes(&r->vec[i], a + i * KEM_POLYBYTES);
    }
}

/**
 * @brief Samples a noise polynomial with parameter eta1 (used for s, e, and r).
 */
static void mpq_kem768_poly_getnoise_eta1(mpq_kem_poly *r, const uint8_t seed[KEM_SYMBYTES], uint8_t nonce) {
    uint8_t buf[KEM_ETA1 * KEM_N / 4];
    _Static_assert(sizeof(buf) == 64u * KEM_ETA1, "Invalid eta1 PRF buffer size");
    mpq_kem_prf_eta(buf, sizeof(buf), seed, nonce);
#if KEM_ETA1 == 2
    mpq_kem_poly_cbd2(r, buf);
#elif KEM_ETA1 == 3
    mpq_kem_poly_cbd3(r, buf);
#else
#error "Unsupported KEM_ETA1"
#endif
    minipq_zeroize(buf, sizeof buf);
}

/**
 * @brief Samples a noise polynomial with parameter eta2 (used for e1 and e2).
 */
static void mpq_kem768_poly_getnoise_eta2(mpq_kem_poly *r, const uint8_t seed[KEM_SYMBYTES], uint8_t nonce) {
    uint8_t buf[KEM_ETA2 * KEM_N / 4];
    _Static_assert(sizeof(buf) == 64u * KEM_ETA2, "Invalid eta2 PRF buffer size");
    mpq_kem_prf_eta(buf, sizeof(buf), seed, nonce);
#if KEM_ETA2 == 2
    mpq_kem_poly_cbd2(r, buf);
#else
#error "Unsupported KEM_ETA2"
#endif
    minipq_zeroize(buf, sizeof buf);
}

/**
 * @brief Expands the public seed @p rho into the k×k matrix A in NTT form.
 *
 * Each entry is generated using SHAKE-128 with the public seed
 * and its corresponding matrix indices, followed by rejection sampling.
 *
 * @param[out] a Generated k×k polynomial matrix in NTT form.
 * @param[in] rho Public 32-byte matrix generation seed.
 * @param[in] transposed If non-zero, samples A^T instead — used during
 *                       encryption (which needs A^T * r, not A * r).
 */
static void mpq_kem768_gen_matrix(mpq_kem768_polyvec a[KEM_K],
                       const uint8_t rho[KEM_SYMBYTES],
                       const int transposed) {
    uint8_t buf[168];
    for (unsigned i = 0; i < KEM_K; i++) {
        for (unsigned j = 0; j < KEM_K; j++) {
            uint8_t input[KEM_SYMBYTES + 2];
            memcpy(input, rho, KEM_SYMBYTES);
            if (transposed) {
                input[KEM_SYMBYTES + 0] = (uint8_t)i;
                input[KEM_SYMBYTES + 1] = (uint8_t)j;
            } else {
                input[KEM_SYMBYTES + 0] = (uint8_t)j;
                input[KEM_SYMBYTES + 1] = (uint8_t)i;
            }
            mpq_keccak_ctx ctx;
            mpq_shake128_init(&ctx);
            mpq_keccak_public_unwiped(&ctx);
            mpq_shake128_absorb(&ctx, input, sizeof(input));
            mpq_shake128_finalize(&ctx);

            unsigned ctr = 0;
            while (ctr < KEM_N) {
                mpq_shake128_squeeze(&ctx, buf, sizeof(buf));
                unsigned got = mpq_kem_rej_uniform(a[i].vec[j].coeffs + ctr, KEM_N - ctr, buf, sizeof(buf));
                ctr += got;
            }
        }
    }
}

/* ========================================================================
 *  K-PKE: the underlying IND-CPA-secure public-key encryption
 *
 *  These routines implement the lattice-based encryption that ML-KEM
 *  builds on top of via the Fujisaki-Okamoto transform.
 * ====================================================================== */

/**
 * @brief K-PKE.KeyGen: deterministically derives a public/secret key pair from @p coins.
 *
 *  - rho   = G(coins || k)[0..32]    public seed for matrix A
 *  - sigma = G(coins || k)[32..64]   secret seed for noise sampling
 *  - s, e ~ CBD(eta1, sigma) → t = A*s + e in NTT form
 *  - pk = pack(t) || rho, sk = pack(s)
 */
static void mpq_kem768_indcpa_keypair_derand(uint8_t pk[KEM_INDCPA_PUBLICKEYBYTES],
                                  uint8_t sk[KEM_INDCPA_SECRETKEYBYTES],
                                  const uint8_t coins[KEM_SYMBYTES]) {
    uint8_t buf[2 * KEM_SYMBYTES];
    uint8_t input[KEM_SYMBYTES + 1];
    memcpy(input, coins, KEM_SYMBYTES);
    input[KEM_SYMBYTES] = (uint8_t)KEM_K;
    mpq_sha3_512(buf, input, sizeof(input));

    const uint8_t *rho = buf;
    const uint8_t *sigma = buf + KEM_SYMBYTES;

    mpq_kem768_polyvec a[KEM_K];
    mpq_kem768_gen_matrix(a, rho, 0);

    mpq_kem768_polyvec s, e;
    uint8_t nonce = 0;
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem768_poly_getnoise_eta1(&s.vec[i], sigma, nonce++);
    }
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem768_poly_getnoise_eta1(&e.vec[i], sigma, nonce++);
    }

    mpq_kem768_polyvec_ntt(&s);
    mpq_kem768_polyvec_ntt(&e);

    mpq_kem768_polyvec t_hat;
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem768_polyvec_basemul_acc_montgomery(&t_hat.vec[i], &a[i], &s);
        mpq_kem_poly_tomont(&t_hat.vec[i]);
    }
    mpq_kem768_polyvec_add(&t_hat, &t_hat, &e);
    mpq_kem768_polyvec_reduce(&t_hat);

    mpq_kem768_polyvec_tobytes(pk, &t_hat);
    memcpy(pk + KEM_POLYVECBYTES, rho, KEM_SYMBYTES);
    mpq_kem768_polyvec_tobytes(sk, &s);

    minipq_zeroize(input, sizeof input);
    minipq_zeroize(buf, sizeof buf);
    minipq_zeroize(&s, sizeof s);
    minipq_zeroize(&e, sizeof e);
}

/**
 * @brief K-PKE.Encrypt: encrypts a 32-byte message under @p pk using random @p coins.
 *
 *  - r ~ CBD(eta1, coins), e1 ~ CBD(eta2, coins), e2 ~ CBD(eta2, coins)
 *  - u = A^T * r + e1                 (in coefficient form, after invNTT)
 *  - v = t^T * r + e2 + Decompress_1(m)
 *  - ct = Compress_du(u) || Compress_dv(v)
 */
static void mpq_kem768_indcpa_enc(uint8_t c[KEM_INDCPA_CIPHERTEXTBYTES],
                       const uint8_t m[KEM_SYMBYTES],
                       const uint8_t pk[KEM_INDCPA_PUBLICKEYBYTES],
                       const uint8_t coins[KEM_SYMBYTES]) {
    mpq_kem768_polyvec t_hat;
    mpq_kem768_polyvec_frombytes(&t_hat, pk);

    const uint8_t *rho = pk + KEM_POLYVECBYTES;

    mpq_kem768_polyvec at[KEM_K];
    mpq_kem768_gen_matrix(at, rho, 1);

    mpq_kem768_polyvec rvec, e1;
    mpq_kem_poly e2;
    uint8_t nonce = 0;
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem768_poly_getnoise_eta1(&rvec.vec[i], coins, nonce++);
    }
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem768_poly_getnoise_eta2(&e1.vec[i], coins, nonce++);
    }
    mpq_kem768_poly_getnoise_eta2(&e2, coins, nonce);

    mpq_kem768_polyvec_ntt(&rvec);

    mpq_kem768_polyvec u;
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem768_polyvec_basemul_acc_montgomery(&u.vec[i], &at[i], &rvec);
    }
    mpq_kem768_polyvec_invntt_tomont(&u);
    mpq_kem768_polyvec_add(&u, &u, &e1);
    mpq_kem768_polyvec_reduce(&u);

    mpq_kem_poly v;
    mpq_kem768_polyvec_basemul_acc_montgomery(&v, &t_hat, &rvec);
    mpq_kem_poly_invntt_tomont(&v);
    mpq_kem_poly_add(&v, &v, &e2);

    mpq_kem_poly mp;
    mpq_kem_poly_frommsg(&mp, m);
    mpq_kem_poly_add(&v, &v, &mp);
    mpq_kem_poly_reduce(&v);

    mpq_kem768_polyvec_compress_du(c, &u);
    mpq_kem768_poly_compress_dv(c + KEM_POLYVECCOMPRESSEDBYTES, &v);

    minipq_zeroize(&mp, sizeof mp);
    minipq_zeroize(&rvec, sizeof rvec);
    minipq_zeroize(&e1, sizeof e1);
    minipq_zeroize(&e2, sizeof e2);
}

/**
 * @brief K-PKE.Decrypt: recovers the 32-byte message from a ciphertext.
 *
 * Computes m' ≈ v - s^T * u, rounds each coefficient to the nearest
 * message bit. Correct decryption requires the accumulated noise to remain within
 * the decoding threshold; ML-KEM has a negligible failure probability.
 */
static void mpq_kem768_indcpa_dec(uint8_t m[KEM_SYMBYTES],
                       const uint8_t c[KEM_INDCPA_CIPHERTEXTBYTES],
                       const uint8_t sk[KEM_INDCPA_SECRETKEYBYTES]) {
    mpq_kem768_polyvec u, s;
    mpq_kem768_polyvec_decompress_du(&u, c);
    mpq_kem_poly v;
    mpq_kem768_poly_decompress_dv(&v, c + KEM_POLYVECCOMPRESSEDBYTES);

    mpq_kem768_polyvec_frombytes(&s, sk);

    mpq_kem768_polyvec_ntt(&u);

    mpq_kem_poly mp;
    mpq_kem768_polyvec_basemul_acc_montgomery(&mp, &s, &u);
    mpq_kem_poly_invntt_tomont(&mp);

    mpq_kem_poly_sub(&mp, &v, &mp);
    mpq_kem_poly_reduce(&mp);

    mpq_kem_poly_tomsg(m, &mp);
    minipq_zeroize(&s, sizeof s);
    minipq_zeroize(&mp, sizeof mp);
}

/* ========================================================================
 *  ML-KEM public API: IND-CCA via Fujisaki-Okamoto on top of K-PKE
 * ====================================================================== */

/**
 * @brief Deterministic key generation from two 32-byte seeds.
 *
 * Bundles the K-PKE secret with a copy of the public key, the public
 * key's hash and an implicit-rejection seed @p z, in the layout
 * @c sk = sk_pke || ek || H(ek) || z mandated by FIPS 203.
 *
 * @param pk Output public key (KEM_API_PUBLIC_KEY_SIZE bytes).
 * @param sk Output secret key (KEM_API_SECRET_KEY_SIZE bytes).
 * @param d  Seed for the underlying K-PKE key generation.
 * @param z  Seed for the implicit-rejection secret in decapsulation.
 */
MPQ_INTERNAL void KEM_FN_KEYPAIR_DERAND(uint8_t pk[KEM_API_PUBLIC_KEY_SIZE],
                           uint8_t sk[KEM_API_SECRET_KEY_SIZE],
                           const uint8_t d[32], const uint8_t z[32]) {
    mpq_kem768_indcpa_keypair_derand(pk, sk, d);

    /* sk = sk_pke || ek || H(ek) || z */
    memcpy(sk + KEM_INDCPA_SECRETKEYBYTES, pk, KEM_INDCPA_PUBLICKEYBYTES);
    mpq_sha3_256(sk + KEM_INDCPA_SECRETKEYBYTES + KEM_INDCPA_PUBLICKEYBYTES,
                pk, KEM_INDCPA_PUBLICKEYBYTES);
    memcpy(sk + KEM_INDCPA_SECRETKEYBYTES + KEM_INDCPA_PUBLICKEYBYTES + KEM_SYMBYTES,
           z, KEM_SYMBYTES);
}



/**
 * @brief Deterministic encapsulation given an external 32-byte message.
 *
 *  - (K, r) = G(m || H(ek))      derive shared secret and PKE coins together
 *  - ct = K-PKE.Encrypt(ek, m, r)
 *  - return (K, ct)
 *
 * Useful for KAT-style tests; production code should call @c KEM_FN_ENCAPS.
 */
MPQ_INTERNAL void KEM_FN_ENCAPS_DERAND(uint8_t ct[KEM_API_CIPHERTEXT_SIZE],
                          uint8_t ss[KEM_API_SHARED_SECRET_SIZE],
                          const uint8_t pk[KEM_API_PUBLIC_KEY_SIZE],
                          const uint8_t m[32]) {
    uint8_t buf[2 * KEM_SYMBYTES];
    memcpy(buf, m, KEM_SYMBYTES);
    mpq_sha3_256(buf + KEM_SYMBYTES, pk, KEM_INDCPA_PUBLICKEYBYTES);

    uint8_t kr[2 * KEM_SYMBYTES];
    mpq_sha3_512(kr, buf, sizeof(buf));

    mpq_kem768_indcpa_enc(ct, m, pk, kr + KEM_SYMBYTES);
    memcpy(ss, kr, KEM_SYMBYTES);

    minipq_zeroize(buf, sizeof(buf));
    minipq_zeroize(kr, sizeof(kr));
}



/**
 * @brief Decapsulation with FO-CCA implicit rejection.
 *
 *  1. m' = K-PKE.Decrypt(sk_pke, ct)
 *  2. (K', r') = G(m' || h)            where h is the stored H(ek)
 *  3. ct' = K-PKE.Encrypt(ek, m', r')
 *  4. K_bar = J(z || ct)               implicit-rejection branch
 *  5. ss = K' if ct == ct' else K_bar  (constant-time selection)
 *
 * The implicit-rejection step ensures that an attacker who tampers
 * with the ciphertext gets a pseudorandom shared secret, not a clear
 * decryption error — a critical building block of the FO transform.
 */
MPQ_INTERNAL int KEM_FN_DECAPS(uint8_t ss[KEM_API_SHARED_SECRET_SIZE],
                  const uint8_t ct[KEM_API_CIPHERTEXT_SIZE],
                  const uint8_t sk[KEM_API_SECRET_KEY_SIZE]) {
    const uint8_t *sk_pke = sk;
    const uint8_t *pk_pke = sk + KEM_INDCPA_SECRETKEYBYTES;
    const uint8_t *h      = sk + KEM_INDCPA_SECRETKEYBYTES + KEM_INDCPA_PUBLICKEYBYTES;
    const uint8_t *z      = sk + KEM_INDCPA_SECRETKEYBYTES + KEM_INDCPA_PUBLICKEYBYTES + KEM_SYMBYTES;

    uint8_t m_prime[KEM_SYMBYTES];
    mpq_kem768_indcpa_dec(m_prime, ct, sk_pke);

    uint8_t buf[2 * KEM_SYMBYTES];
    memcpy(buf, m_prime, KEM_SYMBYTES);
    memcpy(buf + KEM_SYMBYTES, h, KEM_SYMBYTES);

    uint8_t kr[2 * KEM_SYMBYTES];
    mpq_sha3_512(kr, buf, sizeof(buf));

    /* Recompute c' = K-PKE.Encrypt(pk, m', r') */
    uint8_t c_prime[KEM_INDCPA_CIPHERTEXTBYTES];
    mpq_kem768_indcpa_enc(c_prime, m_prime, pk_pke, kr + KEM_SYMBYTES);

    /* Implicit rejection: if ct != c', output J(z || ct) instead of K' */
    int ok = mpq_ct_eq(ct, c_prime, KEM_INDCPA_CIPHERTEXTBYTES);

    uint8_t k_bar[KEM_SYMBYTES];
    {
        uint8_t input[KEM_SYMBYTES + KEM_INDCPA_CIPHERTEXTBYTES];
        memcpy(input, z, KEM_SYMBYTES);
        memcpy(input + KEM_SYMBYTES, ct, KEM_INDCPA_CIPHERTEXTBYTES);
        mpq_keccak_ctx kctx;
        mpq_shake256_init(&kctx);
        mpq_shake256_absorb(&kctx, input, sizeof(input));
        mpq_shake256_finalize(&kctx);
        mpq_shake256_squeeze(&kctx, k_bar, KEM_SYMBYTES);
        minipq_zeroize(input, sizeof(input));
        minipq_zeroize(&kctx, sizeof kctx);
    }

    uint8_t mask = mpq_ct_mask8((uint32_t)ok);
    for (unsigned i = 0; i < KEM_SYMBYTES; i++) {
        ss[i] = (uint8_t)((kr[i] & mask) | (k_bar[i] & ~mask));
    }

    minipq_zeroize(m_prime, sizeof(m_prime));
    minipq_zeroize(buf, sizeof(buf));
    minipq_zeroize(kr, sizeof(kr));
    minipq_zeroize(c_prime, sizeof(c_prime));
    minipq_zeroize(k_bar, sizeof(k_bar));

    return 0;
}

/* ─── Input validation (FIPS 203 §7.2 / §7.3) ──────────────────────────── */

/**
 * @brief Encapsulation key check (FIPS 203 §7.2, "modulus check").
 *
 * ByteEncode12(ByteDecode12(ek[0 : 384k])) == ek[0 : 384k], i.e. every packed
 * 12-bit coefficient of t̂ is < q. Reads public data only. The length ("type")
 * check is the caller's (fixed-size array here; the operation layer checks it).
 *
 * @return 0 if valid, -1 otherwise.
 */
MPQ_INTERNAL int KEM_FN_CHECK_EK(const uint8_t ek[KEM_API_PUBLIC_KEY_SIZE]) {
    unsigned bad = 0;
    for (size_t i = 0; i < KEM_POLYVECBYTES; i += 3) {
        unsigned c0 = (unsigned)ek[i] | ((unsigned)(ek[i + 1] & 0x0f) << 8);
        unsigned c1 = ((unsigned)ek[i + 1] >> 4) | ((unsigned)ek[i + 2] << 4);
        bad |= (unsigned)(c0 >= KEM_Q) | (unsigned)(c1 >= KEM_Q);
    }
    return bad ? -1 : 0;
}

/**
 * @brief Decapsulation key check (FIPS 203 §7.3, "hash check").
 *
 * H(dk[384k : 768k + 32]) == dk[768k + 32 : 768k + 64], i.e. the stored hash
 * matches the embedded encapsulation key. Reads ONLY the public parts of dk
 * (embedded ek and H(ek)); the secret dk_PKE and z are not touched. The
 * length check is the caller's.
 *
 * @return 0 if valid, -1 otherwise.
 */
MPQ_INTERNAL int KEM_FN_CHECK_DK(const uint8_t dk[KEM_API_SECRET_KEY_SIZE]) {
    uint8_t h[KEM_SYMBYTES];
    mpq_sha3_256(h, dk + KEM_INDCPA_SECRETKEYBYTES, KEM_INDCPA_PUBLICKEYBYTES);
    int ok = mpq_ct_eq(h, dk + KEM_INDCPA_SECRETKEYBYTES + KEM_INDCPA_PUBLICKEYBYTES, KEM_SYMBYTES);
    return ok ? 0 : -1;
}

#undef KEM_K
#undef KEM_ETA1
#undef KEM_ETA2
#undef KEM_DU
#undef KEM_DV
#undef KEM_FN_KEYPAIR_DERAND
#undef KEM_FN_ENCAPS_DERAND
#undef KEM_FN_DECAPS
#undef KEM_FN_CHECK_EK
#undef KEM_FN_CHECK_DK
#undef KEM_API_PUBLIC_KEY_SIZE
#undef KEM_API_SECRET_KEY_SIZE
#undef KEM_API_CIPHERTEXT_SIZE
#undef KEM_API_SHARED_SECRET_SIZE
#undef KEM_POLYVECBYTES
#undef KEM_POLYCOMPRESSEDBYTES
#undef KEM_POLYVECCOMPRESSEDBYTES
#undef KEM_INDCPA_PUBLICKEYBYTES
#undef KEM_INDCPA_SECRETKEYBYTES
#undef KEM_INDCPA_CIPHERTEXTBYTES
#undef KEM_PUBLICKEYBYTES
#undef KEM_SECRETKEYBYTES
#undef KEM_CIPHERTEXTBYTES

/*
 * src/mlkem/mlkem1024.c — ML-KEM-1024 (FIPS 203, k = 4) instantiation.
 * Derived from LC commit 828b09597e099916baefd9f2d6be6a98e0281902.
 * Copyright (c) 2026 Ugur Toprakdeviren
 * SPDX-License-Identifier: MIT
 */

#define KEM_K    4
#define KEM_ETA1 2
#define KEM_ETA2 2
#define KEM_DU   11
#define KEM_DV   5

#define KEM_FN_KEYPAIR_DERAND      mpq_kem1024_keypair_derand
#define KEM_FN_ENCAPS_DERAND       mpq_kem1024_encaps_derand
#define KEM_FN_DECAPS              mpq_kem1024_decaps
#define KEM_FN_CHECK_EK            mpq_kem1024_check_ek
#define KEM_FN_CHECK_DK            mpq_kem1024_check_dk
#define KEM_API_PUBLIC_KEY_SIZE    1568
#define KEM_API_SECRET_KEY_SIZE    3168
#define KEM_API_CIPHERTEXT_SIZE    1568
#define KEM_API_SHARED_SECRET_SIZE 32

// ReSharper disable CppNonInlineFunctionDefinitionInHeaderFile

/*
 * This is a parameterized implementation template, not a public header.
 * Each including translation unit defines its own external API symbols.
 * External function definitions are intentional.
 *
 * Include once per translation unit after defining the parameter set
 * and public API aliases. ML-KEM-512, ML-KEM-768, and ML-KEM-1024 are enabled.
 */

#define KEM_POLYVECBYTES            (KEM_K * KEM_POLYBYTES)
#define KEM_POLYCOMPRESSEDBYTES     (KEM_N * KEM_DV / 8)
#define KEM_POLYVECCOMPRESSEDBYTES  (KEM_K * KEM_N * KEM_DU / 8)

#define KEM_INDCPA_PUBLICKEYBYTES (KEM_POLYVECBYTES + KEM_SYMBYTES)
#define KEM_INDCPA_SECRETKEYBYTES KEM_POLYVECBYTES
#define KEM_INDCPA_CIPHERTEXTBYTES (KEM_POLYVECCOMPRESSEDBYTES + KEM_POLYCOMPRESSEDBYTES)

#define KEM_PUBLICKEYBYTES KEM_INDCPA_PUBLICKEYBYTES

#define KEM_SECRETKEYBYTES \
    (KEM_INDCPA_SECRETKEYBYTES + \
     KEM_PUBLICKEYBYTES + 2 * KEM_SYMBYTES)

#define KEM_CIPHERTEXTBYTES KEM_INDCPA_CIPHERTEXTBYTES

/* Public API size invariants. */
_Static_assert(KEM_PUBLICKEYBYTES == KEM_API_PUBLIC_KEY_SIZE,
               "ML-KEM public key size mismatch");

_Static_assert(KEM_SECRETKEYBYTES == KEM_API_SECRET_KEY_SIZE,
               "ML-KEM secret key size mismatch");

_Static_assert(KEM_CIPHERTEXTBYTES == KEM_API_CIPHERTEXT_SIZE,
               "ML-KEM ciphertext size mismatch");

_Static_assert(KEM_SYMBYTES == KEM_API_SHARED_SECRET_SIZE,
               "ML-KEM shared secret size mismatch");

/* Supported FIPS 203 parameter combinations. */
_Static_assert(KEM_ETA1 == 2 || KEM_ETA1 == 3, "Unsupported eta1");
_Static_assert(KEM_ETA2 == 2, "Unsupported eta2");
_Static_assert((KEM_K == 2 && KEM_ETA1 == 3 && KEM_ETA2 == 2 && KEM_DU == 10 && KEM_DV == 4) ||
               (KEM_K == 3 && KEM_ETA1 == 2 && KEM_ETA2 == 2 && KEM_DU == 10 && KEM_DV == 4) ||
               (KEM_K == 4 && KEM_ETA1 == 2 && KEM_ETA2 == 2 && KEM_DU == 11 && KEM_DV == 5),
               "Unsupported ML-KEM parameter combination");

/**
 * @brief A k-vector of polynomials (used for s, e, t, u, A rows, …).
 */
typedef struct {
    mpq_kem_poly vec[KEM_K];
} mpq_kem1024_polyvec;

/* ========================================================================
 *  Polyvec helpers (mpq_kem_poly arithmetic lifted to k-vectors)
 * ====================================================================== */

static void mpq_kem1024_polyvec_add(mpq_kem1024_polyvec *r, const mpq_kem1024_polyvec *a, const mpq_kem1024_polyvec *b) {
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem_poly_add(&r->vec[i], &a->vec[i], &b->vec[i]);
    }
}

static void mpq_kem1024_polyvec_ntt(mpq_kem1024_polyvec *r) {
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem_poly_ntt(&r->vec[i]);
    }
}

static void mpq_kem1024_polyvec_invntt_tomont(mpq_kem1024_polyvec *r) {
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem_poly_invntt_tomont(&r->vec[i]);
    }
}

static void mpq_kem1024_polyvec_reduce(mpq_kem1024_polyvec *r) {
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem_poly_reduce(&r->vec[i]);
    }
}

/**
 * @brief Inner product in NTT domain: r = sum_i a[i] * b[i] (in Montgomery form).
 */
static void mpq_kem1024_polyvec_basemul_acc_montgomery(mpq_kem_poly *r, const mpq_kem1024_polyvec *a, const mpq_kem1024_polyvec *b) {
    mpq_kem_poly t;
    mpq_kem_poly_basemul_acc(r, &a->vec[0], &b->vec[0]);
    for (unsigned i = 1; i < KEM_K; i++) {
        mpq_kem_poly_basemul_acc(&t, &a->vec[i], &b->vec[i]);
        for (unsigned j = 0; j < KEM_N; j++) {
            r->coeffs[j] = (int16_t)(r->coeffs[j] + t.coeffs[j]);
        }
    }
    mpq_kem_poly_reduce(r);
    minipq_zeroize(&t, sizeof t);
}

/* ========================================================================
 *  Compression / decompression of ciphertext components
 *
 *  Compress_d(x) = round(x * 2^d / q), Decompress_d(y) = round(y * q / 2^d).
 *  The ciphertext widths are selected by KEM_DU and KEM_DV.
 * ====================================================================== */

/**
 * @brief Compresses a mpq_kem_poly with d = KEM_DV (used for the ciphertext component v).
 */
static void mpq_kem1024_poly_compress_dv(
    uint8_t r[KEM_POLYCOMPRESSEDBYTES],
    const mpq_kem_poly *a
) {
#if KEM_DV == 4
    uint16_t t[2];

    for (unsigned i = 0; i < KEM_N / 2; i++) {
        t[0] = mpq_kem_compress_d4(
            mpq_kem_to_unsigned(a->coeffs[2 * i + 0]));

        t[1] = mpq_kem_compress_d4(
            mpq_kem_to_unsigned(a->coeffs[2 * i + 1]));

        mpq_kem_pack_d4(r + i, t);
    }
#elif KEM_DV == 5
    uint16_t t[8];

    for (unsigned i = 0; i < KEM_N / 8; i++) {
        for (unsigned m = 0; m < 8; m++) {
            t[m] = mpq_kem_compress_d5(mpq_kem_to_unsigned(a->coeffs[8 * i + m]));
        }
        mpq_kem_pack_d5(r + 5 * i, t);
    }
#else
#error "Unsupported KEM_DV"
#endif
}

/**
 * @brief Decompresses the packed ciphertext component v (lossy reconstruction).
 */
static void mpq_kem1024_poly_decompress_dv(
    mpq_kem_poly *r,
    const uint8_t a[KEM_POLYCOMPRESSEDBYTES]
) {
#if KEM_DV == 4
    uint16_t t[2];

    for (unsigned i = 0; i < KEM_N / 2; i++) {
        mpq_kem_unpack_d4(t, a + i);

        r->coeffs[2 * i + 0] = mpq_kem_decompress_d4(t[0]);
        r->coeffs[2 * i + 1] = mpq_kem_decompress_d4(t[1]);
    }
#elif KEM_DV == 5
    uint16_t t[8];

    for (unsigned i = 0; i < KEM_N / 8; i++) {
        mpq_kem_unpack_d5(t, a + 5 * i);
        for (unsigned m = 0; m < 8; m++) {
            r->coeffs[8 * i + m] = mpq_kem_decompress_d5(t[m]);
        }
    }
#else
#error "Unsupported KEM_DV"
#endif
}

/**
 * @brief Compresses a mpq_kem1024_polyvec with d = KEM_DU (used for the ciphertext component u).
 */
static void mpq_kem1024_polyvec_compress_du(
    uint8_t r[KEM_POLYVECCOMPRESSEDBYTES],
    const mpq_kem1024_polyvec *a
) {
#if KEM_DU == 10
    uint16_t t[4];

    for (unsigned i = 0; i < KEM_K; i++) {
        for (unsigned j = 0; j < KEM_N / 4; j++) {
            for (unsigned m = 0; m < 4; m++) {
                uint16_t u = mpq_kem_to_unsigned(a->vec[i].coeffs[4 * j + m]);
                t[m] = mpq_kem_compress_d10(u);
            }
            mpq_kem_pack_d10(r, t);
            r += 5;
        }
    }
#elif KEM_DU == 11
    uint16_t t[8];

    for (unsigned i = 0; i < KEM_K; i++) {
        for (unsigned j = 0; j < KEM_N / 8; j++) {
            for (unsigned m = 0; m < 8; m++) {
                uint16_t u = mpq_kem_to_unsigned(a->vec[i].coeffs[8 * j + m]);
                t[m] = mpq_kem_compress_d11(u);
            }
            mpq_kem_pack_d11(r, t);
            r += 11;
        }
    }
#else
#error "Unsupported KEM_DU"
#endif
}

/**
 * @brief Decompresses the packed ciphertext component u (lossy reconstruction).
 */
static void mpq_kem1024_polyvec_decompress_du(
    mpq_kem1024_polyvec *r,
    const uint8_t a[KEM_POLYVECCOMPRESSEDBYTES]
) {
#if KEM_DU == 10
    uint16_t t[4];

    for (unsigned i = 0; i < KEM_K; i++) {
        for (unsigned j = 0; j < KEM_N / 4; j++) {
            mpq_kem_unpack_d10(t, a);
            for (unsigned m = 0; m < 4; m++) {
                r->vec[i].coeffs[4 * j + m] = mpq_kem_decompress_d10(t[m]);
            }
            a += 5;
        }
    }
#elif KEM_DU == 11
    uint16_t t[8];

    for (unsigned i = 0; i < KEM_K; i++) {
        for (unsigned j = 0; j < KEM_N / 8; j++) {
            mpq_kem_unpack_d11(t, a);
            for (unsigned m = 0; m < 8; m++) {
                r->vec[i].coeffs[8 * j + m] = mpq_kem_decompress_d11(t[m]);
            }
            a += 11;
        }
    }
#else
#error "Unsupported KEM_DU"
#endif
}

static void mpq_kem1024_polyvec_tobytes(uint8_t r[KEM_POLYVECBYTES], const mpq_kem1024_polyvec *a) {
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem_poly_tobytes(r + i * KEM_POLYBYTES, &a->vec[i]);
    }
}

static void mpq_kem1024_polyvec_frombytes(mpq_kem1024_polyvec *r, const uint8_t a[KEM_POLYVECBYTES]) {
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem_poly_frombytes(&r->vec[i], a + i * KEM_POLYBYTES);
    }
}

/**
 * @brief Samples a noise polynomial with parameter eta1 (used for s, e, and r).
 */
static void mpq_kem1024_poly_getnoise_eta1(mpq_kem_poly *r, const uint8_t seed[KEM_SYMBYTES], uint8_t nonce) {
    uint8_t buf[KEM_ETA1 * KEM_N / 4];
    _Static_assert(sizeof(buf) == 64u * KEM_ETA1, "Invalid eta1 PRF buffer size");
    mpq_kem_prf_eta(buf, sizeof(buf), seed, nonce);
#if KEM_ETA1 == 2
    mpq_kem_poly_cbd2(r, buf);
#elif KEM_ETA1 == 3
    mpq_kem_poly_cbd3(r, buf);
#else
#error "Unsupported KEM_ETA1"
#endif
    minipq_zeroize(buf, sizeof buf);
}

/**
 * @brief Samples a noise polynomial with parameter eta2 (used for e1 and e2).
 */
static void mpq_kem1024_poly_getnoise_eta2(mpq_kem_poly *r, const uint8_t seed[KEM_SYMBYTES], uint8_t nonce) {
    uint8_t buf[KEM_ETA2 * KEM_N / 4];
    _Static_assert(sizeof(buf) == 64u * KEM_ETA2, "Invalid eta2 PRF buffer size");
    mpq_kem_prf_eta(buf, sizeof(buf), seed, nonce);
#if KEM_ETA2 == 2
    mpq_kem_poly_cbd2(r, buf);
#else
#error "Unsupported KEM_ETA2"
#endif
    minipq_zeroize(buf, sizeof buf);
}

/**
 * @brief Expands the public seed @p rho into the k×k matrix A in NTT form.
 *
 * Each entry is generated using SHAKE-128 with the public seed
 * and its corresponding matrix indices, followed by rejection sampling.
 *
 * @param[out] a Generated k×k polynomial matrix in NTT form.
 * @param[in] rho Public 32-byte matrix generation seed.
 * @param[in] transposed If non-zero, samples A^T instead — used during
 *                       encryption (which needs A^T * r, not A * r).
 */
static void mpq_kem1024_gen_matrix(mpq_kem1024_polyvec a[KEM_K],
                       const uint8_t rho[KEM_SYMBYTES],
                       const int transposed) {
    uint8_t buf[168];
    for (unsigned i = 0; i < KEM_K; i++) {
        for (unsigned j = 0; j < KEM_K; j++) {
            uint8_t input[KEM_SYMBYTES + 2];
            memcpy(input, rho, KEM_SYMBYTES);
            if (transposed) {
                input[KEM_SYMBYTES + 0] = (uint8_t)i;
                input[KEM_SYMBYTES + 1] = (uint8_t)j;
            } else {
                input[KEM_SYMBYTES + 0] = (uint8_t)j;
                input[KEM_SYMBYTES + 1] = (uint8_t)i;
            }
            mpq_keccak_ctx ctx;
            mpq_shake128_init(&ctx);
            mpq_keccak_public_unwiped(&ctx);
            mpq_shake128_absorb(&ctx, input, sizeof(input));
            mpq_shake128_finalize(&ctx);

            unsigned ctr = 0;
            while (ctr < KEM_N) {
                mpq_shake128_squeeze(&ctx, buf, sizeof(buf));
                unsigned got = mpq_kem_rej_uniform(a[i].vec[j].coeffs + ctr, KEM_N - ctr, buf, sizeof(buf));
                ctr += got;
            }
        }
    }
}

/* ========================================================================
 *  K-PKE: the underlying IND-CPA-secure public-key encryption
 *
 *  These routines implement the lattice-based encryption that ML-KEM
 *  builds on top of via the Fujisaki-Okamoto transform.
 * ====================================================================== */

/**
 * @brief K-PKE.KeyGen: deterministically derives a public/secret key pair from @p coins.
 *
 *  - rho   = G(coins || k)[0..32]    public seed for matrix A
 *  - sigma = G(coins || k)[32..64]   secret seed for noise sampling
 *  - s, e ~ CBD(eta1, sigma) → t = A*s + e in NTT form
 *  - pk = pack(t) || rho, sk = pack(s)
 */
static void mpq_kem1024_indcpa_keypair_derand(uint8_t pk[KEM_INDCPA_PUBLICKEYBYTES],
                                  uint8_t sk[KEM_INDCPA_SECRETKEYBYTES],
                                  const uint8_t coins[KEM_SYMBYTES]) {
    uint8_t buf[2 * KEM_SYMBYTES];
    uint8_t input[KEM_SYMBYTES + 1];
    memcpy(input, coins, KEM_SYMBYTES);
    input[KEM_SYMBYTES] = (uint8_t)KEM_K;
    mpq_sha3_512(buf, input, sizeof(input));

    const uint8_t *rho = buf;
    const uint8_t *sigma = buf + KEM_SYMBYTES;

    mpq_kem1024_polyvec a[KEM_K];
    mpq_kem1024_gen_matrix(a, rho, 0);

    mpq_kem1024_polyvec s, e;
    uint8_t nonce = 0;
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem1024_poly_getnoise_eta1(&s.vec[i], sigma, nonce++);
    }
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem1024_poly_getnoise_eta1(&e.vec[i], sigma, nonce++);
    }

    mpq_kem1024_polyvec_ntt(&s);
    mpq_kem1024_polyvec_ntt(&e);

    mpq_kem1024_polyvec t_hat;
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem1024_polyvec_basemul_acc_montgomery(&t_hat.vec[i], &a[i], &s);
        mpq_kem_poly_tomont(&t_hat.vec[i]);
    }
    mpq_kem1024_polyvec_add(&t_hat, &t_hat, &e);
    mpq_kem1024_polyvec_reduce(&t_hat);

    mpq_kem1024_polyvec_tobytes(pk, &t_hat);
    memcpy(pk + KEM_POLYVECBYTES, rho, KEM_SYMBYTES);
    mpq_kem1024_polyvec_tobytes(sk, &s);

    minipq_zeroize(input, sizeof input);
    minipq_zeroize(buf, sizeof buf);
    minipq_zeroize(&s, sizeof s);
    minipq_zeroize(&e, sizeof e);
}

/**
 * @brief K-PKE.Encrypt: encrypts a 32-byte message under @p pk using random @p coins.
 *
 *  - r ~ CBD(eta1, coins), e1 ~ CBD(eta2, coins), e2 ~ CBD(eta2, coins)
 *  - u = A^T * r + e1                 (in coefficient form, after invNTT)
 *  - v = t^T * r + e2 + Decompress_1(m)
 *  - ct = Compress_du(u) || Compress_dv(v)
 */
static void mpq_kem1024_indcpa_enc(uint8_t c[KEM_INDCPA_CIPHERTEXTBYTES],
                       const uint8_t m[KEM_SYMBYTES],
                       const uint8_t pk[KEM_INDCPA_PUBLICKEYBYTES],
                       const uint8_t coins[KEM_SYMBYTES]) {
    mpq_kem1024_polyvec t_hat;
    mpq_kem1024_polyvec_frombytes(&t_hat, pk);

    const uint8_t *rho = pk + KEM_POLYVECBYTES;

    mpq_kem1024_polyvec at[KEM_K];
    mpq_kem1024_gen_matrix(at, rho, 1);

    mpq_kem1024_polyvec rvec, e1;
    mpq_kem_poly e2;
    uint8_t nonce = 0;
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem1024_poly_getnoise_eta1(&rvec.vec[i], coins, nonce++);
    }
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem1024_poly_getnoise_eta2(&e1.vec[i], coins, nonce++);
    }
    mpq_kem1024_poly_getnoise_eta2(&e2, coins, nonce);

    mpq_kem1024_polyvec_ntt(&rvec);

    mpq_kem1024_polyvec u;
    for (unsigned i = 0; i < KEM_K; i++) {
        mpq_kem1024_polyvec_basemul_acc_montgomery(&u.vec[i], &at[i], &rvec);
    }
    mpq_kem1024_polyvec_invntt_tomont(&u);
    mpq_kem1024_polyvec_add(&u, &u, &e1);
    mpq_kem1024_polyvec_reduce(&u);

    mpq_kem_poly v;
    mpq_kem1024_polyvec_basemul_acc_montgomery(&v, &t_hat, &rvec);
    mpq_kem_poly_invntt_tomont(&v);
    mpq_kem_poly_add(&v, &v, &e2);

    mpq_kem_poly mp;
    mpq_kem_poly_frommsg(&mp, m);
    mpq_kem_poly_add(&v, &v, &mp);
    mpq_kem_poly_reduce(&v);

    mpq_kem1024_polyvec_compress_du(c, &u);
    mpq_kem1024_poly_compress_dv(c + KEM_POLYVECCOMPRESSEDBYTES, &v);

    minipq_zeroize(&mp, sizeof mp);
    minipq_zeroize(&rvec, sizeof rvec);
    minipq_zeroize(&e1, sizeof e1);
    minipq_zeroize(&e2, sizeof e2);
}

/**
 * @brief K-PKE.Decrypt: recovers the 32-byte message from a ciphertext.
 *
 * Computes m' ≈ v - s^T * u, rounds each coefficient to the nearest
 * message bit. Correct decryption requires the accumulated noise to remain within
 * the decoding threshold; ML-KEM has a negligible failure probability.
 */
static void mpq_kem1024_indcpa_dec(uint8_t m[KEM_SYMBYTES],
                       const uint8_t c[KEM_INDCPA_CIPHERTEXTBYTES],
                       const uint8_t sk[KEM_INDCPA_SECRETKEYBYTES]) {
    mpq_kem1024_polyvec u, s;
    mpq_kem1024_polyvec_decompress_du(&u, c);
    mpq_kem_poly v;
    mpq_kem1024_poly_decompress_dv(&v, c + KEM_POLYVECCOMPRESSEDBYTES);

    mpq_kem1024_polyvec_frombytes(&s, sk);

    mpq_kem1024_polyvec_ntt(&u);

    mpq_kem_poly mp;
    mpq_kem1024_polyvec_basemul_acc_montgomery(&mp, &s, &u);
    mpq_kem_poly_invntt_tomont(&mp);

    mpq_kem_poly_sub(&mp, &v, &mp);
    mpq_kem_poly_reduce(&mp);

    mpq_kem_poly_tomsg(m, &mp);
    minipq_zeroize(&s, sizeof s);
    minipq_zeroize(&mp, sizeof mp);
}

/* ========================================================================
 *  ML-KEM public API: IND-CCA via Fujisaki-Okamoto on top of K-PKE
 * ====================================================================== */

/**
 * @brief Deterministic key generation from two 32-byte seeds.
 *
 * Bundles the K-PKE secret with a copy of the public key, the public
 * key's hash and an implicit-rejection seed @p z, in the layout
 * @c sk = sk_pke || ek || H(ek) || z mandated by FIPS 203.
 *
 * @param pk Output public key (KEM_API_PUBLIC_KEY_SIZE bytes).
 * @param sk Output secret key (KEM_API_SECRET_KEY_SIZE bytes).
 * @param d  Seed for the underlying K-PKE key generation.
 * @param z  Seed for the implicit-rejection secret in decapsulation.
 */
MPQ_INTERNAL void KEM_FN_KEYPAIR_DERAND(uint8_t pk[KEM_API_PUBLIC_KEY_SIZE],
                           uint8_t sk[KEM_API_SECRET_KEY_SIZE],
                           const uint8_t d[32], const uint8_t z[32]) {
    mpq_kem1024_indcpa_keypair_derand(pk, sk, d);

    /* sk = sk_pke || ek || H(ek) || z */
    memcpy(sk + KEM_INDCPA_SECRETKEYBYTES, pk, KEM_INDCPA_PUBLICKEYBYTES);
    mpq_sha3_256(sk + KEM_INDCPA_SECRETKEYBYTES + KEM_INDCPA_PUBLICKEYBYTES,
                pk, KEM_INDCPA_PUBLICKEYBYTES);
    memcpy(sk + KEM_INDCPA_SECRETKEYBYTES + KEM_INDCPA_PUBLICKEYBYTES + KEM_SYMBYTES,
           z, KEM_SYMBYTES);
}



/**
 * @brief Deterministic encapsulation given an external 32-byte message.
 *
 *  - (K, r) = G(m || H(ek))      derive shared secret and PKE coins together
 *  - ct = K-PKE.Encrypt(ek, m, r)
 *  - return (K, ct)
 *
 * Useful for KAT-style tests; production code should call @c KEM_FN_ENCAPS.
 */
MPQ_INTERNAL void KEM_FN_ENCAPS_DERAND(uint8_t ct[KEM_API_CIPHERTEXT_SIZE],
                          uint8_t ss[KEM_API_SHARED_SECRET_SIZE],
                          const uint8_t pk[KEM_API_PUBLIC_KEY_SIZE],
                          const uint8_t m[32]) {
    uint8_t buf[2 * KEM_SYMBYTES];
    memcpy(buf, m, KEM_SYMBYTES);
    mpq_sha3_256(buf + KEM_SYMBYTES, pk, KEM_INDCPA_PUBLICKEYBYTES);

    uint8_t kr[2 * KEM_SYMBYTES];
    mpq_sha3_512(kr, buf, sizeof(buf));

    mpq_kem1024_indcpa_enc(ct, m, pk, kr + KEM_SYMBYTES);
    memcpy(ss, kr, KEM_SYMBYTES);

    minipq_zeroize(buf, sizeof(buf));
    minipq_zeroize(kr, sizeof(kr));
}



/**
 * @brief Decapsulation with FO-CCA implicit rejection.
 *
 *  1. m' = K-PKE.Decrypt(sk_pke, ct)
 *  2. (K', r') = G(m' || h)            where h is the stored H(ek)
 *  3. ct' = K-PKE.Encrypt(ek, m', r')
 *  4. K_bar = J(z || ct)               implicit-rejection branch
 *  5. ss = K' if ct == ct' else K_bar  (constant-time selection)
 *
 * The implicit-rejection step ensures that an attacker who tampers
 * with the ciphertext gets a pseudorandom shared secret, not a clear
 * decryption error — a critical building block of the FO transform.
 */
MPQ_INTERNAL int KEM_FN_DECAPS(uint8_t ss[KEM_API_SHARED_SECRET_SIZE],
                  const uint8_t ct[KEM_API_CIPHERTEXT_SIZE],
                  const uint8_t sk[KEM_API_SECRET_KEY_SIZE]) {
    const uint8_t *sk_pke = sk;
    const uint8_t *pk_pke = sk + KEM_INDCPA_SECRETKEYBYTES;
    const uint8_t *h      = sk + KEM_INDCPA_SECRETKEYBYTES + KEM_INDCPA_PUBLICKEYBYTES;
    const uint8_t *z      = sk + KEM_INDCPA_SECRETKEYBYTES + KEM_INDCPA_PUBLICKEYBYTES + KEM_SYMBYTES;

    uint8_t m_prime[KEM_SYMBYTES];
    mpq_kem1024_indcpa_dec(m_prime, ct, sk_pke);

    uint8_t buf[2 * KEM_SYMBYTES];
    memcpy(buf, m_prime, KEM_SYMBYTES);
    memcpy(buf + KEM_SYMBYTES, h, KEM_SYMBYTES);

    uint8_t kr[2 * KEM_SYMBYTES];
    mpq_sha3_512(kr, buf, sizeof(buf));

    /* Recompute c' = K-PKE.Encrypt(pk, m', r') */
    uint8_t c_prime[KEM_INDCPA_CIPHERTEXTBYTES];
    mpq_kem1024_indcpa_enc(c_prime, m_prime, pk_pke, kr + KEM_SYMBYTES);

    /* Implicit rejection: if ct != c', output J(z || ct) instead of K' */
    int ok = mpq_ct_eq(ct, c_prime, KEM_INDCPA_CIPHERTEXTBYTES);

    uint8_t k_bar[KEM_SYMBYTES];
    {
        uint8_t input[KEM_SYMBYTES + KEM_INDCPA_CIPHERTEXTBYTES];
        memcpy(input, z, KEM_SYMBYTES);
        memcpy(input + KEM_SYMBYTES, ct, KEM_INDCPA_CIPHERTEXTBYTES);
        mpq_keccak_ctx kctx;
        mpq_shake256_init(&kctx);
        mpq_shake256_absorb(&kctx, input, sizeof(input));
        mpq_shake256_finalize(&kctx);
        mpq_shake256_squeeze(&kctx, k_bar, KEM_SYMBYTES);
        minipq_zeroize(input, sizeof(input));
        minipq_zeroize(&kctx, sizeof kctx);
    }

    uint8_t mask = mpq_ct_mask8((uint32_t)ok);
    for (unsigned i = 0; i < KEM_SYMBYTES; i++) {
        ss[i] = (uint8_t)((kr[i] & mask) | (k_bar[i] & ~mask));
    }

    minipq_zeroize(m_prime, sizeof(m_prime));
    minipq_zeroize(buf, sizeof(buf));
    minipq_zeroize(kr, sizeof(kr));
    minipq_zeroize(c_prime, sizeof(c_prime));
    minipq_zeroize(k_bar, sizeof(k_bar));

    return 0;
}

/* ─── Input validation (FIPS 203 §7.2 / §7.3) ──────────────────────────── */

/**
 * @brief Encapsulation key check (FIPS 203 §7.2, "modulus check").
 *
 * ByteEncode12(ByteDecode12(ek[0 : 384k])) == ek[0 : 384k], i.e. every packed
 * 12-bit coefficient of t̂ is < q. Reads public data only. The length ("type")
 * check is the caller's (fixed-size array here; the operation layer checks it).
 *
 * @return 0 if valid, -1 otherwise.
 */
MPQ_INTERNAL int KEM_FN_CHECK_EK(const uint8_t ek[KEM_API_PUBLIC_KEY_SIZE]) {
    unsigned bad = 0;
    for (size_t i = 0; i < KEM_POLYVECBYTES; i += 3) {
        unsigned c0 = (unsigned)ek[i] | ((unsigned)(ek[i + 1] & 0x0f) << 8);
        unsigned c1 = ((unsigned)ek[i + 1] >> 4) | ((unsigned)ek[i + 2] << 4);
        bad |= (unsigned)(c0 >= KEM_Q) | (unsigned)(c1 >= KEM_Q);
    }
    return bad ? -1 : 0;
}

/**
 * @brief Decapsulation key check (FIPS 203 §7.3, "hash check").
 *
 * H(dk[384k : 768k + 32]) == dk[768k + 32 : 768k + 64], i.e. the stored hash
 * matches the embedded encapsulation key. Reads ONLY the public parts of dk
 * (embedded ek and H(ek)); the secret dk_PKE and z are not touched. The
 * length check is the caller's.
 *
 * @return 0 if valid, -1 otherwise.
 */
MPQ_INTERNAL int KEM_FN_CHECK_DK(const uint8_t dk[KEM_API_SECRET_KEY_SIZE]) {
    uint8_t h[KEM_SYMBYTES];
    mpq_sha3_256(h, dk + KEM_INDCPA_SECRETKEYBYTES, KEM_INDCPA_PUBLICKEYBYTES);
    int ok = mpq_ct_eq(h, dk + KEM_INDCPA_SECRETKEYBYTES + KEM_INDCPA_PUBLICKEYBYTES, KEM_SYMBYTES);
    return ok ? 0 : -1;
}

#undef KEM_K
#undef KEM_ETA1
#undef KEM_ETA2
#undef KEM_DU
#undef KEM_DV
#undef KEM_FN_KEYPAIR_DERAND
#undef KEM_FN_ENCAPS_DERAND
#undef KEM_FN_DECAPS
#undef KEM_FN_CHECK_EK
#undef KEM_FN_CHECK_DK
#undef KEM_API_PUBLIC_KEY_SIZE
#undef KEM_API_SECRET_KEY_SIZE
#undef KEM_API_CIPHERTEXT_SIZE
#undef KEM_API_SHARED_SECRET_SIZE
#undef KEM_POLYVECBYTES
#undef KEM_POLYCOMPRESSEDBYTES
#undef KEM_POLYVECCOMPRESSEDBYTES
#undef KEM_INDCPA_PUBLICKEYBYTES
#undef KEM_INDCPA_SECRETKEYBYTES
#undef KEM_INDCPA_CIPHERTEXTBYTES
#undef KEM_PUBLICKEYBYTES
#undef KEM_SECRETKEYBYTES
#undef KEM_CIPHERTEXTBYTES

/**
 * @file mldsa_core.h
 * @brief Parameter-independent ML-DSA (FIPS 204) ring arithmetic, NTT,
 *        sampling, t0/t1 bitpacking and mu hashing primitives.
 *
 * Shared internal core included by @c mldsa_impl.h. Contains only
 * definitions that are identical across all FIPS 204 ML-DSA parameter sets
 * (ring R_q = Z_q[X]/(X^256 + 1) with q = 8380417, d = 13).
 */

#define DSA_N      256
#define DSA_Q      8380417
#define DSA_QINV   58728449   /* q^-1 mod 2^32 */
#define DSA_D      13

#define DSA_POLYT0_PACKEDBYTES   416
#define DSA_POLYT1_PACKEDBYTES   320

#define DSA_SEEDBYTES 32
#define DSA_TRBYTES   64
#define DSA_RNDBYTES  32

/**
 * @brief Polynomial of degree < N = 256 over Z_q with int32 coefficients.
 */
typedef struct { int32_t coeffs[DSA_N]; } mpq_dsa_poly;

/**
 * @brief NTT zetas in Montgomery domain.
 *
 * @c mpq_dsa_ZETAS[0] is 0. The formula does not hold at i = 0, and that entry
 * is not read: forward NTT starts at @c mpq_dsa_ZETAS[1] (@c ++k from 0),
 * inverse NTT stops at @c mpq_dsa_ZETAS[1]. For all other indices:
 * @c mpq_dsa_ZETAS[i] = zeta^BitRev8(i) * R mod q (signed in [-q/2, q/2))
 * with zeta = 1753 (a primitive 512-th root of unity mod q) and
 * R = 2^32 (the Montgomery radix used by the NTT here).
 */
static const int32_t mpq_dsa_ZETAS[256] = {
          0,      25847,   -2608894,    -518909,     237124,    -777960,    -876248,     466468,
    1826347,    2353451,    -359251,   -2091905,    3119733,   -2884855,    3111497,    2680103,
    2725464,    1024112,   -1079900,    3585928,    -549488,   -1119584,    2619752,   -2108549,
   -2118186,   -3859737,   -1399561,   -3277672,    1757237,     -19422,    4010497,     280005,
    2706023,      95776,    3077325,    3530437,   -1661693,   -3592148,   -2537516,    3915439,
   -3861115,   -3043716,    3574422,   -2867647,    3539968,    -300467,    2348700,    -539299,
   -1699267,   -1643818,    3505694,   -3821735,    3507263,   -2140649,   -1600420,    3699596,
     811944,     531354,     954230,    3881043,    3900724,   -2556880,    2071892,   -2797779,
   -3930395,   -1528703,   -3677745,   -3041255,   -1452451,    3475950,    2176455,   -1585221,
   -1257611,    1939314,   -4083598,   -1000202,   -3190144,   -3157330,   -3632928,     126922,
    3412210,    -983419,    2147896,    2715295,   -2967645,   -3693493,    -411027,   -2477047,
    -671102,   -1228525,     -22981,   -1308169,    -381987,    1349076,    1852771,   -1430430,
   -3343383,     264944,     508951,    3097992,      44288,   -1100098,     904516,    3958618,
   -3724342,      -8578,    1653064,   -3249728,    2389356,    -210977,     759969,   -1316856,
     189548,   -3553272,    3159746,   -1851402,   -2409325,    -177440,    1315589,    1341330,
    1285669,   -1584928,    -812732,   -1439742,   -3019102,   -3881060,   -3628969,    3839961,
    2091667,    3407706,    2316500,    3817976,   -3342478,    2244091,   -2446433,   -3562462,
     266997,    2434439,   -1235728,    3513181,   -3520352,   -3759364,   -1197226,   -3193378,
     900702,    1859098,     909542,     819034,     495491,   -1613174,     -43260,    -522500,
    -655327,   -3122442,    2031748,    3207046,   -3556995,    -525098,    -768622,   -3595838,
     342297,     286988,   -2437823,    4108315,    3437287,   -3342277,    1735879,     203044,
    2842341,    2691481,   -2590150,    1265009,    4055324,    1247620,    2486353,    1595974,
   -3767016,    1250494,    2635921,   -3548272,   -2994039,    1869119,    1903435,   -1050970,
   -1333058,    1237275,   -3318210,   -1430225,    -451100,    1312455,    3306115,   -1962642,
   -1279661,    1917081,   -2546312,   -1374803,    1500165,     777191,    2235880,    3406031,
    -542412,   -2831860,   -1671176,   -1846953,   -2584293,   -3724270,     594136,   -3776993,
   -2013608,    2432395,    2454455,    -164721,    1957272,    3369112,     185531,   -1207385,
   -3183426,     162844,    1616392,    3014001,     810149,    1652634,   -3694233,   -1799107,
   -3038916,    3523897,    3866901,     269760,    2213111,    -975884,    1717735,     472078,
    -426683,    1723600,   -1803090,    1910376,   -1667432,   -1104333,    -260646,   -3833893,
   -2939036,   -2235985,    -420899,   -2286327,     183443,    -976891,    1612842,   -3545687,
    -554416,    3919660,     -48306,   -1362209,    3937738,    1400424,    -846154,    1976782
};

/* ========================================================================
 *  Modular reduction primitives
 * ====================================================================== */

/**
 * @brief Montgomery reduction: returns @c (a / R) mod q with R = 2^32.
 *
 * Output is in (-q, q); used to bring 64-bit partial products back to
 * a 32-bit signed range.
 */
static int32_t mpq_dsa_montgomery_reduce(int64_t a) {
    /* a * q^-1 mod 2^32. Unsigned multiplication avoids signed int overflow UB
     * (caught by UBSan) while producing the identical bit pattern; conversion
     * to int32_t matches the reference implementation. */
    int32_t t = (int32_t)((uint32_t)a * (uint32_t)DSA_QINV);
    t = (int32_t)((a - (int64_t)t * DSA_Q) >> 32);
    return t;
}

/**
 * @brief Reduction mod q. Not (-q/2, q/2]. For every int32 whose
 *        a+(1<<22) stays in range, the result is in [-6283009, 6283008]
 *        (measured 2026-11-10). Norm checks are consistent with that.
 */
static int32_t mpq_dsa_reduce32(int32_t a) {
    int32_t t = (a + (1 << 22)) >> 23;
    t = a - t * DSA_Q;
    return t;
}

/**
 * @brief Adds q to negative values: maps signed [-q+1, q-1] to [0, q).
 */
static int32_t mpq_dsa_caddq(int32_t a) {
    uint32_t mask = 0u - ((uint32_t)a >> 31);
    return (int32_t)((uint32_t)a + (mask & (uint32_t)DSA_Q));
}

/**
 * @brief Splits @p a as a = a1 * 2^d + a0 with |a0| <= 2^(d-1).
 *
 * @return The high part a1; @p *a0 receives the low part.
 */
static int32_t mpq_dsa_power2round(int32_t a, int32_t *a0) {
    int32_t a1 = (a + (1 << (DSA_D - 1)) - 1) >> DSA_D;
    *a0 = a - (a1 << DSA_D);
    return a1;
}

/* ========================================================================
 *  Number Theoretic Transform
 *
 *  In ML-DSA the ring R_q = Z_q[X]/(X^256 + 1) splits completely into
 *  256 linear factors X - zeta_i, so basemul reduces to a single
 *  pointwise multiply (no quadratic factors as in ML-KEM).
 * ====================================================================== */

/**
 * @brief In-place forward NTT.
 */
static void mpq_dsa_poly_ntt(mpq_dsa_poly *a) {
    unsigned int len, start, j, k = 0;
    int32_t zeta, t;
    for (len = 128; len > 0; len >>= 1) {
        for (start = 0; start < DSA_N; start = j + len) {
            zeta = mpq_dsa_ZETAS[++k];
            for (j = start; j < start + len; j++) {
                t = mpq_dsa_montgomery_reduce((int64_t)zeta * a->coeffs[j + len]);
                a->coeffs[j + len] = a->coeffs[j] - t;
                a->coeffs[j]       = a->coeffs[j] + t;
            }
        }
    }
}

/**
 * @brief In-place inverse NTT, leaving the result in Montgomery domain.
 *
 * Final scale by @c f = mont^2 / N folds in 1/N together with one
 * Montgomery factor.
 */
static void mpq_dsa_poly_invntt_tomont(mpq_dsa_poly *a) {
    unsigned int len, start, j, k = 256;
    int32_t t, zeta;
    const int32_t f = 41978; /* mont^2 / 256 */
    for (len = 1; len < DSA_N; len <<= 1) {
        for (start = 0; start < DSA_N; start = j + len) {
            zeta = -mpq_dsa_ZETAS[--k];
            for (j = start; j < start + len; j++) {
                t = a->coeffs[j];
                a->coeffs[j]       = t + a->coeffs[j + len];
                a->coeffs[j + len] = t - a->coeffs[j + len];
                a->coeffs[j + len] = mpq_dsa_montgomery_reduce((int64_t)zeta * a->coeffs[j + len]);
            }
        }
    }
    for (j = 0; j < DSA_N; j++) {
        a->coeffs[j] = mpq_dsa_montgomery_reduce((int64_t)f * a->coeffs[j]);
    }
}

/**
 * @brief Pointwise multiplication in NTT domain (Montgomery form).
 */
static void mpq_dsa_poly_pointwise_montgomery(mpq_dsa_poly *c, const mpq_dsa_poly *a, const mpq_dsa_poly *b) {
    for (unsigned i = 0; i < DSA_N; i++) {
        c->coeffs[i] = mpq_dsa_montgomery_reduce((int64_t)a->coeffs[i] * b->coeffs[i]);
    }
}

/* ========================================================================
 *  Polynomial arithmetic and bound checks
 *
 *  Operations here mostly do not reduce coefficients; the caller is
 *  expected to call @c mpq_dsa_poly_reduce / @c mpq_dsa_poly_caddq when canonical form
 *  is needed (e.g. before packing or norm checks).
 * ====================================================================== */

static void mpq_dsa_poly_add(mpq_dsa_poly *c, const mpq_dsa_poly *a, const mpq_dsa_poly *b) {
    for (unsigned i = 0; i < DSA_N; i++) c->coeffs[i] = a->coeffs[i] + b->coeffs[i];
}
static void mpq_dsa_poly_sub(mpq_dsa_poly *c, const mpq_dsa_poly *a, const mpq_dsa_poly *b) {
    for (unsigned i = 0; i < DSA_N; i++) c->coeffs[i] = a->coeffs[i] - b->coeffs[i];
}
static void mpq_dsa_poly_shiftl(mpq_dsa_poly *a) {
    for (unsigned i = 0; i < DSA_N; i++) a->coeffs[i] <<= DSA_D;
}
static void mpq_dsa_poly_reduce(mpq_dsa_poly *a) {
    for (unsigned i = 0; i < DSA_N; i++) a->coeffs[i] = mpq_dsa_reduce32(a->coeffs[i]);
}
static void mpq_dsa_poly_caddq(mpq_dsa_poly *a) {
    for (unsigned i = 0; i < DSA_N; i++) a->coeffs[i] = mpq_dsa_caddq(a->coeffs[i]);
}

/**
 * @brief Returns 1 if any |coefficient| >= @p bound, else 0.
 *
 * Used in the rejection-sampling step of signing to enforce the norm
 * constraints on @c z, @c r0 and @c ct0.
 */
static int mpq_dsa_poly_chknorm(const mpq_dsa_poly *a, int32_t bound) {
    if (bound <= 0 || bound > (DSA_Q - 1) / 8) return 1;
    uint32_t ub = (uint32_t)bound - 1u;
    uint32_t acc = 0;
    for (unsigned i = 0; i < DSA_N; i++) {
        uint32_t c = (uint32_t)a->coeffs[i];
        uint32_t sign = 0u - (c >> 31);
        uint32_t t = (c ^ sign) - sign;
        acc |= (t >> 31) | ((ub - t) >> 31);
    }
    return (int)mpq_ct_barrier_u32(acc & 1u);
}

static void mpq_dsa_poly_power2round(mpq_dsa_poly *a1, mpq_dsa_poly *a0, const mpq_dsa_poly *a) {
    for (unsigned i = 0; i < DSA_N; i++) {
        a1->coeffs[i] = mpq_dsa_power2round(a->coeffs[i], &a0->coeffs[i]);
    }
}

/* ========================================================================
 *  Parameter-independent sampling and bitpacking (A, t0, t1, mu)
 * ====================================================================== */

/**
 * @brief Rejection-samples uniform-mod-q 23-bit values from a SHAKE stream.
 */
static unsigned mpq_dsa_rej_uniform(int32_t *a, unsigned len, const uint8_t *buf, unsigned buflen) {
    unsigned ctr = 0, pos = 0;
    while (ctr < len && pos + 3 <= buflen) {
        uint32_t t = (uint32_t)buf[pos] | ((uint32_t)buf[pos+1] << 8) | ((uint32_t)buf[pos+2] << 16);
        t &= 0x7fffff;
        pos += 3;
        if (t < (uint32_t)DSA_Q) a[ctr++] = (int32_t)t;
    }
    return ctr;
}

/**
 * @brief Samples a uniform-mod-q polynomial (one entry of the matrix A).
 */
static void mpq_dsa_poly_uniform(mpq_dsa_poly *a, const uint8_t seed[34]) {
    mpq_keccak_ctx ctx;
    mpq_shake128_init(&ctx);
    mpq_keccak_public_unwiped(&ctx);
    mpq_shake128_absorb(&ctx, seed, 34);
    mpq_shake128_finalize(&ctx);

    uint8_t buf[168 + 2];
    unsigned ctr = 0, off = 0;
    while (ctr < DSA_N) {
        mpq_shake128_squeeze(&ctx, buf + off, 168);
        unsigned have = off + 168;
        unsigned got = mpq_dsa_rej_uniform(a->coeffs + ctr, DSA_N - ctr, buf, have);
        ctr += got;
        off = have - (have / 3) * 3;
        for (unsigned i = 0; i < off; i++) buf[i] = buf[(have / 3) * 3 + i];
    }
}

/**
 * @brief Packs a polynomial of t0 coefficients (13 bits each).
 */
static void mpq_dsa_polyt0_pack(uint8_t r[DSA_POLYT0_PACKEDBYTES], const mpq_dsa_poly *a) {
    uint32_t t[8];
    for (unsigned i = 0; i < DSA_N / 8; i++) {
        for (unsigned j = 0; j < 8; j++) t[j] = (uint32_t)((1 << (DSA_D - 1)) - a->coeffs[8*i + j]);
        r[13*i +  0] = (uint8_t)(t[0]);
        r[13*i +  1] = (uint8_t)(t[0] >> 8);
        r[13*i +  1] |= (uint8_t)(t[1] << 5);
        r[13*i +  2] = (uint8_t)(t[1] >> 3);
        r[13*i +  3] = (uint8_t)(t[1] >> 11);
        r[13*i +  3] |= (uint8_t)(t[2] << 2);
        r[13*i +  4] = (uint8_t)(t[2] >> 6);
        r[13*i +  4] |= (uint8_t)(t[3] << 7);
        r[13*i +  5] = (uint8_t)(t[3] >> 1);
        r[13*i +  6] = (uint8_t)(t[3] >> 9);
        r[13*i +  6] |= (uint8_t)(t[4] << 4);
        r[13*i +  7] = (uint8_t)(t[4] >> 4);
        r[13*i +  8] = (uint8_t)(t[4] >> 12);
        r[13*i +  8] |= (uint8_t)(t[5] << 1);
        r[13*i +  9] = (uint8_t)(t[5] >> 7);
        r[13*i +  9] |= (uint8_t)(t[6] << 6);
        r[13*i + 10] = (uint8_t)(t[6] >> 2);
        r[13*i + 11] = (uint8_t)(t[6] >> 10);
        r[13*i + 11] |= (uint8_t)(t[7] << 3);
        r[13*i + 12] = (uint8_t)(t[7] >> 5);
    }
    minipq_zeroize(t, sizeof t);
}

static void mpq_dsa_polyt0_unpack(mpq_dsa_poly *r, const uint8_t a[DSA_POLYT0_PACKEDBYTES]) {
    for (unsigned i = 0; i < DSA_N / 8; i++) {
        r->coeffs[8*i + 0]  = (int32_t)a[13*i +  0];
        r->coeffs[8*i + 0] |= (int32_t)a[13*i +  1] << 8;
        r->coeffs[8*i + 0] &= 0x1FFF;

        r->coeffs[8*i + 1]  = (int32_t)a[13*i +  1] >> 5;
        r->coeffs[8*i + 1] |= (int32_t)a[13*i +  2] << 3;
        r->coeffs[8*i + 1] |= (int32_t)a[13*i +  3] << 11;
        r->coeffs[8*i + 1] &= 0x1FFF;

        r->coeffs[8*i + 2]  = (int32_t)a[13*i +  3] >> 2;
        r->coeffs[8*i + 2] |= (int32_t)a[13*i +  4] << 6;
        r->coeffs[8*i + 2] &= 0x1FFF;

        r->coeffs[8*i + 3]  = (int32_t)a[13*i +  4] >> 7;
        r->coeffs[8*i + 3] |= (int32_t)a[13*i +  5] << 1;
        r->coeffs[8*i + 3] |= (int32_t)a[13*i +  6] << 9;
        r->coeffs[8*i + 3] &= 0x1FFF;

        r->coeffs[8*i + 4]  = (int32_t)a[13*i +  6] >> 4;
        r->coeffs[8*i + 4] |= (int32_t)a[13*i +  7] << 4;
        r->coeffs[8*i + 4] |= (int32_t)a[13*i +  8] << 12;
        r->coeffs[8*i + 4] &= 0x1FFF;

        r->coeffs[8*i + 5]  = (int32_t)a[13*i +  8] >> 1;
        r->coeffs[8*i + 5] |= (int32_t)a[13*i +  9] << 7;
        r->coeffs[8*i + 5] &= 0x1FFF;

        r->coeffs[8*i + 6]  = (int32_t)a[13*i +  9] >> 6;
        r->coeffs[8*i + 6] |= (int32_t)a[13*i + 10] << 2;
        r->coeffs[8*i + 6] |= (int32_t)a[13*i + 11] << 10;
        r->coeffs[8*i + 6] &= 0x1FFF;

        r->coeffs[8*i + 7]  = (int32_t)a[13*i + 11] >> 3;
        r->coeffs[8*i + 7] |= (int32_t)a[13*i + 12] << 5;
        r->coeffs[8*i + 7] &= 0x1FFF;

        for (unsigned j = 0; j < 8; j++) r->coeffs[8*i + j] = (1 << (DSA_D - 1)) - r->coeffs[8*i + j];
    }
}

static void mpq_dsa_polyt1_pack(uint8_t r[DSA_POLYT1_PACKEDBYTES], const mpq_dsa_poly *a) {
    for (unsigned i = 0; i < DSA_N / 4; i++) {
        r[5*i + 0] = (uint8_t)(a->coeffs[4*i + 0]);
        r[5*i + 1] = (uint8_t)((a->coeffs[4*i + 0] >> 8) | (a->coeffs[4*i + 1] << 2));
        r[5*i + 2] = (uint8_t)((a->coeffs[4*i + 1] >> 6) | (a->coeffs[4*i + 2] << 4));
        r[5*i + 3] = (uint8_t)((a->coeffs[4*i + 2] >> 4) | (a->coeffs[4*i + 3] << 6));
        r[5*i + 4] = (uint8_t)(a->coeffs[4*i + 3] >> 2);
    }
}

static void mpq_dsa_polyt1_unpack(mpq_dsa_poly *r, const uint8_t a[DSA_POLYT1_PACKEDBYTES]) {
    for (unsigned i = 0; i < DSA_N / 4; i++) {
        r->coeffs[4*i + 0] = (int32_t)((((uint32_t)a[5*i + 0])      | ((uint32_t)a[5*i + 1] << 8)) & 0x3FF);
        r->coeffs[4*i + 1] = (int32_t)((((uint32_t)a[5*i + 1] >> 2) | ((uint32_t)a[5*i + 2] << 6)) & 0x3FF);
        r->coeffs[4*i + 2] = (int32_t)((((uint32_t)a[5*i + 2] >> 4) | ((uint32_t)a[5*i + 3] << 4)) & 0x3FF);
        r->coeffs[4*i + 3] = (int32_t)((((uint32_t)a[5*i + 3] >> 6) | ((uint32_t)a[5*i + 4] << 2)) & 0x3FF);
    }
}

/**
 * @brief Computes the message digest @c mu = SHAKE-256(tr || M').
 *
 * Per FIPS 204 the prehashed message is
 *
 *   M' = 0x00 || OctetEncode(|ctx|, 1) || ctx || msg
 *
 * which binds the optional application context @p ctx into the
 * signature without ambiguity. We pass @c 0x00 || |ctx| || ctx || msg
 * to a fresh SHAKE-256 instance and squeeze 64 bytes.
 */
static void mpq_dsa_compute_mu(uint8_t mu[64], const uint8_t tr[64], const uint8_t *ctx, size_t ctx_len,
                       const uint8_t *msg, size_t msg_len) {
    /* mu = H(tr || 0x00 || ctx_len || ctx || msg) per FIPS 204 with empty domain separator */
    mpq_keccak_ctx ks;
    mpq_shake256_init(&ks);
    mpq_shake256_absorb(&ks, tr, 64);
    uint8_t prefix[2] = { 0x00, (uint8_t)ctx_len };
    mpq_shake256_absorb(&ks, prefix, 2);
    if (ctx_len > 0) mpq_shake256_absorb(&ks, ctx, ctx_len);
    mpq_shake256_absorb(&ks, msg, msg_len);
    mpq_shake256_finalize(&ks);
    mpq_shake256_squeeze(&ks, mu, 64);
    minipq_zeroize(&ks, sizeof ks);
}

/*
 * src/mldsa/mldsa44.c — ML-DSA-44 (FIPS 204, k = 4, l = 4) instantiation.
 * Derived from LC commit 828b09597e099916baefd9f2d6be6a98e0281902.
 * Copyright (c) 2026 Ugur Toprakdeviren
 * SPDX-License-Identifier: MIT
 */

#define DSA_K                   4
#define DSA_L                   4
#define DSA_ETA                 2
#define DSA_TAU                 39
#define DSA_BETA                78
#define DSA_GAMMA1              (1 << 17)
#define DSA_GAMMA2              ((DSA_Q - 1) / 88)
#define DSA_OMEGA               80
#define DSA_C_TILDE_BYTES       32
#define DSA_POLYZ_PACKEDBYTES   576
#define DSA_POLYW1_PACKEDBYTES  192
#define DSA_POLYETA_PACKEDBYTES 96

#define DSA_FN_KEYPAIR_DERAND   mpq_dsa44_keypair_derand
#define DSA_FN_SIGN_DERAND      mpq_dsa44_sign_derand
#define DSA_FN_VERIFY           mpq_dsa44_verify
#define DSA_API_PUBLIC_KEY_SIZE 1312
#define DSA_API_SECRET_KEY_SIZE 2560
#define DSA_API_SIGNATURE_SIZE  2420

// ReSharper disable CppNonInlineFunctionDefinitionInHeaderFile

/*
 * This is a parameterized implementation template, not a public header.
 * Each including translation unit defines its own external API symbols.
 * External function definitions are intentional.
 *
 * Include once per translation unit after defining the parameter set
 * and public API aliases. ML-DSA-44, ML-DSA-65, and ML-DSA-87 are enabled.
 */

#define DSA_POLYVECH_PACKEDBYTES (DSA_OMEGA + DSA_K)

#define DSA_PUBLICKEYBYTES (DSA_SEEDBYTES + DSA_K * DSA_POLYT1_PACKEDBYTES)
#define DSA_SECRETKEYBYTES \
    (2 * DSA_SEEDBYTES + DSA_TRBYTES + \
     (DSA_L + DSA_K) * DSA_POLYETA_PACKEDBYTES + \
     DSA_K * DSA_POLYT0_PACKEDBYTES)
#define DSA_SIGNATUREBYTES \
    (DSA_C_TILDE_BYTES + DSA_L * DSA_POLYZ_PACKEDBYTES + DSA_POLYVECH_PACKEDBYTES)

/* Public API size invariants. */
_Static_assert(DSA_PUBLICKEYBYTES == DSA_API_PUBLIC_KEY_SIZE,
               "ML-DSA public key size mismatch");
_Static_assert(DSA_SECRETKEYBYTES == DSA_API_SECRET_KEY_SIZE,
               "ML-DSA secret key size mismatch");
_Static_assert(DSA_SIGNATUREBYTES == DSA_API_SIGNATURE_SIZE,
               "ML-DSA signature size mismatch");

/* Supported FIPS 204 parameter combinations (ML-DSA-44, ML-DSA-65, and ML-DSA-87). */
_Static_assert((DSA_K == 4 && DSA_L == 4 && DSA_ETA == 2 &&
                DSA_TAU == 39 && DSA_BETA == 78 &&
                DSA_GAMMA1 == (1 << 17) &&
                DSA_GAMMA2 == ((DSA_Q - 1) / 88) &&
                DSA_OMEGA == 80 && DSA_C_TILDE_BYTES == 32 &&
                DSA_POLYZ_PACKEDBYTES == 576 &&
                DSA_POLYW1_PACKEDBYTES == 192 &&
                DSA_POLYETA_PACKEDBYTES == 96) ||
               (DSA_K == 6 && DSA_L == 5 && DSA_ETA == 4 &&
                DSA_TAU == 49 && DSA_BETA == 196 &&
                DSA_GAMMA1 == (1 << 19) &&
                DSA_GAMMA2 == ((DSA_Q - 1) / 32) &&
                DSA_OMEGA == 55 && DSA_C_TILDE_BYTES == 48 &&
                DSA_POLYZ_PACKEDBYTES == 640 &&
                DSA_POLYW1_PACKEDBYTES == 128 &&
                DSA_POLYETA_PACKEDBYTES == 128) ||
               (DSA_K == 8 && DSA_L == 7 && DSA_ETA == 2 &&
                DSA_TAU == 60 && DSA_BETA == 120 &&
                DSA_GAMMA1 == (1 << 19) &&
                DSA_GAMMA2 == ((DSA_Q - 1) / 32) &&
                DSA_OMEGA == 75 && DSA_C_TILDE_BYTES == 64 &&
                DSA_POLYZ_PACKEDBYTES == 640 &&
                DSA_POLYW1_PACKEDBYTES == 128 &&
                DSA_POLYETA_PACKEDBYTES == 96),
               "Unsupported ML-DSA parameter combination");

/**
 * @brief k-vector of polynomials (used for s2, t, w, h, …).
 */
typedef struct { mpq_dsa_poly vec[DSA_K]; } mpq_dsa44_polyveck;

/**
 * @brief l-vector of polynomials (used for s1, y, z, …).
 */
typedef struct { mpq_dsa_poly vec[DSA_L]; } mpq_dsa44_polyvecl;

/* ========================================================================
 *  Parameter-dependent rounding helpers (Decompose, MakeHint, UseHint)
 * ====================================================================== */

/**
 * @brief Splits @p a around 2*gamma2 as a = a1 * 2*gamma2 + a0
 *        with |a0| <= gamma2.
 *
 * Used to compute @c HighBits(a) = a1 (placed in @p out's return) and
 * @c LowBits(a) = a0 (in @p *a0).
 */
#if DSA_GAMMA2 == ((DSA_Q - 1) / 88)
static int32_t mpq_dsa44_decompose(int32_t a, int32_t *a0) {
    int32_t a1 = (a + 127) >> 7;
    a1 = (a1 * 11275 + (1 << 23)) >> 24;
    uint32_t wrap_mask = 0u - ((uint32_t)(43 - a1) >> 31);
    a1 = (int32_t)((uint32_t)a1 & ~wrap_mask);
    int32_t r0 = a - a1 * 2 * DSA_GAMMA2;
    uint32_t diff = (uint32_t)((DSA_Q - 1) / 2 - r0);
    uint32_t mask = 0u - (diff >> 31);
    *a0 = (int32_t)((uint32_t)r0 - (mask & (uint32_t)DSA_Q));
    return a1;
}
#elif DSA_GAMMA2 == ((DSA_Q - 1) / 32)
static int32_t mpq_dsa44_decompose(int32_t a, int32_t *a0) {
    int32_t a1 = (a + 127) >> 7;
    a1 = (a1 * 1025 + (1 << 21)) >> 22;
    a1 &= 15;
    int32_t r0 = a - a1 * 2 * DSA_GAMMA2;
    uint32_t diff = (uint32_t)((DSA_Q - 1) / 2 - r0);
    uint32_t mask = 0u - (diff >> 31);
    *a0 = (int32_t)((uint32_t)r0 - (mask & (uint32_t)DSA_Q));
    return a1;
}
#else
#error "Unsupported DSA_GAMMA2"
#endif

/**
 * @brief MakeHint(a0, a1): returns 1 iff @p a1 would change after adding @p a0.
 *
 * Branchless across all int32_t inputs (64-bit widened comparisons avoid
 * signed overflow even when rejected candidate stages run uniformly; B08).
 */
static unsigned int mpq_dsa44_make_hint(int32_t a0, int32_t a1) {
    uint32_t gt = (uint32_t)((uint64_t)((int64_t)DSA_GAMMA2 - (int64_t)a0) >> 63);
    uint32_t lt = (uint32_t)((uint64_t)((int64_t)a0 + (int64_t)DSA_GAMMA2) >> 63);
    uint32_t diff = (uint32_t)a0 + (uint32_t)DSA_GAMMA2;
    uint32_t eq = ((diff | (0u - diff)) >> 31) ^ 1u;
    uint32_t ua1 = (uint32_t)a1;
    uint32_t nz = (ua1 | (0u - ua1)) >> 31;
    return (unsigned int)(gt | lt | (eq & nz));
}

/**
 * @brief UseHint(a, hint): adjusts @c HighBits(a) using a single hint bit.
 */
#if DSA_GAMMA2 == ((DSA_Q - 1) / 88)
static int32_t mpq_dsa44_use_hint(int32_t a, unsigned int hint) {
    int32_t a0;
    int32_t a1 = mpq_dsa44_decompose(a, &a0);
    if (hint == 0) return a1;
    if (a0 > 0) return (a1 == 43) ? 0 : a1 + 1;
    return (a1 == 0) ? 43 : a1 - 1;
}
#elif DSA_GAMMA2 == ((DSA_Q - 1) / 32)
static int32_t mpq_dsa44_use_hint(int32_t a, unsigned int hint) {
    int32_t a0;
    int32_t a1 = mpq_dsa44_decompose(a, &a0);
    if (hint == 0) return a1;
    if (a0 > 0) return (a1 == 15) ? 0 : a1 + 1;
    return (a1 == 0) ? 15 : a1 - 1;
}
#else
#error "Unsupported DSA_GAMMA2"
#endif

static void mpq_dsa44_poly_decompose(mpq_dsa_poly *a1, mpq_dsa_poly *a0, const mpq_dsa_poly *a) {
    for (unsigned i = 0; i < DSA_N; i++) {
        a1->coeffs[i] = mpq_dsa44_decompose(a->coeffs[i], &a0->coeffs[i]);
    }
}

static unsigned mpq_dsa44_poly_make_hint(mpq_dsa_poly *h, const mpq_dsa_poly *a0, const mpq_dsa_poly *a1) {
    unsigned s = 0;
    for (unsigned i = 0; i < DSA_N; i++) {
        h->coeffs[i] = (int32_t)mpq_dsa44_make_hint(a0->coeffs[i], a1->coeffs[i]);
        s += (unsigned)h->coeffs[i];
    }
    return s;
}

static void mpq_dsa44_poly_use_hint(mpq_dsa_poly *b, const mpq_dsa_poly *a, const mpq_dsa_poly *h) {
    for (unsigned i = 0; i < DSA_N; i++) {
        b->coeffs[i] = mpq_dsa44_use_hint(a->coeffs[i], (unsigned)h->coeffs[i]);
    }
}

/* ========================================================================
 *  Polyvec helpers (mpq_dsa_poly arithmetic lifted to k- or l-vectors)
 * ====================================================================== */

static void mpq_dsa44_polyvecl_uniform_eta(mpq_dsa44_polyvecl *v, const uint8_t seed[64], uint16_t nonce);
static void mpq_dsa44_polyveck_uniform_eta(mpq_dsa44_polyveck *v, const uint8_t seed[64], uint16_t nonce);

static void mpq_dsa44_polyvecl_ntt(mpq_dsa44_polyvecl *v) { for (unsigned i = 0; i < DSA_L; i++) mpq_dsa_poly_ntt(&v->vec[i]); }
static void mpq_dsa44_polyveck_ntt(mpq_dsa44_polyveck *v) { for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_ntt(&v->vec[i]); }
static void mpq_dsa44_polyvecl_invntt_tomont(mpq_dsa44_polyvecl *v) { for (unsigned i = 0; i < DSA_L; i++) mpq_dsa_poly_invntt_tomont(&v->vec[i]); }
static void mpq_dsa44_polyveck_invntt_tomont(mpq_dsa44_polyveck *v) { for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_invntt_tomont(&v->vec[i]); }

static void mpq_dsa44_polyvecl_pointwise_poly_montgomery(mpq_dsa44_polyvecl *r, const mpq_dsa_poly *a, const mpq_dsa44_polyvecl *v) {
    for (unsigned i = 0; i < DSA_L; i++) mpq_dsa_poly_pointwise_montgomery(&r->vec[i], a, &v->vec[i]);
}
static void mpq_dsa44_polyveck_pointwise_poly_montgomery(mpq_dsa44_polyveck *r, const mpq_dsa_poly *a, const mpq_dsa44_polyveck *v) {
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_pointwise_montgomery(&r->vec[i], a, &v->vec[i]);
}

static void mpq_dsa44_polyvecl_pointwise_acc_montgomery(mpq_dsa_poly *w, const mpq_dsa44_polyvecl *u, const mpq_dsa44_polyvecl *v,
                                              mpq_dsa_poly *acc_t) {
    mpq_dsa_poly_pointwise_montgomery(w, &u->vec[0], &v->vec[0]);
    for (unsigned i = 1; i < DSA_L; i++) {
        mpq_dsa_poly_pointwise_montgomery(acc_t, &u->vec[i], &v->vec[i]);
        mpq_dsa_poly_add(w, w, acc_t);
    }
}

static void mpq_dsa44_polyvecl_add(mpq_dsa44_polyvecl *r, const mpq_dsa44_polyvecl *a, const mpq_dsa44_polyvecl *b) {
    for (unsigned i = 0; i < DSA_L; i++) mpq_dsa_poly_add(&r->vec[i], &a->vec[i], &b->vec[i]);
}
static void mpq_dsa44_polyveck_add(mpq_dsa44_polyveck *r, const mpq_dsa44_polyveck *a, const mpq_dsa44_polyveck *b) {
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_add(&r->vec[i], &a->vec[i], &b->vec[i]);
}
static void mpq_dsa44_polyveck_sub(mpq_dsa44_polyveck *r, const mpq_dsa44_polyveck *a, const mpq_dsa44_polyveck *b) {
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_sub(&r->vec[i], &a->vec[i], &b->vec[i]);
}
static void mpq_dsa44_polyveck_shiftl(mpq_dsa44_polyveck *v) { for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_shiftl(&v->vec[i]); }
static void mpq_dsa44_polyvecl_reduce(mpq_dsa44_polyvecl *v) { for (unsigned i = 0; i < DSA_L; i++) mpq_dsa_poly_reduce(&v->vec[i]); }
static void mpq_dsa44_polyveck_reduce(mpq_dsa44_polyveck *v) { for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_reduce(&v->vec[i]); }
static void mpq_dsa44_polyveck_caddq(mpq_dsa44_polyveck *v) { for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_caddq(&v->vec[i]); }

static int mpq_dsa44_polyvecl_chknorm(const mpq_dsa44_polyvecl *v, int32_t bound) {
    uint32_t bad = 0;
    for (unsigned i = 0; i < DSA_L; i++) {
        bad |= (uint32_t)mpq_dsa_poly_chknorm(&v->vec[i], bound);
    }
    return (int)mpq_ct_barrier_u32(bad);
}
static int mpq_dsa44_polyveck_chknorm(const mpq_dsa44_polyveck *v, int32_t bound) {
    uint32_t bad = 0;
    for (unsigned i = 0; i < DSA_K; i++) {
        bad |= (uint32_t)mpq_dsa_poly_chknorm(&v->vec[i], bound);
    }
    return (int)mpq_ct_barrier_u32(bad);
}

static void mpq_dsa44_polyveck_power2round(mpq_dsa44_polyveck *v1, mpq_dsa44_polyveck *v0, const mpq_dsa44_polyveck *v) {
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_power2round(&v1->vec[i], &v0->vec[i], &v->vec[i]);
}
static void mpq_dsa44_polyveck_decompose(mpq_dsa44_polyveck *v1, mpq_dsa44_polyveck *v0, const mpq_dsa44_polyveck *v) {
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa44_poly_decompose(&v1->vec[i], &v0->vec[i], &v->vec[i]);
}

static unsigned mpq_dsa44_polyveck_make_hint(mpq_dsa44_polyveck *h, const mpq_dsa44_polyveck *v0, const mpq_dsa44_polyveck *v1) {
    unsigned s = 0;
    for (unsigned i = 0; i < DSA_K; i++) s += mpq_dsa44_poly_make_hint(&h->vec[i], &v0->vec[i], &v1->vec[i]);
    return s;
}
static void mpq_dsa44_polyveck_use_hint(mpq_dsa44_polyveck *w, const mpq_dsa44_polyveck *u, const mpq_dsa44_polyveck *h) {
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa44_poly_use_hint(&w->vec[i], &u->vec[i], &h->vec[i]);
}

/* ========================================================================
 *  Parameter-dependent sampling routines (eta, gamma1, challenge)
 * ====================================================================== */

/**
 * @brief Rejection-samples coefficients in [-eta, eta] from a SHAKE stream.
 */
#if DSA_ETA == 2
static unsigned mpq_dsa44_rej_eta(int32_t *a, unsigned len, const uint8_t *buf, unsigned buflen) {
    unsigned ctr = 0, pos = 0;
    while (ctr < len && pos < buflen) {
        uint32_t t0 = buf[pos] & 0x0f;
        uint32_t t1 = buf[pos] >> 4;
        pos++;
        if (t0 < 15) {
            t0 -= ((205u * t0) >> 10) * 5u;
            a[ctr++] = (int32_t)(2 - (int32_t)t0);
        }
        if (ctr < len && t1 < 15) {
            t1 -= ((205u * t1) >> 10) * 5u;
            a[ctr++] = (int32_t)(2 - (int32_t)t1);
        }
    }
    return ctr;
}
#elif DSA_ETA == 4
static unsigned mpq_dsa44_rej_eta(int32_t *a, unsigned len, const uint8_t *buf, unsigned buflen) {
    unsigned ctr = 0, pos = 0;
    while (ctr < len && pos < buflen) {
        uint32_t t0 = buf[pos] & 0x0f;
        uint32_t t1 = buf[pos] >> 4;
        pos++;
        if (t0 < 9) a[ctr++] = (int32_t)(4 - t0);
        if (ctr < len && t1 < 9) a[ctr++] = (int32_t)(4 - t1);
    }
    return ctr;
}
#else
#error "Unsupported DSA_ETA"
#endif

/**
 * @brief Samples a polynomial with coefficients uniform in [-eta, eta].
 */
static void mpq_dsa44_poly_uniform_eta(mpq_dsa_poly *a, const uint8_t seed[64], uint16_t nonce) {
    uint8_t input[64 + 2];
    memcpy(input, seed, 64);
    input[64] = (uint8_t)nonce;
    input[65] = (uint8_t)(nonce >> 8);

    mpq_keccak_ctx ctx;
    mpq_shake256_init(&ctx);
    mpq_shake256_absorb(&ctx, input, sizeof(input));
    mpq_shake256_finalize(&ctx);

    uint8_t buf[136];
    unsigned ctr = 0;
    while (ctr < DSA_N) {
        mpq_shake256_squeeze(&ctx, buf, sizeof(buf));
        unsigned got = mpq_dsa44_rej_eta(a->coeffs + ctr, DSA_N - ctr, buf, sizeof(buf));
        ctr += got;
    }
    minipq_zeroize(input, sizeof input);
    minipq_zeroize(&ctx, sizeof ctx);
    minipq_zeroize(buf, sizeof buf);
}

static void mpq_dsa44_polyvecl_uniform_eta(mpq_dsa44_polyvecl *v, const uint8_t seed[64], uint16_t nonce) {
    for (unsigned i = 0; i < DSA_L; i++) mpq_dsa44_poly_uniform_eta(&v->vec[i], seed, nonce++);
}
static void mpq_dsa44_polyveck_uniform_eta(mpq_dsa44_polyveck *v, const uint8_t seed[64], uint16_t nonce) {
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa44_poly_uniform_eta(&v->vec[i], seed, nonce++);
}

/**
 * @brief Samples a polynomial with coefficients uniform in (-gamma1, gamma1].
 */
#if DSA_GAMMA1 == (1 << 17)
static void mpq_dsa44_poly_uniform_gamma1(mpq_dsa_poly *a, const uint8_t seed[64], uint16_t nonce) {
    uint8_t input[64 + 2];
    memcpy(input, seed, 64);
    input[64] = (uint8_t)nonce;
    input[65] = (uint8_t)(nonce >> 8);

    mpq_keccak_ctx ctx;
    mpq_shake256_init(&ctx);
    mpq_shake256_absorb(&ctx, input, sizeof(input));
    mpq_shake256_finalize(&ctx);

    uint8_t buf[DSA_POLYZ_PACKEDBYTES];  /* 64 groups of 4 x 18-bit = 576 bytes */
    mpq_shake256_squeeze(&ctx, buf, sizeof(buf));

    for (unsigned i = 0; i < DSA_N / 4; i++) {
        uint32_t v0 = (uint32_t)buf[9*i + 0]
                    | ((uint32_t)buf[9*i + 1] << 8)
                    | ((uint32_t)buf[9*i + 2] << 16);
        uint32_t v1 = ((uint32_t)buf[9*i + 2] >> 2)
                    | ((uint32_t)buf[9*i + 3] << 6)
                    | ((uint32_t)buf[9*i + 4] << 14);
        uint32_t v2 = ((uint32_t)buf[9*i + 4] >> 4)
                    | ((uint32_t)buf[9*i + 5] << 4)
                    | ((uint32_t)buf[9*i + 6] << 12);
        uint32_t v3 = ((uint32_t)buf[9*i + 6] >> 6)
                    | ((uint32_t)buf[9*i + 7] << 2)
                    | ((uint32_t)buf[9*i + 8] << 10);
        v0 &= 0x3ffffu;
        v1 &= 0x3ffffu;
        v2 &= 0x3ffffu;
        v3 &= 0x3ffffu;
        a->coeffs[4*i + 0] = (int32_t)(DSA_GAMMA1 - (int32_t)v0);
        a->coeffs[4*i + 1] = (int32_t)(DSA_GAMMA1 - (int32_t)v1);
        a->coeffs[4*i + 2] = (int32_t)(DSA_GAMMA1 - (int32_t)v2);
        a->coeffs[4*i + 3] = (int32_t)(DSA_GAMMA1 - (int32_t)v3);
    }
    minipq_zeroize(input, sizeof input);
    minipq_zeroize(&ctx, sizeof ctx);
    minipq_zeroize(buf, sizeof buf);
}
#elif DSA_GAMMA1 == (1 << 19)
static void mpq_dsa44_poly_uniform_gamma1(mpq_dsa_poly *a, const uint8_t seed[64], uint16_t nonce) {
    uint8_t input[64 + 2];
    memcpy(input, seed, 64);
    input[64] = (uint8_t)nonce;
    input[65] = (uint8_t)(nonce >> 8);

    mpq_keccak_ctx ctx;
    mpq_shake256_init(&ctx);
    mpq_shake256_absorb(&ctx, input, sizeof(input));
    mpq_shake256_finalize(&ctx);

    uint8_t buf[DSA_N / 2 * 5];  /* 128 pairs of 20-bit values = 5 bytes per pair = 640 bytes */
    mpq_shake256_squeeze(&ctx, buf, sizeof(buf));

    for (unsigned i = 0; i < DSA_N / 2; i++) {
        uint32_t v0 = (uint32_t)buf[5*i + 0]
                    | ((uint32_t)buf[5*i + 1] << 8)
                    | ((uint32_t)buf[5*i + 2] << 16);
        uint32_t v1 = (uint32_t)(buf[5*i + 2] >> 4)
                    | ((uint32_t)buf[5*i + 3] << 4)
                    | ((uint32_t)buf[5*i + 4] << 12);
        v0 &= 0xfffff;
        v1 &= 0xfffff;
        a->coeffs[2*i + 0] = (int32_t)(DSA_GAMMA1 - v0);
        a->coeffs[2*i + 1] = (int32_t)(DSA_GAMMA1 - v1);
    }
    minipq_zeroize(input, sizeof input);
    minipq_zeroize(&ctx, sizeof ctx);
    minipq_zeroize(buf, sizeof buf);
}
#else
#error "Unsupported DSA_GAMMA1"
#endif

static void mpq_dsa44_polyvecl_uniform_gamma1(mpq_dsa44_polyvecl *v, const uint8_t seed[64], uint16_t base_nonce) {
    for (unsigned i = 0; i < DSA_L; i++) {
        mpq_dsa44_poly_uniform_gamma1(&v->vec[i], seed, (uint16_t)(base_nonce * DSA_L + i));
    }
}

/**
 * @brief Samples the challenge polynomial @c c — a sparse {-1, 0, +1} vector.
 *
 * Exactly @c tau coefficients are non-zero (each ±1) and their
 * positions are determined by SHAKE-256 output of the commitment hash
 * @c c_tilde. Implements FIPS 204 SampleInBall.
 */
typedef struct {
    mpq_keccak_ctx ctx;
    uint8_t buf[136];
} mpq_dsa44_mldsa_challenge_ws;

static void mpq_dsa44_poly_challenge_with_ws(mpq_dsa_poly *c, const uint8_t seed[DSA_C_TILDE_BYTES],
                                   int wipe, mpq_dsa44_mldsa_challenge_ws *ws) {
    mpq_shake256_init(&ws->ctx);
    if (!wipe) mpq_keccak_public_unwiped(&ws->ctx);
    mpq_shake256_absorb(&ws->ctx, seed, DSA_C_TILDE_BYTES);
    mpq_shake256_finalize(&ws->ctx);

    mpq_shake256_squeeze(&ws->ctx, ws->buf, sizeof(ws->buf));

    uint64_t signs = 0;
    for (unsigned i = 0; i < 8; i++) signs |= (uint64_t)ws->buf[i] << (8 * i);
    unsigned pos = 8;

    for (unsigned i = 0; i < DSA_N; i++) c->coeffs[i] = 0;
    for (unsigned i = DSA_N - DSA_TAU; i < DSA_N; i++) {
        unsigned b;
        do {
            if (pos >= sizeof(ws->buf)) {
                mpq_shake256_squeeze(&ws->ctx, ws->buf, sizeof(ws->buf));
                pos = 0;
            }
            b = ws->buf[pos++];
        } while (b > i);

        c->coeffs[i]   = c->coeffs[b];
        c->coeffs[b]   = (int32_t)(1 - 2 * (signs & 1));
        signs >>= 1;
    }
    if (wipe) {
        minipq_zeroize(ws, sizeof(*ws));
    }
}

static void mpq_dsa44_poly_challenge(mpq_dsa_poly *c, const uint8_t seed[DSA_C_TILDE_BYTES], int wipe) {
    mpq_dsa44_mldsa_challenge_ws ws;
    mpq_dsa44_poly_challenge_with_ws(c, seed, wipe, &ws);
}

/* ========================================================================
 *  Parameter-dependent bitpacking helpers (eta, z, w1)
 * ====================================================================== */

#if DSA_ETA == 2
static void mpq_dsa44_polyeta_pack(uint8_t r[DSA_POLYETA_PACKEDBYTES], const mpq_dsa_poly *a) {
    uint8_t t[8];
    /* eta = 2: 3 bits per coefficient, 8 coeffs per 3 bytes = 96 bytes. */
    for (unsigned i = 0; i < DSA_N / 8; i++) {
        for (unsigned j = 0; j < 8; j++) {
            t[j] = (uint8_t)(DSA_ETA - a->coeffs[8*i + j]);
        }
        r[3*i + 0] = (uint8_t)((t[0] >> 0) | (t[1] << 3) | (t[2] << 6));
        r[3*i + 1] = (uint8_t)((t[2] >> 2) | (t[3] << 1) | (t[4] << 4) | (t[5] << 7));
        r[3*i + 2] = (uint8_t)((t[5] >> 1) | (t[6] << 2) | (t[7] << 5));
    }
    minipq_zeroize(t, sizeof t);
}

static void mpq_dsa44_polyeta_unpack(mpq_dsa_poly *r, const uint8_t a[DSA_POLYETA_PACKEDBYTES]) {
    for (unsigned i = 0; i < DSA_N / 8; i++) {
        r->coeffs[8*i + 0] = (int32_t)((a[3*i + 0] >> 0) & 7);
        r->coeffs[8*i + 1] = (int32_t)((a[3*i + 0] >> 3) & 7);
        r->coeffs[8*i + 2] = (int32_t)(((a[3*i + 0] >> 6) | (a[3*i + 1] << 2)) & 7);
        r->coeffs[8*i + 3] = (int32_t)((a[3*i + 1] >> 1) & 7);
        r->coeffs[8*i + 4] = (int32_t)((a[3*i + 1] >> 4) & 7);
        r->coeffs[8*i + 5] = (int32_t)(((a[3*i + 1] >> 7) | (a[3*i + 2] << 1)) & 7);
        r->coeffs[8*i + 6] = (int32_t)((a[3*i + 2] >> 2) & 7);
        r->coeffs[8*i + 7] = (int32_t)((a[3*i + 2] >> 5) & 7);
        for (unsigned j = 0; j < 8; j++) {
            r->coeffs[8*i + j] = DSA_ETA - r->coeffs[8*i + j];
        }
    }
}
#elif DSA_ETA == 4
static void mpq_dsa44_polyeta_pack(uint8_t r[DSA_POLYETA_PACKEDBYTES], const mpq_dsa_poly *a) {
    uint8_t t[2];
    /* eta = 4: 4 bits per coefficient, 2 coeffs per byte = 128 bytes. */
    for (unsigned i = 0; i < DSA_N / 2; i++) {
        t[0] = (uint8_t)(DSA_ETA - a->coeffs[2*i + 0]);
        t[1] = (uint8_t)(DSA_ETA - a->coeffs[2*i + 1]);
        r[i] = (uint8_t)(t[0] | (t[1] << 4));
    }
    minipq_zeroize(t, sizeof t);
}

static void mpq_dsa44_polyeta_unpack(mpq_dsa_poly *r, const uint8_t a[DSA_POLYETA_PACKEDBYTES]) {
    for (unsigned i = 0; i < DSA_N / 2; i++) {
        r->coeffs[2*i + 0] = (int32_t)(a[i] & 0x0f);
        r->coeffs[2*i + 1] = (int32_t)(a[i] >> 4);
        r->coeffs[2*i + 0] = DSA_ETA - r->coeffs[2*i + 0];
        r->coeffs[2*i + 1] = DSA_ETA - r->coeffs[2*i + 1];
    }
}
#else
#error "Unsupported DSA_ETA"
#endif

#if DSA_GAMMA1 == (1 << 17)
static void mpq_dsa44_polyz_pack(uint8_t r[DSA_POLYZ_PACKEDBYTES], const mpq_dsa_poly *a) {
    uint32_t t[4];
    for (unsigned i = 0; i < DSA_N / 4; i++) {
        for (unsigned j = 0; j < 4; j++) t[j] = (uint32_t)(DSA_GAMMA1 - a->coeffs[4*i + j]);
        r[9*i + 0] = (uint8_t)(t[0]);
        r[9*i + 1] = (uint8_t)(t[0] >> 8);
        r[9*i + 2] = (uint8_t)((t[0] >> 16) | (t[1] << 2));
        r[9*i + 3] = (uint8_t)(t[1] >> 6);
        r[9*i + 4] = (uint8_t)((t[1] >> 14) | (t[2] << 4));
        r[9*i + 5] = (uint8_t)(t[2] >> 4);
        r[9*i + 6] = (uint8_t)((t[2] >> 12) | (t[3] << 6));
        r[9*i + 7] = (uint8_t)(t[3] >> 2);
        r[9*i + 8] = (uint8_t)(t[3] >> 10);
    }
    minipq_zeroize(t, sizeof t);
}

static void mpq_dsa44_polyz_unpack(mpq_dsa_poly *r, const uint8_t *a) {
    for (unsigned i = 0; i < DSA_N / 4; i++) {
        uint32_t v0 = (uint32_t)a[9*i + 0]
                    | ((uint32_t)a[9*i + 1] << 8)
                    | ((uint32_t)a[9*i + 2] << 16);
        uint32_t v1 = ((uint32_t)a[9*i + 2] >> 2)
                    | ((uint32_t)a[9*i + 3] << 6)
                    | ((uint32_t)a[9*i + 4] << 14);
        uint32_t v2 = ((uint32_t)a[9*i + 4] >> 4)
                    | ((uint32_t)a[9*i + 5] << 4)
                    | ((uint32_t)a[9*i + 6] << 12);
        uint32_t v3 = ((uint32_t)a[9*i + 6] >> 6)
                    | ((uint32_t)a[9*i + 7] << 2)
                    | ((uint32_t)a[9*i + 8] << 10);
        r->coeffs[4*i + 0] = (int32_t)(DSA_GAMMA1 - (int32_t)(v0 & 0x3ffffu));
        r->coeffs[4*i + 1] = (int32_t)(DSA_GAMMA1 - (int32_t)(v1 & 0x3ffffu));
        r->coeffs[4*i + 2] = (int32_t)(DSA_GAMMA1 - (int32_t)(v2 & 0x3ffffu));
        r->coeffs[4*i + 3] = (int32_t)(DSA_GAMMA1 - (int32_t)(v3 & 0x3ffffu));
    }
}
#elif DSA_GAMMA1 == (1 << 19)
static void mpq_dsa44_polyz_pack(uint8_t r[DSA_POLYZ_PACKEDBYTES], const mpq_dsa_poly *a) {
    uint32_t t[4];
    for (unsigned i = 0; i < DSA_N / 4; i++) {
        for (unsigned j = 0; j < 4; j++) t[j] = (uint32_t)(DSA_GAMMA1 - a->coeffs[4*i + j]);
        r[10*i + 0] = (uint8_t)(t[0]);
        r[10*i + 1] = (uint8_t)(t[0] >> 8);
        r[10*i + 2] = (uint8_t)(t[0] >> 16);
        r[10*i + 2] |= (uint8_t)(t[1] << 4);
        r[10*i + 3] = (uint8_t)(t[1] >> 4);
        r[10*i + 4] = (uint8_t)(t[1] >> 12);
        r[10*i + 5] = (uint8_t)(t[2]);
        r[10*i + 6] = (uint8_t)(t[2] >> 8);
        r[10*i + 7] = (uint8_t)(t[2] >> 16);
        r[10*i + 7] |= (uint8_t)(t[3] << 4);
        r[10*i + 8] = (uint8_t)(t[3] >> 4);
        r[10*i + 9] = (uint8_t)(t[3] >> 12);
    }
}

static void mpq_dsa44_polyz_unpack(mpq_dsa_poly *r, const uint8_t *a) {
    for (unsigned i = 0; i < DSA_N / 4; i++) {
        r->coeffs[4*i + 0]  = (int32_t)a[10*i + 0];
        r->coeffs[4*i + 0] |= (int32_t)a[10*i + 1] << 8;
        r->coeffs[4*i + 0] |= (int32_t)a[10*i + 2] << 16;
        r->coeffs[4*i + 0] &= 0xFFFFF;

        r->coeffs[4*i + 1]  = (int32_t)a[10*i + 2] >> 4;
        r->coeffs[4*i + 1] |= (int32_t)a[10*i + 3] << 4;
        r->coeffs[4*i + 1] |= (int32_t)a[10*i + 4] << 12;
        r->coeffs[4*i + 1] &= 0xFFFFF;

        r->coeffs[4*i + 2]  = (int32_t)a[10*i + 5];
        r->coeffs[4*i + 2] |= (int32_t)a[10*i + 6] << 8;
        r->coeffs[4*i + 2] |= (int32_t)a[10*i + 7] << 16;
        r->coeffs[4*i + 2] &= 0xFFFFF;

        r->coeffs[4*i + 3]  = (int32_t)a[10*i + 7] >> 4;
        r->coeffs[4*i + 3] |= (int32_t)a[10*i + 8] << 4;
        r->coeffs[4*i + 3] |= (int32_t)a[10*i + 9] << 12;
        r->coeffs[4*i + 3] &= 0xFFFFF;

        for (unsigned j = 0; j < 4; j++) r->coeffs[4*i + j] = DSA_GAMMA1 - r->coeffs[4*i + j];
    }
}
#else
#error "Unsupported DSA_GAMMA1"
#endif

#if DSA_GAMMA2 == ((DSA_Q - 1) / 88)
static void mpq_dsa44_polyw1_pack(uint8_t r[DSA_POLYW1_PACKEDBYTES], const mpq_dsa_poly *a) {
    for (unsigned i = 0; i < DSA_N / 4; i++) {
        r[3*i + 0] = (uint8_t)(a->coeffs[4*i + 0] | (a->coeffs[4*i + 1] << 6));
        r[3*i + 1] = (uint8_t)((a->coeffs[4*i + 1] >> 2) | (a->coeffs[4*i + 2] << 4));
        r[3*i + 2] = (uint8_t)((a->coeffs[4*i + 2] >> 4) | (a->coeffs[4*i + 3] << 2));
    }
}
#elif DSA_GAMMA2 == ((DSA_Q - 1) / 32)
static void mpq_dsa44_polyw1_pack(uint8_t r[DSA_POLYW1_PACKEDBYTES], const mpq_dsa_poly *a) {
    for (unsigned i = 0; i < DSA_N / 2; i++) {
        r[i] = (uint8_t)(a->coeffs[2*i + 0] | (a->coeffs[2*i + 1] << 4));
    }
}
#else
#error "Unsupported DSA_GAMMA2"
#endif

/* ========================================================================
 *  Top-level pack/unpack of pk, sk and the signature
 * ====================================================================== */

/**
 * @brief Packs the public key as @c rho || pack(t1).
 */
static void mpq_dsa44_pack_pk(uint8_t pk[DSA_API_PUBLIC_KEY_SIZE], const uint8_t rho[DSA_SEEDBYTES], const mpq_dsa44_polyveck *t1) {
    memcpy(pk, rho, DSA_SEEDBYTES);
    for (unsigned i = 0; i < DSA_K; i++) {
        mpq_dsa_polyt1_pack(pk + DSA_SEEDBYTES + i * DSA_POLYT1_PACKEDBYTES, &t1->vec[i]);
    }
}

static void mpq_dsa44_unpack_pk(uint8_t rho[DSA_SEEDBYTES], mpq_dsa44_polyveck *t1, const uint8_t pk[DSA_API_PUBLIC_KEY_SIZE]) {
    memcpy(rho, pk, DSA_SEEDBYTES);
    for (unsigned i = 0; i < DSA_K; i++) {
        mpq_dsa_polyt1_unpack(&t1->vec[i], pk + DSA_SEEDBYTES + i * DSA_POLYT1_PACKEDBYTES);
    }
}

/**
 * @brief Packs the secret key as @c rho || K || tr || pack(s1) || pack(s2) || pack(t0).
 *
 *  - @c K  is the per-key pseudorandom seed used in deterministic signing
 *  - @c tr = SHAKE-256(pk) is precomputed to bind the public key to mu
 */
static void mpq_dsa44_pack_sk(uint8_t sk[DSA_API_SECRET_KEY_SIZE],
                    const uint8_t rho[DSA_SEEDBYTES],
                    const uint8_t key[DSA_SEEDBYTES],
                    const uint8_t tr[DSA_TRBYTES],
                    const mpq_dsa44_polyvecl *s1, const mpq_dsa44_polyveck *s2, const mpq_dsa44_polyveck *t0) {
    uint8_t *p = sk;
    memcpy(p, rho, DSA_SEEDBYTES); p += DSA_SEEDBYTES;
    memcpy(p, key, DSA_SEEDBYTES); p += DSA_SEEDBYTES;
    memcpy(p, tr,  DSA_TRBYTES);   p += DSA_TRBYTES;
    for (unsigned i = 0; i < DSA_L; i++) { mpq_dsa44_polyeta_pack(p, &s1->vec[i]); p += DSA_POLYETA_PACKEDBYTES; }
    for (unsigned i = 0; i < DSA_K; i++) { mpq_dsa44_polyeta_pack(p, &s2->vec[i]); p += DSA_POLYETA_PACKEDBYTES; }
    for (unsigned i = 0; i < DSA_K; i++) { mpq_dsa_polyt0_pack(p, &t0->vec[i]);  p += DSA_POLYT0_PACKEDBYTES; }
}

static void mpq_dsa44_unpack_sk(uint8_t rho[DSA_SEEDBYTES],
                      uint8_t key[DSA_SEEDBYTES],
                      uint8_t tr[DSA_TRBYTES],
                      mpq_dsa44_polyvecl *s1, mpq_dsa44_polyveck *s2, mpq_dsa44_polyveck *t0,
                      const uint8_t sk[DSA_API_SECRET_KEY_SIZE]) {
    const uint8_t *p = sk;
    memcpy(rho, p, DSA_SEEDBYTES); p += DSA_SEEDBYTES;
    memcpy(key, p, DSA_SEEDBYTES); p += DSA_SEEDBYTES;
    memcpy(tr,  p, DSA_TRBYTES);   p += DSA_TRBYTES;
    for (unsigned i = 0; i < DSA_L; i++) { mpq_dsa44_polyeta_unpack(&s1->vec[i], p); p += DSA_POLYETA_PACKEDBYTES; }
    for (unsigned i = 0; i < DSA_K; i++) { mpq_dsa44_polyeta_unpack(&s2->vec[i], p); p += DSA_POLYETA_PACKEDBYTES; }
    for (unsigned i = 0; i < DSA_K; i++) { mpq_dsa_polyt0_unpack(&t0->vec[i], p);  p += DSA_POLYT0_PACKEDBYTES; }
}

/**
 * @brief Packs the signature as @c c_tilde || pack(z) || encode(h).
 *
 * The hint @c h is encoded as a list of (up to @c omega) "1-positions"
 * concatenated across the k polys, with running offsets stored in the
 * trailing @c k bytes — this is the run-length encoding from FIPS 204.
 */
static void mpq_dsa44_pack_sig(uint8_t sig[DSA_API_SIGNATURE_SIZE],
                     const uint8_t c[DSA_C_TILDE_BYTES],
                     const mpq_dsa44_polyvecl *z, const mpq_dsa44_polyveck *h) {
    memcpy(sig, c, DSA_C_TILDE_BYTES);
    sig += DSA_C_TILDE_BYTES;
    for (unsigned i = 0; i < DSA_L; i++) { mpq_dsa44_polyz_pack(sig, &z->vec[i]); sig += DSA_POLYZ_PACKEDBYTES; }

    /* Encode hint */
    memset(sig, 0, DSA_OMEGA + DSA_K);
    unsigned k = 0;
    for (unsigned i = 0; i < DSA_K; i++) {
        for (unsigned j = 0; j < DSA_N; j++) {
            if (h->vec[i].coeffs[j] != 0) {
                sig[k++] = (uint8_t)j;
            }
        }
        sig[DSA_OMEGA + i] = (uint8_t)k;
    }
}

/**
 * @brief Inverse of @c mpq_dsa44_pack_sig. Returns -1 on malformed hint encoding.
 *
 * The hint encoding has narrow validity: positions must be sorted
 * within each mpq_dsa_poly and the offsets monotonic, otherwise we reject up
 * front before attempting any expensive arithmetic.
 */
static int mpq_dsa44_unpack_sig(uint8_t c[DSA_C_TILDE_BYTES],
                      mpq_dsa44_polyvecl *z, mpq_dsa44_polyveck *h,
                      const uint8_t sig[DSA_API_SIGNATURE_SIZE]) {
    memcpy(c, sig, DSA_C_TILDE_BYTES);
    sig += DSA_C_TILDE_BYTES;
    for (unsigned i = 0; i < DSA_L; i++) { mpq_dsa44_polyz_unpack(&z->vec[i], sig); sig += DSA_POLYZ_PACKEDBYTES; }

    /* Decode hint */
    unsigned k = 0;
    for (unsigned i = 0; i < DSA_K; i++) {
        for (unsigned j = 0; j < DSA_N; j++) h->vec[i].coeffs[j] = 0;
        if (sig[DSA_OMEGA + i] < k || sig[DSA_OMEGA + i] > DSA_OMEGA) return -1;
        for (unsigned j = k; j < sig[DSA_OMEGA + i]; j++) {
            if (j > k && sig[j] <= sig[j - 1]) return -1;
            h->vec[i].coeffs[sig[j]] = 1;
        }
        k = sig[DSA_OMEGA + i];
    }
    for (unsigned j = k; j < DSA_OMEGA; j++) {
        if (sig[j] != 0) return -1;
    }
    return 0;
}

/* ========================================================================
 *  Matrix expansion
 * ====================================================================== */

/**
 * @brief Expands the public seed @p rho into the k×l matrix A in NTT form.
 */
static void mpq_dsa44_polyvec_matrix_expand(mpq_dsa44_polyvecl mat[DSA_K], const uint8_t rho[DSA_SEEDBYTES]) {
    uint8_t input[DSA_SEEDBYTES + 2];
    memcpy(input, rho, DSA_SEEDBYTES);
    for (unsigned i = 0; i < DSA_K; i++) {
        for (unsigned j = 0; j < DSA_L; j++) {
            input[DSA_SEEDBYTES + 0] = (uint8_t)j;
            input[DSA_SEEDBYTES + 1] = (uint8_t)i;
            mpq_dsa_poly_uniform(&mat[i].vec[j], input);
        }
    }
}

/**
 * @brief Computes @c t = A * v in NTT domain (one inner product per row of A).
 */
static void mpq_dsa44_polyvec_matrix_pointwise_montgomery(mpq_dsa44_polyveck *t, const mpq_dsa44_polyvecl mat[DSA_K],
                                                const mpq_dsa44_polyvecl *v, mpq_dsa_poly *acc_t) {
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa44_polyvecl_pointwise_acc_montgomery(&t->vec[i], &mat[i], v, acc_t);
}

/* ========================================================================
 *  Public API & Explicit Katman-1 Workspaces (B09)
 * ====================================================================== */

typedef struct {
    mpq_keccak_ctx ctx;
    mpq_dsa44_polyvecl s1;
    mpq_dsa44_polyvecl s1hat;
    mpq_dsa44_polyveck s2;
    mpq_dsa44_polyveck t;
    mpq_dsa44_polyveck t0;
    mpq_dsa_poly acc_t;
    uint8_t expanded[128];
    uint8_t tr[DSA_TRBYTES];
    uint8_t input[DSA_SEEDBYTES + 2];
} mpq_dsa44_mldsa_keypair_ws;

static void mpq_dsa44_keypair_derand_with_ws(uint8_t pk[DSA_API_PUBLIC_KEY_SIZE],
                                   uint8_t sk[DSA_API_SECRET_KEY_SIZE],
                                   const uint8_t seed[32],
                                   mpq_dsa44_mldsa_keypair_ws *ws) {
    memcpy(ws->input, seed, DSA_SEEDBYTES);
    ws->input[DSA_SEEDBYTES + 0] = (uint8_t)DSA_K;
    ws->input[DSA_SEEDBYTES + 1] = (uint8_t)DSA_L;

    mpq_shake256_init(&ws->ctx);
    mpq_shake256_absorb(&ws->ctx, ws->input, sizeof(ws->input));
    mpq_shake256_finalize(&ws->ctx);
    mpq_shake256_squeeze(&ws->ctx, ws->expanded, sizeof(ws->expanded));

    const uint8_t *rho_p      = ws->expanded;
    const uint8_t *rhoprime_p = ws->expanded + 32;
    const uint8_t *key_p      = ws->expanded + 32 + 64;

    mpq_dsa44_polyvecl mat[DSA_K];
    mpq_dsa44_polyvec_matrix_expand(mat, rho_p);

    mpq_dsa44_polyvecl_uniform_eta(&ws->s1, rhoprime_p, 0);
    mpq_dsa44_polyveck_uniform_eta(&ws->s2, rhoprime_p, DSA_L);

    ws->s1hat = ws->s1;
    mpq_dsa44_polyvecl_ntt(&ws->s1hat);

    mpq_dsa44_polyvec_matrix_pointwise_montgomery(&ws->t, mat, &ws->s1hat, &ws->acc_t);
    mpq_dsa44_polyveck_reduce(&ws->t);
    mpq_dsa44_polyveck_invntt_tomont(&ws->t);

    mpq_dsa44_polyveck_add(&ws->t, &ws->t, &ws->s2);
    mpq_dsa44_polyveck_caddq(&ws->t);

    mpq_dsa44_polyveck t1;
    mpq_dsa44_polyveck_power2round(&t1, &ws->t0, &ws->t);

    mpq_dsa44_pack_pk(pk, rho_p, &t1);

    mpq_shake256_init(&ws->ctx);
    mpq_keccak_public_unwiped(&ws->ctx);
    mpq_shake256_absorb(&ws->ctx, pk, DSA_API_PUBLIC_KEY_SIZE);
    mpq_shake256_finalize(&ws->ctx);
    mpq_shake256_squeeze(&ws->ctx, ws->tr, sizeof(ws->tr));

    mpq_dsa44_pack_sk(sk, rho_p, key_p, ws->tr, &ws->s1, &ws->s2, &ws->t0);
    minipq_zeroize(ws, sizeof(*ws));
}

/**
 * @brief Deterministic key generation from a 32-byte seed.
 */
MPQ_INTERNAL void DSA_FN_KEYPAIR_DERAND(uint8_t pk[DSA_API_PUBLIC_KEY_SIZE],
                           uint8_t sk[DSA_API_SECRET_KEY_SIZE],
                           const uint8_t seed[32]) {
    mpq_dsa44_mldsa_keypair_ws ws;
    mpq_dsa44_keypair_derand_with_ws(pk, sk, seed, &ws);
}



/**
 * @brief Shared signing workspace (FIPS 204 §3.6.3).
 *
 * Holds all secret-key vectors (unpacked directly into s1hat/s2hat/t0hat and
 * transformed in-place to avoid redundant un-NTT copies), seeds/digests
 * (key, tr, mu, rhoprime), all 12 candidate objects (y, z, cs1, w, w1, w0,
 * tmpk, h, cp, w1_packed, c_tilde, ks), SampleInBall scratch (chal), and
 * matrix inner-product scratch (acc_t). Each rejected attempt overwrites the
 * candidate slots in-place across the uniform rejection-sampling flow, and
 * mpq_dsa44_sign_derand_with_ws unconditionally zeroes the entire workspace prior to
 * returning on both rc == 0 and rc == -1.
 */
typedef struct {
    mpq_keccak_ctx ks;
    mpq_dsa44_mldsa_challenge_ws chal;
    mpq_dsa44_polyvecl s1hat;
    mpq_dsa44_polyveck s2hat;
    mpq_dsa44_polyveck t0hat;
    mpq_dsa44_polyvecl y;
    mpq_dsa44_polyvecl z;
    mpq_dsa44_polyvecl cs1;
    mpq_dsa44_polyveck w;
    mpq_dsa44_polyveck w1;
    mpq_dsa44_polyveck w0;
    mpq_dsa44_polyveck tmpk;
    mpq_dsa44_polyveck h;
    mpq_dsa_poly cp;
    mpq_dsa_poly acc_t;
    uint8_t rho[DSA_SEEDBYTES];
    uint8_t key[DSA_SEEDBYTES];
    uint8_t tr[DSA_TRBYTES];
    uint8_t mu[64];
    uint8_t rhoprime[64];
    uint8_t w1_packed[DSA_K * DSA_POLYW1_PACKEDBYTES];
    uint8_t c_tilde[DSA_C_TILDE_BYTES];
} mpq_dsa44_mldsa_sign_ws;

static int mpq_dsa44_sign_derand_with_ws(uint8_t sig[DSA_API_SIGNATURE_SIZE],
                               const uint8_t *msg, size_t msg_len,
                               const uint8_t *ctx_str, size_t ctx_len,
                               const uint8_t sk[DSA_API_SECRET_KEY_SIZE],
                               const uint8_t rnd[32],
                               int max_attempts,
                               mpq_dsa44_mldsa_sign_ws *ws) {
    if (ctx_len > 255)
        return -1;

    mpq_dsa44_unpack_sk(ws->rho, ws->key, ws->tr, &ws->s1hat, &ws->s2hat, &ws->t0hat, sk);
    mpq_dsa_compute_mu(ws->mu, ws->tr, ctx_str, ctx_len, msg, msg_len);

    /* rhoprime = H(K || rnd || mu); wipe raw K immediately after derivation. */
    mpq_shake256_init(&ws->ks);
    mpq_shake256_absorb(&ws->ks, ws->key, DSA_SEEDBYTES);
    mpq_shake256_absorb(&ws->ks, rnd, 32);
    mpq_shake256_absorb(&ws->ks, ws->mu, sizeof(ws->mu));
    mpq_shake256_finalize(&ws->ks);
    mpq_shake256_squeeze(&ws->ks, ws->rhoprime, sizeof(ws->rhoprime));
    minipq_zeroize(ws->key, sizeof(ws->key));
    minipq_zeroize(&ws->ks, sizeof(ws->ks));

    mpq_dsa44_polyvecl mat[DSA_K];
    mpq_dsa44_polyvec_matrix_expand(mat, ws->rho);

    mpq_dsa44_polyvecl_ntt(&ws->s1hat);
    mpq_dsa44_polyveck_ntt(&ws->s2hat);
    mpq_dsa44_polyveck_ntt(&ws->t0hat);

    int rc = -1;
    uint16_t kappa = 0;
    for (int attempt = 0; attempt < max_attempts; attempt++) {
        mpq_dsa44_polyvecl_uniform_gamma1(&ws->y, ws->rhoprime, kappa);
        kappa++;

        ws->z = ws->y;
        mpq_dsa44_polyvecl_ntt(&ws->z);

        mpq_dsa44_polyvec_matrix_pointwise_montgomery(&ws->w, mat, &ws->z, &ws->acc_t);
        mpq_dsa44_polyveck_reduce(&ws->w);
        mpq_dsa44_polyveck_invntt_tomont(&ws->w);
        mpq_dsa44_polyveck_caddq(&ws->w);

        mpq_dsa44_polyveck_decompose(&ws->w1, &ws->w0, &ws->w);

        for (unsigned i = 0; i < DSA_K; i++) {
            mpq_dsa44_polyw1_pack(ws->w1_packed + i * DSA_POLYW1_PACKEDBYTES, &ws->w1.vec[i]);
        }

        mpq_shake256_init(&ws->ks);
        mpq_shake256_absorb(&ws->ks, ws->mu, sizeof(ws->mu));
        mpq_shake256_absorb(&ws->ks, ws->w1_packed, sizeof(ws->w1_packed));
        mpq_shake256_finalize(&ws->ks);
        mpq_shake256_squeeze(&ws->ks, ws->c_tilde, sizeof(ws->c_tilde));
        minipq_zeroize(&ws->ks, sizeof(ws->ks));

        mpq_dsa44_poly_challenge_with_ws(&ws->cp, ws->c_tilde, 1, &ws->chal);
        mpq_dsa_poly_ntt(&ws->cp);

        mpq_dsa44_polyvecl_pointwise_poly_montgomery(&ws->cs1, &ws->cp, &ws->s1hat);
        mpq_dsa44_polyvecl_invntt_tomont(&ws->cs1);
        mpq_dsa44_polyvecl_add(&ws->z, &ws->y, &ws->cs1);
        mpq_dsa44_polyvecl_reduce(&ws->z);
        /* Evaluate z, r0, ct0, and mpq_dsa44_make_hint uniformly within an attempt
         * without short-circuit branches. After mpq_dsa44_polyveck_reduce, |w0[i]| <= 6283009
         * and |tmpk[i]| <= 6283009, so w0 + tmpk stays within |a0| <= 12566018 << INT32_MAX
         * even if an earlier check failed; only on an accepted attempt (!bad) is
         * the public signature packed and the loop exited. */
        uint32_t bad = (uint32_t)mpq_dsa44_polyvecl_chknorm(&ws->z, DSA_GAMMA1 - DSA_BETA);

        mpq_dsa44_polyveck_pointwise_poly_montgomery(&ws->tmpk, &ws->cp, &ws->s2hat);
        mpq_dsa44_polyveck_invntt_tomont(&ws->tmpk);
        mpq_dsa44_polyveck_sub(&ws->w0, &ws->w0, &ws->tmpk);
        mpq_dsa44_polyveck_reduce(&ws->w0);
        bad |= (uint32_t)mpq_dsa44_polyveck_chknorm(&ws->w0, DSA_GAMMA2 - DSA_BETA);

        mpq_dsa44_polyveck_pointwise_poly_montgomery(&ws->tmpk, &ws->cp, &ws->t0hat);
        mpq_dsa44_polyveck_invntt_tomont(&ws->tmpk);
        mpq_dsa44_polyveck_reduce(&ws->tmpk);
        bad |= (uint32_t)mpq_dsa44_polyveck_chknorm(&ws->tmpk, DSA_GAMMA2);

        mpq_dsa44_polyveck_add(&ws->w0, &ws->w0, &ws->tmpk);
        unsigned ones = mpq_dsa44_polyveck_make_hint(&ws->h, &ws->w0, &ws->w1);
        bad |= ((uint32_t)DSA_OMEGA - (uint32_t)ones) >> 31;
        bad = mpq_ct_barrier_u32(bad);

        if (!bad) {
            mpq_dsa44_pack_sig(sig, ws->c_tilde, &ws->z, &ws->h);
            rc = 0;
            break;
        }
    }

    minipq_zeroize(ws, sizeof(*ws));
    return rc;
}

/**
 * @brief Deterministic-with-explicit-randomness signing (Fiat-Shamir-with-aborts).
 */
MPQ_INTERNAL int DSA_FN_SIGN_DERAND(uint8_t sig[DSA_API_SIGNATURE_SIZE],
                       const uint8_t *msg, size_t msg_len,
                       const uint8_t *ctx_str, size_t ctx_len,
                       const uint8_t sk[DSA_API_SECRET_KEY_SIZE],
                       const uint8_t rnd[32]) {
    mpq_dsa44_mldsa_sign_ws ws;
    return mpq_dsa44_sign_derand_with_ws(sig, msg, msg_len, ctx_str, ctx_len, sk, rnd, 1000, &ws);
}



/**
 * @brief Verifies an ML-DSA signature.
 *
 *  1. Decode @c (c_tilde, z, h) from @p sig; reject if @c |z|_inf >= gamma1 - beta.
 *  2. Recompute @c mu and @c c = SampleInBall(c_tilde).
 *  3. Compute @c w' = UseHint(h, A*z - c * 2^d * t1) and pack its high bits.
 *  4. Accept iff @c c_tilde == H(mu || pack(w'1)).
 *
 * @return 0 if the signature is valid, -1 otherwise.
 */
MPQ_INTERNAL int DSA_FN_VERIFY(const uint8_t sig[DSA_API_SIGNATURE_SIZE],
                  const uint8_t *msg, size_t msg_len,
                  const uint8_t *ctx_str, size_t ctx_len,
                  const uint8_t pk[DSA_API_PUBLIC_KEY_SIZE]) {
    if (ctx_len > 255) return -1;

    uint8_t rho[DSA_SEEDBYTES];
    mpq_dsa44_polyveck t1;
    mpq_dsa44_unpack_pk(rho, &t1, pk);

    uint8_t c_tilde[DSA_C_TILDE_BYTES];
    mpq_dsa44_polyvecl z;
    mpq_dsa44_polyveck h;
    if (mpq_dsa44_unpack_sig(c_tilde, &z, &h, sig) != 0) return -1;
    if (mpq_dsa44_polyvecl_chknorm(&z, DSA_GAMMA1 - DSA_BETA)) return -1;

    uint8_t tr[64];
    {
        mpq_keccak_ctx ks;
        mpq_shake256_init(&ks);
        mpq_keccak_public_unwiped(&ks);
        mpq_shake256_absorb(&ks, pk, DSA_API_PUBLIC_KEY_SIZE);
        mpq_shake256_finalize(&ks);
        mpq_shake256_squeeze(&ks, tr, sizeof(tr));
    }

    uint8_t mu[64];
    mpq_dsa_compute_mu(mu, tr, ctx_str, ctx_len, msg, msg_len);

    mpq_dsa_poly cp;
    mpq_dsa44_poly_challenge(&cp, c_tilde, 0);

    mpq_dsa44_polyvecl mat[DSA_K];
    mpq_dsa44_polyvec_matrix_expand(mat, rho);

    mpq_dsa44_polyvecl_ntt(&z);
    mpq_dsa44_polyveck w1;
    mpq_dsa_poly acc_t;
    mpq_dsa44_polyvec_matrix_pointwise_montgomery(&w1, mat, &z, &acc_t);

    mpq_dsa_poly_ntt(&cp);
    mpq_dsa44_polyveck_shiftl(&t1);
    mpq_dsa44_polyveck_ntt(&t1);
    mpq_dsa44_polyveck ct1;
    mpq_dsa44_polyveck_pointwise_poly_montgomery(&ct1, &cp, &t1);

    mpq_dsa44_polyveck_sub(&w1, &w1, &ct1);
    mpq_dsa44_polyveck_reduce(&w1);
    mpq_dsa44_polyveck_invntt_tomont(&w1);
    mpq_dsa44_polyveck_caddq(&w1);
    mpq_dsa44_polyveck_use_hint(&w1, &w1, &h);

    uint8_t w1_packed[DSA_K * DSA_POLYW1_PACKEDBYTES];
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa44_polyw1_pack(w1_packed + i * DSA_POLYW1_PACKEDBYTES, &w1.vec[i]);

    uint8_t c_tilde_check[DSA_C_TILDE_BYTES];
    {
        mpq_keccak_ctx ks;
        mpq_shake256_init(&ks);
        mpq_keccak_public_unwiped(&ks);
        mpq_shake256_absorb(&ks, mu, sizeof(mu));
        mpq_shake256_absorb(&ks, w1_packed, sizeof(w1_packed));
        mpq_shake256_finalize(&ks);
        mpq_shake256_squeeze(&ks, c_tilde_check, sizeof(c_tilde_check));
    }

    return mpq_ct_eq(c_tilde, c_tilde_check, sizeof(c_tilde)) ? 0 : -1;
}

#undef DSA_K
#undef DSA_L
#undef DSA_ETA
#undef DSA_TAU
#undef DSA_BETA
#undef DSA_GAMMA1
#undef DSA_GAMMA2
#undef DSA_OMEGA
#undef DSA_C_TILDE_BYTES
#undef DSA_POLYZ_PACKEDBYTES
#undef DSA_POLYW1_PACKEDBYTES
#undef DSA_POLYETA_PACKEDBYTES
#undef DSA_FN_KEYPAIR_DERAND
#undef DSA_FN_SIGN_DERAND
#undef DSA_FN_VERIFY
#undef DSA_API_PUBLIC_KEY_SIZE
#undef DSA_API_SECRET_KEY_SIZE
#undef DSA_API_SIGNATURE_SIZE
#undef DSA_POLYVECH_PACKEDBYTES
#undef DSA_PUBLICKEYBYTES
#undef DSA_SECRETKEYBYTES
#undef DSA_SIGNATUREBYTES

/*
 * src/mldsa/mldsa65.c — ML-DSA-65 (FIPS 204, k = 6, l = 5) instantiation.
 * Derived from LC commit 828b09597e099916baefd9f2d6be6a98e0281902.
 * Copyright (c) 2026 Ugur Toprakdeviren
 * SPDX-License-Identifier: MIT
 */

#define DSA_K                   6
#define DSA_L                   5
#define DSA_ETA                 4
#define DSA_TAU                 49
#define DSA_BETA                196
#define DSA_GAMMA1              (1 << 19)
#define DSA_GAMMA2              ((DSA_Q - 1) / 32)
#define DSA_OMEGA               55
#define DSA_C_TILDE_BYTES       48
#define DSA_POLYZ_PACKEDBYTES   640
#define DSA_POLYW1_PACKEDBYTES  128
#define DSA_POLYETA_PACKEDBYTES 128

#define DSA_FN_KEYPAIR_DERAND   mpq_dsa65_keypair_derand
#define DSA_FN_SIGN_DERAND      mpq_dsa65_sign_derand
#define DSA_FN_VERIFY           mpq_dsa65_verify
#define DSA_API_PUBLIC_KEY_SIZE 1952
#define DSA_API_SECRET_KEY_SIZE 4032
#define DSA_API_SIGNATURE_SIZE  3309

// ReSharper disable CppNonInlineFunctionDefinitionInHeaderFile

/*
 * This is a parameterized implementation template, not a public header.
 * Each including translation unit defines its own external API symbols.
 * External function definitions are intentional.
 *
 * Include once per translation unit after defining the parameter set
 * and public API aliases. ML-DSA-44, ML-DSA-65, and ML-DSA-87 are enabled.
 */

#define DSA_POLYVECH_PACKEDBYTES (DSA_OMEGA + DSA_K)

#define DSA_PUBLICKEYBYTES (DSA_SEEDBYTES + DSA_K * DSA_POLYT1_PACKEDBYTES)
#define DSA_SECRETKEYBYTES \
    (2 * DSA_SEEDBYTES + DSA_TRBYTES + \
     (DSA_L + DSA_K) * DSA_POLYETA_PACKEDBYTES + \
     DSA_K * DSA_POLYT0_PACKEDBYTES)
#define DSA_SIGNATUREBYTES \
    (DSA_C_TILDE_BYTES + DSA_L * DSA_POLYZ_PACKEDBYTES + DSA_POLYVECH_PACKEDBYTES)

/* Public API size invariants. */
_Static_assert(DSA_PUBLICKEYBYTES == DSA_API_PUBLIC_KEY_SIZE,
               "ML-DSA public key size mismatch");
_Static_assert(DSA_SECRETKEYBYTES == DSA_API_SECRET_KEY_SIZE,
               "ML-DSA secret key size mismatch");
_Static_assert(DSA_SIGNATUREBYTES == DSA_API_SIGNATURE_SIZE,
               "ML-DSA signature size mismatch");

/* Supported FIPS 204 parameter combinations (ML-DSA-44, ML-DSA-65, and ML-DSA-87). */
_Static_assert((DSA_K == 4 && DSA_L == 4 && DSA_ETA == 2 &&
                DSA_TAU == 39 && DSA_BETA == 78 &&
                DSA_GAMMA1 == (1 << 17) &&
                DSA_GAMMA2 == ((DSA_Q - 1) / 88) &&
                DSA_OMEGA == 80 && DSA_C_TILDE_BYTES == 32 &&
                DSA_POLYZ_PACKEDBYTES == 576 &&
                DSA_POLYW1_PACKEDBYTES == 192 &&
                DSA_POLYETA_PACKEDBYTES == 96) ||
               (DSA_K == 6 && DSA_L == 5 && DSA_ETA == 4 &&
                DSA_TAU == 49 && DSA_BETA == 196 &&
                DSA_GAMMA1 == (1 << 19) &&
                DSA_GAMMA2 == ((DSA_Q - 1) / 32) &&
                DSA_OMEGA == 55 && DSA_C_TILDE_BYTES == 48 &&
                DSA_POLYZ_PACKEDBYTES == 640 &&
                DSA_POLYW1_PACKEDBYTES == 128 &&
                DSA_POLYETA_PACKEDBYTES == 128) ||
               (DSA_K == 8 && DSA_L == 7 && DSA_ETA == 2 &&
                DSA_TAU == 60 && DSA_BETA == 120 &&
                DSA_GAMMA1 == (1 << 19) &&
                DSA_GAMMA2 == ((DSA_Q - 1) / 32) &&
                DSA_OMEGA == 75 && DSA_C_TILDE_BYTES == 64 &&
                DSA_POLYZ_PACKEDBYTES == 640 &&
                DSA_POLYW1_PACKEDBYTES == 128 &&
                DSA_POLYETA_PACKEDBYTES == 96),
               "Unsupported ML-DSA parameter combination");

/**
 * @brief k-vector of polynomials (used for s2, t, w, h, …).
 */
typedef struct { mpq_dsa_poly vec[DSA_K]; } mpq_dsa65_polyveck;

/**
 * @brief l-vector of polynomials (used for s1, y, z, …).
 */
typedef struct { mpq_dsa_poly vec[DSA_L]; } mpq_dsa65_polyvecl;

/* ========================================================================
 *  Parameter-dependent rounding helpers (Decompose, MakeHint, UseHint)
 * ====================================================================== */

/**
 * @brief Splits @p a around 2*gamma2 as a = a1 * 2*gamma2 + a0
 *        with |a0| <= gamma2.
 *
 * Used to compute @c HighBits(a) = a1 (placed in @p out's return) and
 * @c LowBits(a) = a0 (in @p *a0).
 */
#if DSA_GAMMA2 == ((DSA_Q - 1) / 88)
static int32_t mpq_dsa65_decompose(int32_t a, int32_t *a0) {
    int32_t a1 = (a + 127) >> 7;
    a1 = (a1 * 11275 + (1 << 23)) >> 24;
    uint32_t wrap_mask = 0u - ((uint32_t)(43 - a1) >> 31);
    a1 = (int32_t)((uint32_t)a1 & ~wrap_mask);
    int32_t r0 = a - a1 * 2 * DSA_GAMMA2;
    uint32_t diff = (uint32_t)((DSA_Q - 1) / 2 - r0);
    uint32_t mask = 0u - (diff >> 31);
    *a0 = (int32_t)((uint32_t)r0 - (mask & (uint32_t)DSA_Q));
    return a1;
}
#elif DSA_GAMMA2 == ((DSA_Q - 1) / 32)
static int32_t mpq_dsa65_decompose(int32_t a, int32_t *a0) {
    int32_t a1 = (a + 127) >> 7;
    a1 = (a1 * 1025 + (1 << 21)) >> 22;
    a1 &= 15;
    int32_t r0 = a - a1 * 2 * DSA_GAMMA2;
    uint32_t diff = (uint32_t)((DSA_Q - 1) / 2 - r0);
    uint32_t mask = 0u - (diff >> 31);
    *a0 = (int32_t)((uint32_t)r0 - (mask & (uint32_t)DSA_Q));
    return a1;
}
#else
#error "Unsupported DSA_GAMMA2"
#endif

/**
 * @brief MakeHint(a0, a1): returns 1 iff @p a1 would change after adding @p a0.
 *
 * Branchless across all int32_t inputs (64-bit widened comparisons avoid
 * signed overflow even when rejected candidate stages run uniformly; B08).
 */
static unsigned int mpq_dsa65_make_hint(int32_t a0, int32_t a1) {
    uint32_t gt = (uint32_t)((uint64_t)((int64_t)DSA_GAMMA2 - (int64_t)a0) >> 63);
    uint32_t lt = (uint32_t)((uint64_t)((int64_t)a0 + (int64_t)DSA_GAMMA2) >> 63);
    uint32_t diff = (uint32_t)a0 + (uint32_t)DSA_GAMMA2;
    uint32_t eq = ((diff | (0u - diff)) >> 31) ^ 1u;
    uint32_t ua1 = (uint32_t)a1;
    uint32_t nz = (ua1 | (0u - ua1)) >> 31;
    return (unsigned int)(gt | lt | (eq & nz));
}

/**
 * @brief UseHint(a, hint): adjusts @c HighBits(a) using a single hint bit.
 */
#if DSA_GAMMA2 == ((DSA_Q - 1) / 88)
static int32_t mpq_dsa65_use_hint(int32_t a, unsigned int hint) {
    int32_t a0;
    int32_t a1 = mpq_dsa65_decompose(a, &a0);
    if (hint == 0) return a1;
    if (a0 > 0) return (a1 == 43) ? 0 : a1 + 1;
    return (a1 == 0) ? 43 : a1 - 1;
}
#elif DSA_GAMMA2 == ((DSA_Q - 1) / 32)
static int32_t mpq_dsa65_use_hint(int32_t a, unsigned int hint) {
    int32_t a0;
    int32_t a1 = mpq_dsa65_decompose(a, &a0);
    if (hint == 0) return a1;
    if (a0 > 0) return (a1 == 15) ? 0 : a1 + 1;
    return (a1 == 0) ? 15 : a1 - 1;
}
#else
#error "Unsupported DSA_GAMMA2"
#endif

static void mpq_dsa65_poly_decompose(mpq_dsa_poly *a1, mpq_dsa_poly *a0, const mpq_dsa_poly *a) {
    for (unsigned i = 0; i < DSA_N; i++) {
        a1->coeffs[i] = mpq_dsa65_decompose(a->coeffs[i], &a0->coeffs[i]);
    }
}

static unsigned mpq_dsa65_poly_make_hint(mpq_dsa_poly *h, const mpq_dsa_poly *a0, const mpq_dsa_poly *a1) {
    unsigned s = 0;
    for (unsigned i = 0; i < DSA_N; i++) {
        h->coeffs[i] = (int32_t)mpq_dsa65_make_hint(a0->coeffs[i], a1->coeffs[i]);
        s += (unsigned)h->coeffs[i];
    }
    return s;
}

static void mpq_dsa65_poly_use_hint(mpq_dsa_poly *b, const mpq_dsa_poly *a, const mpq_dsa_poly *h) {
    for (unsigned i = 0; i < DSA_N; i++) {
        b->coeffs[i] = mpq_dsa65_use_hint(a->coeffs[i], (unsigned)h->coeffs[i]);
    }
}

/* ========================================================================
 *  Polyvec helpers (mpq_dsa_poly arithmetic lifted to k- or l-vectors)
 * ====================================================================== */

static void mpq_dsa65_polyvecl_uniform_eta(mpq_dsa65_polyvecl *v, const uint8_t seed[64], uint16_t nonce);
static void mpq_dsa65_polyveck_uniform_eta(mpq_dsa65_polyveck *v, const uint8_t seed[64], uint16_t nonce);

static void mpq_dsa65_polyvecl_ntt(mpq_dsa65_polyvecl *v) { for (unsigned i = 0; i < DSA_L; i++) mpq_dsa_poly_ntt(&v->vec[i]); }
static void mpq_dsa65_polyveck_ntt(mpq_dsa65_polyveck *v) { for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_ntt(&v->vec[i]); }
static void mpq_dsa65_polyvecl_invntt_tomont(mpq_dsa65_polyvecl *v) { for (unsigned i = 0; i < DSA_L; i++) mpq_dsa_poly_invntt_tomont(&v->vec[i]); }
static void mpq_dsa65_polyveck_invntt_tomont(mpq_dsa65_polyveck *v) { for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_invntt_tomont(&v->vec[i]); }

static void mpq_dsa65_polyvecl_pointwise_poly_montgomery(mpq_dsa65_polyvecl *r, const mpq_dsa_poly *a, const mpq_dsa65_polyvecl *v) {
    for (unsigned i = 0; i < DSA_L; i++) mpq_dsa_poly_pointwise_montgomery(&r->vec[i], a, &v->vec[i]);
}
static void mpq_dsa65_polyveck_pointwise_poly_montgomery(mpq_dsa65_polyveck *r, const mpq_dsa_poly *a, const mpq_dsa65_polyveck *v) {
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_pointwise_montgomery(&r->vec[i], a, &v->vec[i]);
}

static void mpq_dsa65_polyvecl_pointwise_acc_montgomery(mpq_dsa_poly *w, const mpq_dsa65_polyvecl *u, const mpq_dsa65_polyvecl *v,
                                              mpq_dsa_poly *acc_t) {
    mpq_dsa_poly_pointwise_montgomery(w, &u->vec[0], &v->vec[0]);
    for (unsigned i = 1; i < DSA_L; i++) {
        mpq_dsa_poly_pointwise_montgomery(acc_t, &u->vec[i], &v->vec[i]);
        mpq_dsa_poly_add(w, w, acc_t);
    }
}

static void mpq_dsa65_polyvecl_add(mpq_dsa65_polyvecl *r, const mpq_dsa65_polyvecl *a, const mpq_dsa65_polyvecl *b) {
    for (unsigned i = 0; i < DSA_L; i++) mpq_dsa_poly_add(&r->vec[i], &a->vec[i], &b->vec[i]);
}
static void mpq_dsa65_polyveck_add(mpq_dsa65_polyveck *r, const mpq_dsa65_polyveck *a, const mpq_dsa65_polyveck *b) {
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_add(&r->vec[i], &a->vec[i], &b->vec[i]);
}
static void mpq_dsa65_polyveck_sub(mpq_dsa65_polyveck *r, const mpq_dsa65_polyveck *a, const mpq_dsa65_polyveck *b) {
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_sub(&r->vec[i], &a->vec[i], &b->vec[i]);
}
static void mpq_dsa65_polyveck_shiftl(mpq_dsa65_polyveck *v) { for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_shiftl(&v->vec[i]); }
static void mpq_dsa65_polyvecl_reduce(mpq_dsa65_polyvecl *v) { for (unsigned i = 0; i < DSA_L; i++) mpq_dsa_poly_reduce(&v->vec[i]); }
static void mpq_dsa65_polyveck_reduce(mpq_dsa65_polyveck *v) { for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_reduce(&v->vec[i]); }
static void mpq_dsa65_polyveck_caddq(mpq_dsa65_polyveck *v) { for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_caddq(&v->vec[i]); }

static int mpq_dsa65_polyvecl_chknorm(const mpq_dsa65_polyvecl *v, int32_t bound) {
    uint32_t bad = 0;
    for (unsigned i = 0; i < DSA_L; i++) {
        bad |= (uint32_t)mpq_dsa_poly_chknorm(&v->vec[i], bound);
    }
    return (int)mpq_ct_barrier_u32(bad);
}
static int mpq_dsa65_polyveck_chknorm(const mpq_dsa65_polyveck *v, int32_t bound) {
    uint32_t bad = 0;
    for (unsigned i = 0; i < DSA_K; i++) {
        bad |= (uint32_t)mpq_dsa_poly_chknorm(&v->vec[i], bound);
    }
    return (int)mpq_ct_barrier_u32(bad);
}

static void mpq_dsa65_polyveck_power2round(mpq_dsa65_polyveck *v1, mpq_dsa65_polyveck *v0, const mpq_dsa65_polyveck *v) {
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_power2round(&v1->vec[i], &v0->vec[i], &v->vec[i]);
}
static void mpq_dsa65_polyveck_decompose(mpq_dsa65_polyveck *v1, mpq_dsa65_polyveck *v0, const mpq_dsa65_polyveck *v) {
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa65_poly_decompose(&v1->vec[i], &v0->vec[i], &v->vec[i]);
}

static unsigned mpq_dsa65_polyveck_make_hint(mpq_dsa65_polyveck *h, const mpq_dsa65_polyveck *v0, const mpq_dsa65_polyveck *v1) {
    unsigned s = 0;
    for (unsigned i = 0; i < DSA_K; i++) s += mpq_dsa65_poly_make_hint(&h->vec[i], &v0->vec[i], &v1->vec[i]);
    return s;
}
static void mpq_dsa65_polyveck_use_hint(mpq_dsa65_polyveck *w, const mpq_dsa65_polyveck *u, const mpq_dsa65_polyveck *h) {
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa65_poly_use_hint(&w->vec[i], &u->vec[i], &h->vec[i]);
}

/* ========================================================================
 *  Parameter-dependent sampling routines (eta, gamma1, challenge)
 * ====================================================================== */

/**
 * @brief Rejection-samples coefficients in [-eta, eta] from a SHAKE stream.
 */
#if DSA_ETA == 2
static unsigned mpq_dsa65_rej_eta(int32_t *a, unsigned len, const uint8_t *buf, unsigned buflen) {
    unsigned ctr = 0, pos = 0;
    while (ctr < len && pos < buflen) {
        uint32_t t0 = buf[pos] & 0x0f;
        uint32_t t1 = buf[pos] >> 4;
        pos++;
        if (t0 < 15) {
            t0 -= ((205u * t0) >> 10) * 5u;
            a[ctr++] = (int32_t)(2 - (int32_t)t0);
        }
        if (ctr < len && t1 < 15) {
            t1 -= ((205u * t1) >> 10) * 5u;
            a[ctr++] = (int32_t)(2 - (int32_t)t1);
        }
    }
    return ctr;
}
#elif DSA_ETA == 4
static unsigned mpq_dsa65_rej_eta(int32_t *a, unsigned len, const uint8_t *buf, unsigned buflen) {
    unsigned ctr = 0, pos = 0;
    while (ctr < len && pos < buflen) {
        uint32_t t0 = buf[pos] & 0x0f;
        uint32_t t1 = buf[pos] >> 4;
        pos++;
        if (t0 < 9) a[ctr++] = (int32_t)(4 - t0);
        if (ctr < len && t1 < 9) a[ctr++] = (int32_t)(4 - t1);
    }
    return ctr;
}
#else
#error "Unsupported DSA_ETA"
#endif

/**
 * @brief Samples a polynomial with coefficients uniform in [-eta, eta].
 */
static void mpq_dsa65_poly_uniform_eta(mpq_dsa_poly *a, const uint8_t seed[64], uint16_t nonce) {
    uint8_t input[64 + 2];
    memcpy(input, seed, 64);
    input[64] = (uint8_t)nonce;
    input[65] = (uint8_t)(nonce >> 8);

    mpq_keccak_ctx ctx;
    mpq_shake256_init(&ctx);
    mpq_shake256_absorb(&ctx, input, sizeof(input));
    mpq_shake256_finalize(&ctx);

    uint8_t buf[136];
    unsigned ctr = 0;
    while (ctr < DSA_N) {
        mpq_shake256_squeeze(&ctx, buf, sizeof(buf));
        unsigned got = mpq_dsa65_rej_eta(a->coeffs + ctr, DSA_N - ctr, buf, sizeof(buf));
        ctr += got;
    }
    minipq_zeroize(input, sizeof input);
    minipq_zeroize(&ctx, sizeof ctx);
    minipq_zeroize(buf, sizeof buf);
}

static void mpq_dsa65_polyvecl_uniform_eta(mpq_dsa65_polyvecl *v, const uint8_t seed[64], uint16_t nonce) {
    for (unsigned i = 0; i < DSA_L; i++) mpq_dsa65_poly_uniform_eta(&v->vec[i], seed, nonce++);
}
static void mpq_dsa65_polyveck_uniform_eta(mpq_dsa65_polyveck *v, const uint8_t seed[64], uint16_t nonce) {
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa65_poly_uniform_eta(&v->vec[i], seed, nonce++);
}

/**
 * @brief Samples a polynomial with coefficients uniform in (-gamma1, gamma1].
 */
#if DSA_GAMMA1 == (1 << 17)
static void mpq_dsa65_poly_uniform_gamma1(mpq_dsa_poly *a, const uint8_t seed[64], uint16_t nonce) {
    uint8_t input[64 + 2];
    memcpy(input, seed, 64);
    input[64] = (uint8_t)nonce;
    input[65] = (uint8_t)(nonce >> 8);

    mpq_keccak_ctx ctx;
    mpq_shake256_init(&ctx);
    mpq_shake256_absorb(&ctx, input, sizeof(input));
    mpq_shake256_finalize(&ctx);

    uint8_t buf[DSA_POLYZ_PACKEDBYTES];  /* 64 groups of 4 x 18-bit = 576 bytes */
    mpq_shake256_squeeze(&ctx, buf, sizeof(buf));

    for (unsigned i = 0; i < DSA_N / 4; i++) {
        uint32_t v0 = (uint32_t)buf[9*i + 0]
                    | ((uint32_t)buf[9*i + 1] << 8)
                    | ((uint32_t)buf[9*i + 2] << 16);
        uint32_t v1 = ((uint32_t)buf[9*i + 2] >> 2)
                    | ((uint32_t)buf[9*i + 3] << 6)
                    | ((uint32_t)buf[9*i + 4] << 14);
        uint32_t v2 = ((uint32_t)buf[9*i + 4] >> 4)
                    | ((uint32_t)buf[9*i + 5] << 4)
                    | ((uint32_t)buf[9*i + 6] << 12);
        uint32_t v3 = ((uint32_t)buf[9*i + 6] >> 6)
                    | ((uint32_t)buf[9*i + 7] << 2)
                    | ((uint32_t)buf[9*i + 8] << 10);
        v0 &= 0x3ffffu;
        v1 &= 0x3ffffu;
        v2 &= 0x3ffffu;
        v3 &= 0x3ffffu;
        a->coeffs[4*i + 0] = (int32_t)(DSA_GAMMA1 - (int32_t)v0);
        a->coeffs[4*i + 1] = (int32_t)(DSA_GAMMA1 - (int32_t)v1);
        a->coeffs[4*i + 2] = (int32_t)(DSA_GAMMA1 - (int32_t)v2);
        a->coeffs[4*i + 3] = (int32_t)(DSA_GAMMA1 - (int32_t)v3);
    }
    minipq_zeroize(input, sizeof input);
    minipq_zeroize(&ctx, sizeof ctx);
    minipq_zeroize(buf, sizeof buf);
}
#elif DSA_GAMMA1 == (1 << 19)
static void mpq_dsa65_poly_uniform_gamma1(mpq_dsa_poly *a, const uint8_t seed[64], uint16_t nonce) {
    uint8_t input[64 + 2];
    memcpy(input, seed, 64);
    input[64] = (uint8_t)nonce;
    input[65] = (uint8_t)(nonce >> 8);

    mpq_keccak_ctx ctx;
    mpq_shake256_init(&ctx);
    mpq_shake256_absorb(&ctx, input, sizeof(input));
    mpq_shake256_finalize(&ctx);

    uint8_t buf[DSA_N / 2 * 5];  /* 128 pairs of 20-bit values = 5 bytes per pair = 640 bytes */
    mpq_shake256_squeeze(&ctx, buf, sizeof(buf));

    for (unsigned i = 0; i < DSA_N / 2; i++) {
        uint32_t v0 = (uint32_t)buf[5*i + 0]
                    | ((uint32_t)buf[5*i + 1] << 8)
                    | ((uint32_t)buf[5*i + 2] << 16);
        uint32_t v1 = (uint32_t)(buf[5*i + 2] >> 4)
                    | ((uint32_t)buf[5*i + 3] << 4)
                    | ((uint32_t)buf[5*i + 4] << 12);
        v0 &= 0xfffff;
        v1 &= 0xfffff;
        a->coeffs[2*i + 0] = (int32_t)(DSA_GAMMA1 - v0);
        a->coeffs[2*i + 1] = (int32_t)(DSA_GAMMA1 - v1);
    }
    minipq_zeroize(input, sizeof input);
    minipq_zeroize(&ctx, sizeof ctx);
    minipq_zeroize(buf, sizeof buf);
}
#else
#error "Unsupported DSA_GAMMA1"
#endif

static void mpq_dsa65_polyvecl_uniform_gamma1(mpq_dsa65_polyvecl *v, const uint8_t seed[64], uint16_t base_nonce) {
    for (unsigned i = 0; i < DSA_L; i++) {
        mpq_dsa65_poly_uniform_gamma1(&v->vec[i], seed, (uint16_t)(base_nonce * DSA_L + i));
    }
}

/**
 * @brief Samples the challenge polynomial @c c — a sparse {-1, 0, +1} vector.
 *
 * Exactly @c tau coefficients are non-zero (each ±1) and their
 * positions are determined by SHAKE-256 output of the commitment hash
 * @c c_tilde. Implements FIPS 204 SampleInBall.
 */
typedef struct {
    mpq_keccak_ctx ctx;
    uint8_t buf[136];
} mpq_dsa65_mldsa_challenge_ws;

static void mpq_dsa65_poly_challenge_with_ws(mpq_dsa_poly *c, const uint8_t seed[DSA_C_TILDE_BYTES],
                                   int wipe, mpq_dsa65_mldsa_challenge_ws *ws) {
    mpq_shake256_init(&ws->ctx);
    if (!wipe) mpq_keccak_public_unwiped(&ws->ctx);
    mpq_shake256_absorb(&ws->ctx, seed, DSA_C_TILDE_BYTES);
    mpq_shake256_finalize(&ws->ctx);

    mpq_shake256_squeeze(&ws->ctx, ws->buf, sizeof(ws->buf));

    uint64_t signs = 0;
    for (unsigned i = 0; i < 8; i++) signs |= (uint64_t)ws->buf[i] << (8 * i);
    unsigned pos = 8;

    for (unsigned i = 0; i < DSA_N; i++) c->coeffs[i] = 0;
    for (unsigned i = DSA_N - DSA_TAU; i < DSA_N; i++) {
        unsigned b;
        do {
            if (pos >= sizeof(ws->buf)) {
                mpq_shake256_squeeze(&ws->ctx, ws->buf, sizeof(ws->buf));
                pos = 0;
            }
            b = ws->buf[pos++];
        } while (b > i);

        c->coeffs[i]   = c->coeffs[b];
        c->coeffs[b]   = (int32_t)(1 - 2 * (signs & 1));
        signs >>= 1;
    }
    if (wipe) {
        minipq_zeroize(ws, sizeof(*ws));
    }
}

static void mpq_dsa65_poly_challenge(mpq_dsa_poly *c, const uint8_t seed[DSA_C_TILDE_BYTES], int wipe) {
    mpq_dsa65_mldsa_challenge_ws ws;
    mpq_dsa65_poly_challenge_with_ws(c, seed, wipe, &ws);
}

/* ========================================================================
 *  Parameter-dependent bitpacking helpers (eta, z, w1)
 * ====================================================================== */

#if DSA_ETA == 2
static void mpq_dsa65_polyeta_pack(uint8_t r[DSA_POLYETA_PACKEDBYTES], const mpq_dsa_poly *a) {
    uint8_t t[8];
    /* eta = 2: 3 bits per coefficient, 8 coeffs per 3 bytes = 96 bytes. */
    for (unsigned i = 0; i < DSA_N / 8; i++) {
        for (unsigned j = 0; j < 8; j++) {
            t[j] = (uint8_t)(DSA_ETA - a->coeffs[8*i + j]);
        }
        r[3*i + 0] = (uint8_t)((t[0] >> 0) | (t[1] << 3) | (t[2] << 6));
        r[3*i + 1] = (uint8_t)((t[2] >> 2) | (t[3] << 1) | (t[4] << 4) | (t[5] << 7));
        r[3*i + 2] = (uint8_t)((t[5] >> 1) | (t[6] << 2) | (t[7] << 5));
    }
    minipq_zeroize(t, sizeof t);
}

static void mpq_dsa65_polyeta_unpack(mpq_dsa_poly *r, const uint8_t a[DSA_POLYETA_PACKEDBYTES]) {
    for (unsigned i = 0; i < DSA_N / 8; i++) {
        r->coeffs[8*i + 0] = (int32_t)((a[3*i + 0] >> 0) & 7);
        r->coeffs[8*i + 1] = (int32_t)((a[3*i + 0] >> 3) & 7);
        r->coeffs[8*i + 2] = (int32_t)(((a[3*i + 0] >> 6) | (a[3*i + 1] << 2)) & 7);
        r->coeffs[8*i + 3] = (int32_t)((a[3*i + 1] >> 1) & 7);
        r->coeffs[8*i + 4] = (int32_t)((a[3*i + 1] >> 4) & 7);
        r->coeffs[8*i + 5] = (int32_t)(((a[3*i + 1] >> 7) | (a[3*i + 2] << 1)) & 7);
        r->coeffs[8*i + 6] = (int32_t)((a[3*i + 2] >> 2) & 7);
        r->coeffs[8*i + 7] = (int32_t)((a[3*i + 2] >> 5) & 7);
        for (unsigned j = 0; j < 8; j++) {
            r->coeffs[8*i + j] = DSA_ETA - r->coeffs[8*i + j];
        }
    }
}
#elif DSA_ETA == 4
static void mpq_dsa65_polyeta_pack(uint8_t r[DSA_POLYETA_PACKEDBYTES], const mpq_dsa_poly *a) {
    uint8_t t[2];
    /* eta = 4: 4 bits per coefficient, 2 coeffs per byte = 128 bytes. */
    for (unsigned i = 0; i < DSA_N / 2; i++) {
        t[0] = (uint8_t)(DSA_ETA - a->coeffs[2*i + 0]);
        t[1] = (uint8_t)(DSA_ETA - a->coeffs[2*i + 1]);
        r[i] = (uint8_t)(t[0] | (t[1] << 4));
    }
    minipq_zeroize(t, sizeof t);
}

static void mpq_dsa65_polyeta_unpack(mpq_dsa_poly *r, const uint8_t a[DSA_POLYETA_PACKEDBYTES]) {
    for (unsigned i = 0; i < DSA_N / 2; i++) {
        r->coeffs[2*i + 0] = (int32_t)(a[i] & 0x0f);
        r->coeffs[2*i + 1] = (int32_t)(a[i] >> 4);
        r->coeffs[2*i + 0] = DSA_ETA - r->coeffs[2*i + 0];
        r->coeffs[2*i + 1] = DSA_ETA - r->coeffs[2*i + 1];
    }
}
#else
#error "Unsupported DSA_ETA"
#endif

#if DSA_GAMMA1 == (1 << 17)
static void mpq_dsa65_polyz_pack(uint8_t r[DSA_POLYZ_PACKEDBYTES], const mpq_dsa_poly *a) {
    uint32_t t[4];
    for (unsigned i = 0; i < DSA_N / 4; i++) {
        for (unsigned j = 0; j < 4; j++) t[j] = (uint32_t)(DSA_GAMMA1 - a->coeffs[4*i + j]);
        r[9*i + 0] = (uint8_t)(t[0]);
        r[9*i + 1] = (uint8_t)(t[0] >> 8);
        r[9*i + 2] = (uint8_t)((t[0] >> 16) | (t[1] << 2));
        r[9*i + 3] = (uint8_t)(t[1] >> 6);
        r[9*i + 4] = (uint8_t)((t[1] >> 14) | (t[2] << 4));
        r[9*i + 5] = (uint8_t)(t[2] >> 4);
        r[9*i + 6] = (uint8_t)((t[2] >> 12) | (t[3] << 6));
        r[9*i + 7] = (uint8_t)(t[3] >> 2);
        r[9*i + 8] = (uint8_t)(t[3] >> 10);
    }
    minipq_zeroize(t, sizeof t);
}

static void mpq_dsa65_polyz_unpack(mpq_dsa_poly *r, const uint8_t *a) {
    for (unsigned i = 0; i < DSA_N / 4; i++) {
        uint32_t v0 = (uint32_t)a[9*i + 0]
                    | ((uint32_t)a[9*i + 1] << 8)
                    | ((uint32_t)a[9*i + 2] << 16);
        uint32_t v1 = ((uint32_t)a[9*i + 2] >> 2)
                    | ((uint32_t)a[9*i + 3] << 6)
                    | ((uint32_t)a[9*i + 4] << 14);
        uint32_t v2 = ((uint32_t)a[9*i + 4] >> 4)
                    | ((uint32_t)a[9*i + 5] << 4)
                    | ((uint32_t)a[9*i + 6] << 12);
        uint32_t v3 = ((uint32_t)a[9*i + 6] >> 6)
                    | ((uint32_t)a[9*i + 7] << 2)
                    | ((uint32_t)a[9*i + 8] << 10);
        r->coeffs[4*i + 0] = (int32_t)(DSA_GAMMA1 - (int32_t)(v0 & 0x3ffffu));
        r->coeffs[4*i + 1] = (int32_t)(DSA_GAMMA1 - (int32_t)(v1 & 0x3ffffu));
        r->coeffs[4*i + 2] = (int32_t)(DSA_GAMMA1 - (int32_t)(v2 & 0x3ffffu));
        r->coeffs[4*i + 3] = (int32_t)(DSA_GAMMA1 - (int32_t)(v3 & 0x3ffffu));
    }
}
#elif DSA_GAMMA1 == (1 << 19)
static void mpq_dsa65_polyz_pack(uint8_t r[DSA_POLYZ_PACKEDBYTES], const mpq_dsa_poly *a) {
    uint32_t t[4];
    for (unsigned i = 0; i < DSA_N / 4; i++) {
        for (unsigned j = 0; j < 4; j++) t[j] = (uint32_t)(DSA_GAMMA1 - a->coeffs[4*i + j]);
        r[10*i + 0] = (uint8_t)(t[0]);
        r[10*i + 1] = (uint8_t)(t[0] >> 8);
        r[10*i + 2] = (uint8_t)(t[0] >> 16);
        r[10*i + 2] |= (uint8_t)(t[1] << 4);
        r[10*i + 3] = (uint8_t)(t[1] >> 4);
        r[10*i + 4] = (uint8_t)(t[1] >> 12);
        r[10*i + 5] = (uint8_t)(t[2]);
        r[10*i + 6] = (uint8_t)(t[2] >> 8);
        r[10*i + 7] = (uint8_t)(t[2] >> 16);
        r[10*i + 7] |= (uint8_t)(t[3] << 4);
        r[10*i + 8] = (uint8_t)(t[3] >> 4);
        r[10*i + 9] = (uint8_t)(t[3] >> 12);
    }
}

static void mpq_dsa65_polyz_unpack(mpq_dsa_poly *r, const uint8_t *a) {
    for (unsigned i = 0; i < DSA_N / 4; i++) {
        r->coeffs[4*i + 0]  = (int32_t)a[10*i + 0];
        r->coeffs[4*i + 0] |= (int32_t)a[10*i + 1] << 8;
        r->coeffs[4*i + 0] |= (int32_t)a[10*i + 2] << 16;
        r->coeffs[4*i + 0] &= 0xFFFFF;

        r->coeffs[4*i + 1]  = (int32_t)a[10*i + 2] >> 4;
        r->coeffs[4*i + 1] |= (int32_t)a[10*i + 3] << 4;
        r->coeffs[4*i + 1] |= (int32_t)a[10*i + 4] << 12;
        r->coeffs[4*i + 1] &= 0xFFFFF;

        r->coeffs[4*i + 2]  = (int32_t)a[10*i + 5];
        r->coeffs[4*i + 2] |= (int32_t)a[10*i + 6] << 8;
        r->coeffs[4*i + 2] |= (int32_t)a[10*i + 7] << 16;
        r->coeffs[4*i + 2] &= 0xFFFFF;

        r->coeffs[4*i + 3]  = (int32_t)a[10*i + 7] >> 4;
        r->coeffs[4*i + 3] |= (int32_t)a[10*i + 8] << 4;
        r->coeffs[4*i + 3] |= (int32_t)a[10*i + 9] << 12;
        r->coeffs[4*i + 3] &= 0xFFFFF;

        for (unsigned j = 0; j < 4; j++) r->coeffs[4*i + j] = DSA_GAMMA1 - r->coeffs[4*i + j];
    }
}
#else
#error "Unsupported DSA_GAMMA1"
#endif

#if DSA_GAMMA2 == ((DSA_Q - 1) / 88)
static void mpq_dsa65_polyw1_pack(uint8_t r[DSA_POLYW1_PACKEDBYTES], const mpq_dsa_poly *a) {
    for (unsigned i = 0; i < DSA_N / 4; i++) {
        r[3*i + 0] = (uint8_t)(a->coeffs[4*i + 0] | (a->coeffs[4*i + 1] << 6));
        r[3*i + 1] = (uint8_t)((a->coeffs[4*i + 1] >> 2) | (a->coeffs[4*i + 2] << 4));
        r[3*i + 2] = (uint8_t)((a->coeffs[4*i + 2] >> 4) | (a->coeffs[4*i + 3] << 2));
    }
}
#elif DSA_GAMMA2 == ((DSA_Q - 1) / 32)
static void mpq_dsa65_polyw1_pack(uint8_t r[DSA_POLYW1_PACKEDBYTES], const mpq_dsa_poly *a) {
    for (unsigned i = 0; i < DSA_N / 2; i++) {
        r[i] = (uint8_t)(a->coeffs[2*i + 0] | (a->coeffs[2*i + 1] << 4));
    }
}
#else
#error "Unsupported DSA_GAMMA2"
#endif

/* ========================================================================
 *  Top-level pack/unpack of pk, sk and the signature
 * ====================================================================== */

/**
 * @brief Packs the public key as @c rho || pack(t1).
 */
static void mpq_dsa65_pack_pk(uint8_t pk[DSA_API_PUBLIC_KEY_SIZE], const uint8_t rho[DSA_SEEDBYTES], const mpq_dsa65_polyveck *t1) {
    memcpy(pk, rho, DSA_SEEDBYTES);
    for (unsigned i = 0; i < DSA_K; i++) {
        mpq_dsa_polyt1_pack(pk + DSA_SEEDBYTES + i * DSA_POLYT1_PACKEDBYTES, &t1->vec[i]);
    }
}

static void mpq_dsa65_unpack_pk(uint8_t rho[DSA_SEEDBYTES], mpq_dsa65_polyveck *t1, const uint8_t pk[DSA_API_PUBLIC_KEY_SIZE]) {
    memcpy(rho, pk, DSA_SEEDBYTES);
    for (unsigned i = 0; i < DSA_K; i++) {
        mpq_dsa_polyt1_unpack(&t1->vec[i], pk + DSA_SEEDBYTES + i * DSA_POLYT1_PACKEDBYTES);
    }
}

/**
 * @brief Packs the secret key as @c rho || K || tr || pack(s1) || pack(s2) || pack(t0).
 *
 *  - @c K  is the per-key pseudorandom seed used in deterministic signing
 *  - @c tr = SHAKE-256(pk) is precomputed to bind the public key to mu
 */
static void mpq_dsa65_pack_sk(uint8_t sk[DSA_API_SECRET_KEY_SIZE],
                    const uint8_t rho[DSA_SEEDBYTES],
                    const uint8_t key[DSA_SEEDBYTES],
                    const uint8_t tr[DSA_TRBYTES],
                    const mpq_dsa65_polyvecl *s1, const mpq_dsa65_polyveck *s2, const mpq_dsa65_polyveck *t0) {
    uint8_t *p = sk;
    memcpy(p, rho, DSA_SEEDBYTES); p += DSA_SEEDBYTES;
    memcpy(p, key, DSA_SEEDBYTES); p += DSA_SEEDBYTES;
    memcpy(p, tr,  DSA_TRBYTES);   p += DSA_TRBYTES;
    for (unsigned i = 0; i < DSA_L; i++) { mpq_dsa65_polyeta_pack(p, &s1->vec[i]); p += DSA_POLYETA_PACKEDBYTES; }
    for (unsigned i = 0; i < DSA_K; i++) { mpq_dsa65_polyeta_pack(p, &s2->vec[i]); p += DSA_POLYETA_PACKEDBYTES; }
    for (unsigned i = 0; i < DSA_K; i++) { mpq_dsa_polyt0_pack(p, &t0->vec[i]);  p += DSA_POLYT0_PACKEDBYTES; }
}

static void mpq_dsa65_unpack_sk(uint8_t rho[DSA_SEEDBYTES],
                      uint8_t key[DSA_SEEDBYTES],
                      uint8_t tr[DSA_TRBYTES],
                      mpq_dsa65_polyvecl *s1, mpq_dsa65_polyveck *s2, mpq_dsa65_polyveck *t0,
                      const uint8_t sk[DSA_API_SECRET_KEY_SIZE]) {
    const uint8_t *p = sk;
    memcpy(rho, p, DSA_SEEDBYTES); p += DSA_SEEDBYTES;
    memcpy(key, p, DSA_SEEDBYTES); p += DSA_SEEDBYTES;
    memcpy(tr,  p, DSA_TRBYTES);   p += DSA_TRBYTES;
    for (unsigned i = 0; i < DSA_L; i++) { mpq_dsa65_polyeta_unpack(&s1->vec[i], p); p += DSA_POLYETA_PACKEDBYTES; }
    for (unsigned i = 0; i < DSA_K; i++) { mpq_dsa65_polyeta_unpack(&s2->vec[i], p); p += DSA_POLYETA_PACKEDBYTES; }
    for (unsigned i = 0; i < DSA_K; i++) { mpq_dsa_polyt0_unpack(&t0->vec[i], p);  p += DSA_POLYT0_PACKEDBYTES; }
}

/**
 * @brief Packs the signature as @c c_tilde || pack(z) || encode(h).
 *
 * The hint @c h is encoded as a list of (up to @c omega) "1-positions"
 * concatenated across the k polys, with running offsets stored in the
 * trailing @c k bytes — this is the run-length encoding from FIPS 204.
 */
static void mpq_dsa65_pack_sig(uint8_t sig[DSA_API_SIGNATURE_SIZE],
                     const uint8_t c[DSA_C_TILDE_BYTES],
                     const mpq_dsa65_polyvecl *z, const mpq_dsa65_polyveck *h) {
    memcpy(sig, c, DSA_C_TILDE_BYTES);
    sig += DSA_C_TILDE_BYTES;
    for (unsigned i = 0; i < DSA_L; i++) { mpq_dsa65_polyz_pack(sig, &z->vec[i]); sig += DSA_POLYZ_PACKEDBYTES; }

    /* Encode hint */
    memset(sig, 0, DSA_OMEGA + DSA_K);
    unsigned k = 0;
    for (unsigned i = 0; i < DSA_K; i++) {
        for (unsigned j = 0; j < DSA_N; j++) {
            if (h->vec[i].coeffs[j] != 0) {
                sig[k++] = (uint8_t)j;
            }
        }
        sig[DSA_OMEGA + i] = (uint8_t)k;
    }
}

/**
 * @brief Inverse of @c mpq_dsa65_pack_sig. Returns -1 on malformed hint encoding.
 *
 * The hint encoding has narrow validity: positions must be sorted
 * within each mpq_dsa_poly and the offsets monotonic, otherwise we reject up
 * front before attempting any expensive arithmetic.
 */
static int mpq_dsa65_unpack_sig(uint8_t c[DSA_C_TILDE_BYTES],
                      mpq_dsa65_polyvecl *z, mpq_dsa65_polyveck *h,
                      const uint8_t sig[DSA_API_SIGNATURE_SIZE]) {
    memcpy(c, sig, DSA_C_TILDE_BYTES);
    sig += DSA_C_TILDE_BYTES;
    for (unsigned i = 0; i < DSA_L; i++) { mpq_dsa65_polyz_unpack(&z->vec[i], sig); sig += DSA_POLYZ_PACKEDBYTES; }

    /* Decode hint */
    unsigned k = 0;
    for (unsigned i = 0; i < DSA_K; i++) {
        for (unsigned j = 0; j < DSA_N; j++) h->vec[i].coeffs[j] = 0;
        if (sig[DSA_OMEGA + i] < k || sig[DSA_OMEGA + i] > DSA_OMEGA) return -1;
        for (unsigned j = k; j < sig[DSA_OMEGA + i]; j++) {
            if (j > k && sig[j] <= sig[j - 1]) return -1;
            h->vec[i].coeffs[sig[j]] = 1;
        }
        k = sig[DSA_OMEGA + i];
    }
    for (unsigned j = k; j < DSA_OMEGA; j++) {
        if (sig[j] != 0) return -1;
    }
    return 0;
}

/* ========================================================================
 *  Matrix expansion
 * ====================================================================== */

/**
 * @brief Expands the public seed @p rho into the k×l matrix A in NTT form.
 */
static void mpq_dsa65_polyvec_matrix_expand(mpq_dsa65_polyvecl mat[DSA_K], const uint8_t rho[DSA_SEEDBYTES]) {
    uint8_t input[DSA_SEEDBYTES + 2];
    memcpy(input, rho, DSA_SEEDBYTES);
    for (unsigned i = 0; i < DSA_K; i++) {
        for (unsigned j = 0; j < DSA_L; j++) {
            input[DSA_SEEDBYTES + 0] = (uint8_t)j;
            input[DSA_SEEDBYTES + 1] = (uint8_t)i;
            mpq_dsa_poly_uniform(&mat[i].vec[j], input);
        }
    }
}

/**
 * @brief Computes @c t = A * v in NTT domain (one inner product per row of A).
 */
static void mpq_dsa65_polyvec_matrix_pointwise_montgomery(mpq_dsa65_polyveck *t, const mpq_dsa65_polyvecl mat[DSA_K],
                                                const mpq_dsa65_polyvecl *v, mpq_dsa_poly *acc_t) {
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa65_polyvecl_pointwise_acc_montgomery(&t->vec[i], &mat[i], v, acc_t);
}

/* ========================================================================
 *  Public API & Explicit Katman-1 Workspaces (B09)
 * ====================================================================== */

typedef struct {
    mpq_keccak_ctx ctx;
    mpq_dsa65_polyvecl s1;
    mpq_dsa65_polyvecl s1hat;
    mpq_dsa65_polyveck s2;
    mpq_dsa65_polyveck t;
    mpq_dsa65_polyveck t0;
    mpq_dsa_poly acc_t;
    uint8_t expanded[128];
    uint8_t tr[DSA_TRBYTES];
    uint8_t input[DSA_SEEDBYTES + 2];
} mpq_dsa65_mldsa_keypair_ws;

static void mpq_dsa65_keypair_derand_with_ws(uint8_t pk[DSA_API_PUBLIC_KEY_SIZE],
                                   uint8_t sk[DSA_API_SECRET_KEY_SIZE],
                                   const uint8_t seed[32],
                                   mpq_dsa65_mldsa_keypair_ws *ws) {
    memcpy(ws->input, seed, DSA_SEEDBYTES);
    ws->input[DSA_SEEDBYTES + 0] = (uint8_t)DSA_K;
    ws->input[DSA_SEEDBYTES + 1] = (uint8_t)DSA_L;

    mpq_shake256_init(&ws->ctx);
    mpq_shake256_absorb(&ws->ctx, ws->input, sizeof(ws->input));
    mpq_shake256_finalize(&ws->ctx);
    mpq_shake256_squeeze(&ws->ctx, ws->expanded, sizeof(ws->expanded));

    const uint8_t *rho_p      = ws->expanded;
    const uint8_t *rhoprime_p = ws->expanded + 32;
    const uint8_t *key_p      = ws->expanded + 32 + 64;

    mpq_dsa65_polyvecl mat[DSA_K];
    mpq_dsa65_polyvec_matrix_expand(mat, rho_p);

    mpq_dsa65_polyvecl_uniform_eta(&ws->s1, rhoprime_p, 0);
    mpq_dsa65_polyveck_uniform_eta(&ws->s2, rhoprime_p, DSA_L);

    ws->s1hat = ws->s1;
    mpq_dsa65_polyvecl_ntt(&ws->s1hat);

    mpq_dsa65_polyvec_matrix_pointwise_montgomery(&ws->t, mat, &ws->s1hat, &ws->acc_t);
    mpq_dsa65_polyveck_reduce(&ws->t);
    mpq_dsa65_polyveck_invntt_tomont(&ws->t);

    mpq_dsa65_polyveck_add(&ws->t, &ws->t, &ws->s2);
    mpq_dsa65_polyveck_caddq(&ws->t);

    mpq_dsa65_polyveck t1;
    mpq_dsa65_polyveck_power2round(&t1, &ws->t0, &ws->t);

    mpq_dsa65_pack_pk(pk, rho_p, &t1);

    mpq_shake256_init(&ws->ctx);
    mpq_keccak_public_unwiped(&ws->ctx);
    mpq_shake256_absorb(&ws->ctx, pk, DSA_API_PUBLIC_KEY_SIZE);
    mpq_shake256_finalize(&ws->ctx);
    mpq_shake256_squeeze(&ws->ctx, ws->tr, sizeof(ws->tr));

    mpq_dsa65_pack_sk(sk, rho_p, key_p, ws->tr, &ws->s1, &ws->s2, &ws->t0);
    minipq_zeroize(ws, sizeof(*ws));
}

/**
 * @brief Deterministic key generation from a 32-byte seed.
 */
MPQ_INTERNAL void DSA_FN_KEYPAIR_DERAND(uint8_t pk[DSA_API_PUBLIC_KEY_SIZE],
                           uint8_t sk[DSA_API_SECRET_KEY_SIZE],
                           const uint8_t seed[32]) {
    mpq_dsa65_mldsa_keypair_ws ws;
    mpq_dsa65_keypair_derand_with_ws(pk, sk, seed, &ws);
}



/**
 * @brief Shared signing workspace (FIPS 204 §3.6.3).
 *
 * Holds all secret-key vectors (unpacked directly into s1hat/s2hat/t0hat and
 * transformed in-place to avoid redundant un-NTT copies), seeds/digests
 * (key, tr, mu, rhoprime), all 12 candidate objects (y, z, cs1, w, w1, w0,
 * tmpk, h, cp, w1_packed, c_tilde, ks), SampleInBall scratch (chal), and
 * matrix inner-product scratch (acc_t). Each rejected attempt overwrites the
 * candidate slots in-place across the uniform rejection-sampling flow, and
 * mpq_dsa65_sign_derand_with_ws unconditionally zeroes the entire workspace prior to
 * returning on both rc == 0 and rc == -1.
 */
typedef struct {
    mpq_keccak_ctx ks;
    mpq_dsa65_mldsa_challenge_ws chal;
    mpq_dsa65_polyvecl s1hat;
    mpq_dsa65_polyveck s2hat;
    mpq_dsa65_polyveck t0hat;
    mpq_dsa65_polyvecl y;
    mpq_dsa65_polyvecl z;
    mpq_dsa65_polyvecl cs1;
    mpq_dsa65_polyveck w;
    mpq_dsa65_polyveck w1;
    mpq_dsa65_polyveck w0;
    mpq_dsa65_polyveck tmpk;
    mpq_dsa65_polyveck h;
    mpq_dsa_poly cp;
    mpq_dsa_poly acc_t;
    uint8_t rho[DSA_SEEDBYTES];
    uint8_t key[DSA_SEEDBYTES];
    uint8_t tr[DSA_TRBYTES];
    uint8_t mu[64];
    uint8_t rhoprime[64];
    uint8_t w1_packed[DSA_K * DSA_POLYW1_PACKEDBYTES];
    uint8_t c_tilde[DSA_C_TILDE_BYTES];
} mpq_dsa65_mldsa_sign_ws;

static int mpq_dsa65_sign_derand_with_ws(uint8_t sig[DSA_API_SIGNATURE_SIZE],
                               const uint8_t *msg, size_t msg_len,
                               const uint8_t *ctx_str, size_t ctx_len,
                               const uint8_t sk[DSA_API_SECRET_KEY_SIZE],
                               const uint8_t rnd[32],
                               int max_attempts,
                               mpq_dsa65_mldsa_sign_ws *ws) {
    if (ctx_len > 255)
        return -1;

    mpq_dsa65_unpack_sk(ws->rho, ws->key, ws->tr, &ws->s1hat, &ws->s2hat, &ws->t0hat, sk);
    mpq_dsa_compute_mu(ws->mu, ws->tr, ctx_str, ctx_len, msg, msg_len);

    /* rhoprime = H(K || rnd || mu); wipe raw K immediately after derivation. */
    mpq_shake256_init(&ws->ks);
    mpq_shake256_absorb(&ws->ks, ws->key, DSA_SEEDBYTES);
    mpq_shake256_absorb(&ws->ks, rnd, 32);
    mpq_shake256_absorb(&ws->ks, ws->mu, sizeof(ws->mu));
    mpq_shake256_finalize(&ws->ks);
    mpq_shake256_squeeze(&ws->ks, ws->rhoprime, sizeof(ws->rhoprime));
    minipq_zeroize(ws->key, sizeof(ws->key));
    minipq_zeroize(&ws->ks, sizeof(ws->ks));

    mpq_dsa65_polyvecl mat[DSA_K];
    mpq_dsa65_polyvec_matrix_expand(mat, ws->rho);

    mpq_dsa65_polyvecl_ntt(&ws->s1hat);
    mpq_dsa65_polyveck_ntt(&ws->s2hat);
    mpq_dsa65_polyveck_ntt(&ws->t0hat);

    int rc = -1;
    uint16_t kappa = 0;
    for (int attempt = 0; attempt < max_attempts; attempt++) {
        mpq_dsa65_polyvecl_uniform_gamma1(&ws->y, ws->rhoprime, kappa);
        kappa++;

        ws->z = ws->y;
        mpq_dsa65_polyvecl_ntt(&ws->z);

        mpq_dsa65_polyvec_matrix_pointwise_montgomery(&ws->w, mat, &ws->z, &ws->acc_t);
        mpq_dsa65_polyveck_reduce(&ws->w);
        mpq_dsa65_polyveck_invntt_tomont(&ws->w);
        mpq_dsa65_polyveck_caddq(&ws->w);

        mpq_dsa65_polyveck_decompose(&ws->w1, &ws->w0, &ws->w);

        for (unsigned i = 0; i < DSA_K; i++) {
            mpq_dsa65_polyw1_pack(ws->w1_packed + i * DSA_POLYW1_PACKEDBYTES, &ws->w1.vec[i]);
        }

        mpq_shake256_init(&ws->ks);
        mpq_shake256_absorb(&ws->ks, ws->mu, sizeof(ws->mu));
        mpq_shake256_absorb(&ws->ks, ws->w1_packed, sizeof(ws->w1_packed));
        mpq_shake256_finalize(&ws->ks);
        mpq_shake256_squeeze(&ws->ks, ws->c_tilde, sizeof(ws->c_tilde));
        minipq_zeroize(&ws->ks, sizeof(ws->ks));

        mpq_dsa65_poly_challenge_with_ws(&ws->cp, ws->c_tilde, 1, &ws->chal);
        mpq_dsa_poly_ntt(&ws->cp);

        mpq_dsa65_polyvecl_pointwise_poly_montgomery(&ws->cs1, &ws->cp, &ws->s1hat);
        mpq_dsa65_polyvecl_invntt_tomont(&ws->cs1);
        mpq_dsa65_polyvecl_add(&ws->z, &ws->y, &ws->cs1);
        mpq_dsa65_polyvecl_reduce(&ws->z);
        /* Evaluate z, r0, ct0, and mpq_dsa65_make_hint uniformly within an attempt
         * without short-circuit branches. After mpq_dsa65_polyveck_reduce, |w0[i]| <= 6283009
         * and |tmpk[i]| <= 6283009, so w0 + tmpk stays within |a0| <= 12566018 << INT32_MAX
         * even if an earlier check failed; only on an accepted attempt (!bad) is
         * the public signature packed and the loop exited. */
        uint32_t bad = (uint32_t)mpq_dsa65_polyvecl_chknorm(&ws->z, DSA_GAMMA1 - DSA_BETA);

        mpq_dsa65_polyveck_pointwise_poly_montgomery(&ws->tmpk, &ws->cp, &ws->s2hat);
        mpq_dsa65_polyveck_invntt_tomont(&ws->tmpk);
        mpq_dsa65_polyveck_sub(&ws->w0, &ws->w0, &ws->tmpk);
        mpq_dsa65_polyveck_reduce(&ws->w0);
        bad |= (uint32_t)mpq_dsa65_polyveck_chknorm(&ws->w0, DSA_GAMMA2 - DSA_BETA);

        mpq_dsa65_polyveck_pointwise_poly_montgomery(&ws->tmpk, &ws->cp, &ws->t0hat);
        mpq_dsa65_polyveck_invntt_tomont(&ws->tmpk);
        mpq_dsa65_polyveck_reduce(&ws->tmpk);
        bad |= (uint32_t)mpq_dsa65_polyveck_chknorm(&ws->tmpk, DSA_GAMMA2);

        mpq_dsa65_polyveck_add(&ws->w0, &ws->w0, &ws->tmpk);
        unsigned ones = mpq_dsa65_polyveck_make_hint(&ws->h, &ws->w0, &ws->w1);
        bad |= ((uint32_t)DSA_OMEGA - (uint32_t)ones) >> 31;
        bad = mpq_ct_barrier_u32(bad);

        if (!bad) {
            mpq_dsa65_pack_sig(sig, ws->c_tilde, &ws->z, &ws->h);
            rc = 0;
            break;
        }
    }

    minipq_zeroize(ws, sizeof(*ws));
    return rc;
}

/**
 * @brief Deterministic-with-explicit-randomness signing (Fiat-Shamir-with-aborts).
 */
MPQ_INTERNAL int DSA_FN_SIGN_DERAND(uint8_t sig[DSA_API_SIGNATURE_SIZE],
                       const uint8_t *msg, size_t msg_len,
                       const uint8_t *ctx_str, size_t ctx_len,
                       const uint8_t sk[DSA_API_SECRET_KEY_SIZE],
                       const uint8_t rnd[32]) {
    mpq_dsa65_mldsa_sign_ws ws;
    return mpq_dsa65_sign_derand_with_ws(sig, msg, msg_len, ctx_str, ctx_len, sk, rnd, 1000, &ws);
}



/**
 * @brief Verifies an ML-DSA signature.
 *
 *  1. Decode @c (c_tilde, z, h) from @p sig; reject if @c |z|_inf >= gamma1 - beta.
 *  2. Recompute @c mu and @c c = SampleInBall(c_tilde).
 *  3. Compute @c w' = UseHint(h, A*z - c * 2^d * t1) and pack its high bits.
 *  4. Accept iff @c c_tilde == H(mu || pack(w'1)).
 *
 * @return 0 if the signature is valid, -1 otherwise.
 */
MPQ_INTERNAL int DSA_FN_VERIFY(const uint8_t sig[DSA_API_SIGNATURE_SIZE],
                  const uint8_t *msg, size_t msg_len,
                  const uint8_t *ctx_str, size_t ctx_len,
                  const uint8_t pk[DSA_API_PUBLIC_KEY_SIZE]) {
    if (ctx_len > 255) return -1;

    uint8_t rho[DSA_SEEDBYTES];
    mpq_dsa65_polyveck t1;
    mpq_dsa65_unpack_pk(rho, &t1, pk);

    uint8_t c_tilde[DSA_C_TILDE_BYTES];
    mpq_dsa65_polyvecl z;
    mpq_dsa65_polyveck h;
    if (mpq_dsa65_unpack_sig(c_tilde, &z, &h, sig) != 0) return -1;
    if (mpq_dsa65_polyvecl_chknorm(&z, DSA_GAMMA1 - DSA_BETA)) return -1;

    uint8_t tr[64];
    {
        mpq_keccak_ctx ks;
        mpq_shake256_init(&ks);
        mpq_keccak_public_unwiped(&ks);
        mpq_shake256_absorb(&ks, pk, DSA_API_PUBLIC_KEY_SIZE);
        mpq_shake256_finalize(&ks);
        mpq_shake256_squeeze(&ks, tr, sizeof(tr));
    }

    uint8_t mu[64];
    mpq_dsa_compute_mu(mu, tr, ctx_str, ctx_len, msg, msg_len);

    mpq_dsa_poly cp;
    mpq_dsa65_poly_challenge(&cp, c_tilde, 0);

    mpq_dsa65_polyvecl mat[DSA_K];
    mpq_dsa65_polyvec_matrix_expand(mat, rho);

    mpq_dsa65_polyvecl_ntt(&z);
    mpq_dsa65_polyveck w1;
    mpq_dsa_poly acc_t;
    mpq_dsa65_polyvec_matrix_pointwise_montgomery(&w1, mat, &z, &acc_t);

    mpq_dsa_poly_ntt(&cp);
    mpq_dsa65_polyveck_shiftl(&t1);
    mpq_dsa65_polyveck_ntt(&t1);
    mpq_dsa65_polyveck ct1;
    mpq_dsa65_polyveck_pointwise_poly_montgomery(&ct1, &cp, &t1);

    mpq_dsa65_polyveck_sub(&w1, &w1, &ct1);
    mpq_dsa65_polyveck_reduce(&w1);
    mpq_dsa65_polyveck_invntt_tomont(&w1);
    mpq_dsa65_polyveck_caddq(&w1);
    mpq_dsa65_polyveck_use_hint(&w1, &w1, &h);

    uint8_t w1_packed[DSA_K * DSA_POLYW1_PACKEDBYTES];
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa65_polyw1_pack(w1_packed + i * DSA_POLYW1_PACKEDBYTES, &w1.vec[i]);

    uint8_t c_tilde_check[DSA_C_TILDE_BYTES];
    {
        mpq_keccak_ctx ks;
        mpq_shake256_init(&ks);
        mpq_keccak_public_unwiped(&ks);
        mpq_shake256_absorb(&ks, mu, sizeof(mu));
        mpq_shake256_absorb(&ks, w1_packed, sizeof(w1_packed));
        mpq_shake256_finalize(&ks);
        mpq_shake256_squeeze(&ks, c_tilde_check, sizeof(c_tilde_check));
    }

    return mpq_ct_eq(c_tilde, c_tilde_check, sizeof(c_tilde)) ? 0 : -1;
}

#undef DSA_K
#undef DSA_L
#undef DSA_ETA
#undef DSA_TAU
#undef DSA_BETA
#undef DSA_GAMMA1
#undef DSA_GAMMA2
#undef DSA_OMEGA
#undef DSA_C_TILDE_BYTES
#undef DSA_POLYZ_PACKEDBYTES
#undef DSA_POLYW1_PACKEDBYTES
#undef DSA_POLYETA_PACKEDBYTES
#undef DSA_FN_KEYPAIR_DERAND
#undef DSA_FN_SIGN_DERAND
#undef DSA_FN_VERIFY
#undef DSA_API_PUBLIC_KEY_SIZE
#undef DSA_API_SECRET_KEY_SIZE
#undef DSA_API_SIGNATURE_SIZE
#undef DSA_POLYVECH_PACKEDBYTES
#undef DSA_PUBLICKEYBYTES
#undef DSA_SECRETKEYBYTES
#undef DSA_SIGNATUREBYTES

/*
 * src/mldsa/mldsa87.c — ML-DSA-87 (FIPS 204, k = 8, l = 7) instantiation.
 * Derived from LC commit 828b09597e099916baefd9f2d6be6a98e0281902.
 * Copyright (c) 2026 Ugur Toprakdeviren
 * SPDX-License-Identifier: MIT
 */

#define DSA_K                   8
#define DSA_L                   7
#define DSA_ETA                 2
#define DSA_TAU                 60
#define DSA_BETA                120
#define DSA_GAMMA1              (1 << 19)
#define DSA_GAMMA2              ((DSA_Q - 1) / 32)
#define DSA_OMEGA               75
#define DSA_C_TILDE_BYTES       64
#define DSA_POLYZ_PACKEDBYTES   640
#define DSA_POLYW1_PACKEDBYTES  128
#define DSA_POLYETA_PACKEDBYTES 96

#define DSA_FN_KEYPAIR_DERAND   mpq_dsa87_keypair_derand
#define DSA_FN_SIGN_DERAND      mpq_dsa87_sign_derand
#define DSA_FN_VERIFY           mpq_dsa87_verify
#define DSA_API_PUBLIC_KEY_SIZE 2592
#define DSA_API_SECRET_KEY_SIZE 4896
#define DSA_API_SIGNATURE_SIZE  4627

// ReSharper disable CppNonInlineFunctionDefinitionInHeaderFile

/*
 * This is a parameterized implementation template, not a public header.
 * Each including translation unit defines its own external API symbols.
 * External function definitions are intentional.
 *
 * Include once per translation unit after defining the parameter set
 * and public API aliases. ML-DSA-44, ML-DSA-65, and ML-DSA-87 are enabled.
 */

#define DSA_POLYVECH_PACKEDBYTES (DSA_OMEGA + DSA_K)

#define DSA_PUBLICKEYBYTES (DSA_SEEDBYTES + DSA_K * DSA_POLYT1_PACKEDBYTES)
#define DSA_SECRETKEYBYTES \
    (2 * DSA_SEEDBYTES + DSA_TRBYTES + \
     (DSA_L + DSA_K) * DSA_POLYETA_PACKEDBYTES + \
     DSA_K * DSA_POLYT0_PACKEDBYTES)
#define DSA_SIGNATUREBYTES \
    (DSA_C_TILDE_BYTES + DSA_L * DSA_POLYZ_PACKEDBYTES + DSA_POLYVECH_PACKEDBYTES)

/* Public API size invariants. */
_Static_assert(DSA_PUBLICKEYBYTES == DSA_API_PUBLIC_KEY_SIZE,
               "ML-DSA public key size mismatch");
_Static_assert(DSA_SECRETKEYBYTES == DSA_API_SECRET_KEY_SIZE,
               "ML-DSA secret key size mismatch");
_Static_assert(DSA_SIGNATUREBYTES == DSA_API_SIGNATURE_SIZE,
               "ML-DSA signature size mismatch");

/* Supported FIPS 204 parameter combinations (ML-DSA-44, ML-DSA-65, and ML-DSA-87). */
_Static_assert((DSA_K == 4 && DSA_L == 4 && DSA_ETA == 2 &&
                DSA_TAU == 39 && DSA_BETA == 78 &&
                DSA_GAMMA1 == (1 << 17) &&
                DSA_GAMMA2 == ((DSA_Q - 1) / 88) &&
                DSA_OMEGA == 80 && DSA_C_TILDE_BYTES == 32 &&
                DSA_POLYZ_PACKEDBYTES == 576 &&
                DSA_POLYW1_PACKEDBYTES == 192 &&
                DSA_POLYETA_PACKEDBYTES == 96) ||
               (DSA_K == 6 && DSA_L == 5 && DSA_ETA == 4 &&
                DSA_TAU == 49 && DSA_BETA == 196 &&
                DSA_GAMMA1 == (1 << 19) &&
                DSA_GAMMA2 == ((DSA_Q - 1) / 32) &&
                DSA_OMEGA == 55 && DSA_C_TILDE_BYTES == 48 &&
                DSA_POLYZ_PACKEDBYTES == 640 &&
                DSA_POLYW1_PACKEDBYTES == 128 &&
                DSA_POLYETA_PACKEDBYTES == 128) ||
               (DSA_K == 8 && DSA_L == 7 && DSA_ETA == 2 &&
                DSA_TAU == 60 && DSA_BETA == 120 &&
                DSA_GAMMA1 == (1 << 19) &&
                DSA_GAMMA2 == ((DSA_Q - 1) / 32) &&
                DSA_OMEGA == 75 && DSA_C_TILDE_BYTES == 64 &&
                DSA_POLYZ_PACKEDBYTES == 640 &&
                DSA_POLYW1_PACKEDBYTES == 128 &&
                DSA_POLYETA_PACKEDBYTES == 96),
               "Unsupported ML-DSA parameter combination");

/**
 * @brief k-vector of polynomials (used for s2, t, w, h, …).
 */
typedef struct { mpq_dsa_poly vec[DSA_K]; } mpq_dsa87_polyveck;

/**
 * @brief l-vector of polynomials (used for s1, y, z, …).
 */
typedef struct { mpq_dsa_poly vec[DSA_L]; } mpq_dsa87_polyvecl;

/* ========================================================================
 *  Parameter-dependent rounding helpers (Decompose, MakeHint, UseHint)
 * ====================================================================== */

/**
 * @brief Splits @p a around 2*gamma2 as a = a1 * 2*gamma2 + a0
 *        with |a0| <= gamma2.
 *
 * Used to compute @c HighBits(a) = a1 (placed in @p out's return) and
 * @c LowBits(a) = a0 (in @p *a0).
 */
#if DSA_GAMMA2 == ((DSA_Q - 1) / 88)
static int32_t mpq_dsa87_decompose(int32_t a, int32_t *a0) {
    int32_t a1 = (a + 127) >> 7;
    a1 = (a1 * 11275 + (1 << 23)) >> 24;
    uint32_t wrap_mask = 0u - ((uint32_t)(43 - a1) >> 31);
    a1 = (int32_t)((uint32_t)a1 & ~wrap_mask);
    int32_t r0 = a - a1 * 2 * DSA_GAMMA2;
    uint32_t diff = (uint32_t)((DSA_Q - 1) / 2 - r0);
    uint32_t mask = 0u - (diff >> 31);
    *a0 = (int32_t)((uint32_t)r0 - (mask & (uint32_t)DSA_Q));
    return a1;
}
#elif DSA_GAMMA2 == ((DSA_Q - 1) / 32)
static int32_t mpq_dsa87_decompose(int32_t a, int32_t *a0) {
    int32_t a1 = (a + 127) >> 7;
    a1 = (a1 * 1025 + (1 << 21)) >> 22;
    a1 &= 15;
    int32_t r0 = a - a1 * 2 * DSA_GAMMA2;
    uint32_t diff = (uint32_t)((DSA_Q - 1) / 2 - r0);
    uint32_t mask = 0u - (diff >> 31);
    *a0 = (int32_t)((uint32_t)r0 - (mask & (uint32_t)DSA_Q));
    return a1;
}
#else
#error "Unsupported DSA_GAMMA2"
#endif

/**
 * @brief MakeHint(a0, a1): returns 1 iff @p a1 would change after adding @p a0.
 *
 * Branchless across all int32_t inputs (64-bit widened comparisons avoid
 * signed overflow even when rejected candidate stages run uniformly; B08).
 */
static unsigned int mpq_dsa87_make_hint(int32_t a0, int32_t a1) {
    uint32_t gt = (uint32_t)((uint64_t)((int64_t)DSA_GAMMA2 - (int64_t)a0) >> 63);
    uint32_t lt = (uint32_t)((uint64_t)((int64_t)a0 + (int64_t)DSA_GAMMA2) >> 63);
    uint32_t diff = (uint32_t)a0 + (uint32_t)DSA_GAMMA2;
    uint32_t eq = ((diff | (0u - diff)) >> 31) ^ 1u;
    uint32_t ua1 = (uint32_t)a1;
    uint32_t nz = (ua1 | (0u - ua1)) >> 31;
    return (unsigned int)(gt | lt | (eq & nz));
}

/**
 * @brief UseHint(a, hint): adjusts @c HighBits(a) using a single hint bit.
 */
#if DSA_GAMMA2 == ((DSA_Q - 1) / 88)
static int32_t mpq_dsa87_use_hint(int32_t a, unsigned int hint) {
    int32_t a0;
    int32_t a1 = mpq_dsa87_decompose(a, &a0);
    if (hint == 0) return a1;
    if (a0 > 0) return (a1 == 43) ? 0 : a1 + 1;
    return (a1 == 0) ? 43 : a1 - 1;
}
#elif DSA_GAMMA2 == ((DSA_Q - 1) / 32)
static int32_t mpq_dsa87_use_hint(int32_t a, unsigned int hint) {
    int32_t a0;
    int32_t a1 = mpq_dsa87_decompose(a, &a0);
    if (hint == 0) return a1;
    if (a0 > 0) return (a1 == 15) ? 0 : a1 + 1;
    return (a1 == 0) ? 15 : a1 - 1;
}
#else
#error "Unsupported DSA_GAMMA2"
#endif

static void mpq_dsa87_poly_decompose(mpq_dsa_poly *a1, mpq_dsa_poly *a0, const mpq_dsa_poly *a) {
    for (unsigned i = 0; i < DSA_N; i++) {
        a1->coeffs[i] = mpq_dsa87_decompose(a->coeffs[i], &a0->coeffs[i]);
    }
}

static unsigned mpq_dsa87_poly_make_hint(mpq_dsa_poly *h, const mpq_dsa_poly *a0, const mpq_dsa_poly *a1) {
    unsigned s = 0;
    for (unsigned i = 0; i < DSA_N; i++) {
        h->coeffs[i] = (int32_t)mpq_dsa87_make_hint(a0->coeffs[i], a1->coeffs[i]);
        s += (unsigned)h->coeffs[i];
    }
    return s;
}

static void mpq_dsa87_poly_use_hint(mpq_dsa_poly *b, const mpq_dsa_poly *a, const mpq_dsa_poly *h) {
    for (unsigned i = 0; i < DSA_N; i++) {
        b->coeffs[i] = mpq_dsa87_use_hint(a->coeffs[i], (unsigned)h->coeffs[i]);
    }
}

/* ========================================================================
 *  Polyvec helpers (mpq_dsa_poly arithmetic lifted to k- or l-vectors)
 * ====================================================================== */

static void mpq_dsa87_polyvecl_uniform_eta(mpq_dsa87_polyvecl *v, const uint8_t seed[64], uint16_t nonce);
static void mpq_dsa87_polyveck_uniform_eta(mpq_dsa87_polyveck *v, const uint8_t seed[64], uint16_t nonce);

static void mpq_dsa87_polyvecl_ntt(mpq_dsa87_polyvecl *v) { for (unsigned i = 0; i < DSA_L; i++) mpq_dsa_poly_ntt(&v->vec[i]); }
static void mpq_dsa87_polyveck_ntt(mpq_dsa87_polyveck *v) { for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_ntt(&v->vec[i]); }
static void mpq_dsa87_polyvecl_invntt_tomont(mpq_dsa87_polyvecl *v) { for (unsigned i = 0; i < DSA_L; i++) mpq_dsa_poly_invntt_tomont(&v->vec[i]); }
static void mpq_dsa87_polyveck_invntt_tomont(mpq_dsa87_polyveck *v) { for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_invntt_tomont(&v->vec[i]); }

static void mpq_dsa87_polyvecl_pointwise_poly_montgomery(mpq_dsa87_polyvecl *r, const mpq_dsa_poly *a, const mpq_dsa87_polyvecl *v) {
    for (unsigned i = 0; i < DSA_L; i++) mpq_dsa_poly_pointwise_montgomery(&r->vec[i], a, &v->vec[i]);
}
static void mpq_dsa87_polyveck_pointwise_poly_montgomery(mpq_dsa87_polyveck *r, const mpq_dsa_poly *a, const mpq_dsa87_polyveck *v) {
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_pointwise_montgomery(&r->vec[i], a, &v->vec[i]);
}

static void mpq_dsa87_polyvecl_pointwise_acc_montgomery(mpq_dsa_poly *w, const mpq_dsa87_polyvecl *u, const mpq_dsa87_polyvecl *v,
                                              mpq_dsa_poly *acc_t) {
    mpq_dsa_poly_pointwise_montgomery(w, &u->vec[0], &v->vec[0]);
    for (unsigned i = 1; i < DSA_L; i++) {
        mpq_dsa_poly_pointwise_montgomery(acc_t, &u->vec[i], &v->vec[i]);
        mpq_dsa_poly_add(w, w, acc_t);
    }
}

static void mpq_dsa87_polyvecl_add(mpq_dsa87_polyvecl *r, const mpq_dsa87_polyvecl *a, const mpq_dsa87_polyvecl *b) {
    for (unsigned i = 0; i < DSA_L; i++) mpq_dsa_poly_add(&r->vec[i], &a->vec[i], &b->vec[i]);
}
static void mpq_dsa87_polyveck_add(mpq_dsa87_polyveck *r, const mpq_dsa87_polyveck *a, const mpq_dsa87_polyveck *b) {
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_add(&r->vec[i], &a->vec[i], &b->vec[i]);
}
static void mpq_dsa87_polyveck_sub(mpq_dsa87_polyveck *r, const mpq_dsa87_polyveck *a, const mpq_dsa87_polyveck *b) {
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_sub(&r->vec[i], &a->vec[i], &b->vec[i]);
}
static void mpq_dsa87_polyveck_shiftl(mpq_dsa87_polyveck *v) { for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_shiftl(&v->vec[i]); }
static void mpq_dsa87_polyvecl_reduce(mpq_dsa87_polyvecl *v) { for (unsigned i = 0; i < DSA_L; i++) mpq_dsa_poly_reduce(&v->vec[i]); }
static void mpq_dsa87_polyveck_reduce(mpq_dsa87_polyveck *v) { for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_reduce(&v->vec[i]); }
static void mpq_dsa87_polyveck_caddq(mpq_dsa87_polyveck *v) { for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_caddq(&v->vec[i]); }

static int mpq_dsa87_polyvecl_chknorm(const mpq_dsa87_polyvecl *v, int32_t bound) {
    uint32_t bad = 0;
    for (unsigned i = 0; i < DSA_L; i++) {
        bad |= (uint32_t)mpq_dsa_poly_chknorm(&v->vec[i], bound);
    }
    return (int)mpq_ct_barrier_u32(bad);
}
static int mpq_dsa87_polyveck_chknorm(const mpq_dsa87_polyveck *v, int32_t bound) {
    uint32_t bad = 0;
    for (unsigned i = 0; i < DSA_K; i++) {
        bad |= (uint32_t)mpq_dsa_poly_chknorm(&v->vec[i], bound);
    }
    return (int)mpq_ct_barrier_u32(bad);
}

static void mpq_dsa87_polyveck_power2round(mpq_dsa87_polyveck *v1, mpq_dsa87_polyveck *v0, const mpq_dsa87_polyveck *v) {
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa_poly_power2round(&v1->vec[i], &v0->vec[i], &v->vec[i]);
}
static void mpq_dsa87_polyveck_decompose(mpq_dsa87_polyveck *v1, mpq_dsa87_polyveck *v0, const mpq_dsa87_polyveck *v) {
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa87_poly_decompose(&v1->vec[i], &v0->vec[i], &v->vec[i]);
}

static unsigned mpq_dsa87_polyveck_make_hint(mpq_dsa87_polyveck *h, const mpq_dsa87_polyveck *v0, const mpq_dsa87_polyveck *v1) {
    unsigned s = 0;
    for (unsigned i = 0; i < DSA_K; i++) s += mpq_dsa87_poly_make_hint(&h->vec[i], &v0->vec[i], &v1->vec[i]);
    return s;
}
static void mpq_dsa87_polyveck_use_hint(mpq_dsa87_polyveck *w, const mpq_dsa87_polyveck *u, const mpq_dsa87_polyveck *h) {
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa87_poly_use_hint(&w->vec[i], &u->vec[i], &h->vec[i]);
}

/* ========================================================================
 *  Parameter-dependent sampling routines (eta, gamma1, challenge)
 * ====================================================================== */

/**
 * @brief Rejection-samples coefficients in [-eta, eta] from a SHAKE stream.
 */
#if DSA_ETA == 2
static unsigned mpq_dsa87_rej_eta(int32_t *a, unsigned len, const uint8_t *buf, unsigned buflen) {
    unsigned ctr = 0, pos = 0;
    while (ctr < len && pos < buflen) {
        uint32_t t0 = buf[pos] & 0x0f;
        uint32_t t1 = buf[pos] >> 4;
        pos++;
        if (t0 < 15) {
            t0 -= ((205u * t0) >> 10) * 5u;
            a[ctr++] = (int32_t)(2 - (int32_t)t0);
        }
        if (ctr < len && t1 < 15) {
            t1 -= ((205u * t1) >> 10) * 5u;
            a[ctr++] = (int32_t)(2 - (int32_t)t1);
        }
    }
    return ctr;
}
#elif DSA_ETA == 4
static unsigned mpq_dsa87_rej_eta(int32_t *a, unsigned len, const uint8_t *buf, unsigned buflen) {
    unsigned ctr = 0, pos = 0;
    while (ctr < len && pos < buflen) {
        uint32_t t0 = buf[pos] & 0x0f;
        uint32_t t1 = buf[pos] >> 4;
        pos++;
        if (t0 < 9) a[ctr++] = (int32_t)(4 - t0);
        if (ctr < len && t1 < 9) a[ctr++] = (int32_t)(4 - t1);
    }
    return ctr;
}
#else
#error "Unsupported DSA_ETA"
#endif

/**
 * @brief Samples a polynomial with coefficients uniform in [-eta, eta].
 */
static void mpq_dsa87_poly_uniform_eta(mpq_dsa_poly *a, const uint8_t seed[64], uint16_t nonce) {
    uint8_t input[64 + 2];
    memcpy(input, seed, 64);
    input[64] = (uint8_t)nonce;
    input[65] = (uint8_t)(nonce >> 8);

    mpq_keccak_ctx ctx;
    mpq_shake256_init(&ctx);
    mpq_shake256_absorb(&ctx, input, sizeof(input));
    mpq_shake256_finalize(&ctx);

    uint8_t buf[136];
    unsigned ctr = 0;
    while (ctr < DSA_N) {
        mpq_shake256_squeeze(&ctx, buf, sizeof(buf));
        unsigned got = mpq_dsa87_rej_eta(a->coeffs + ctr, DSA_N - ctr, buf, sizeof(buf));
        ctr += got;
    }
    minipq_zeroize(input, sizeof input);
    minipq_zeroize(&ctx, sizeof ctx);
    minipq_zeroize(buf, sizeof buf);
}

static void mpq_dsa87_polyvecl_uniform_eta(mpq_dsa87_polyvecl *v, const uint8_t seed[64], uint16_t nonce) {
    for (unsigned i = 0; i < DSA_L; i++) mpq_dsa87_poly_uniform_eta(&v->vec[i], seed, nonce++);
}
static void mpq_dsa87_polyveck_uniform_eta(mpq_dsa87_polyveck *v, const uint8_t seed[64], uint16_t nonce) {
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa87_poly_uniform_eta(&v->vec[i], seed, nonce++);
}

/**
 * @brief Samples a polynomial with coefficients uniform in (-gamma1, gamma1].
 */
#if DSA_GAMMA1 == (1 << 17)
static void mpq_dsa87_poly_uniform_gamma1(mpq_dsa_poly *a, const uint8_t seed[64], uint16_t nonce) {
    uint8_t input[64 + 2];
    memcpy(input, seed, 64);
    input[64] = (uint8_t)nonce;
    input[65] = (uint8_t)(nonce >> 8);

    mpq_keccak_ctx ctx;
    mpq_shake256_init(&ctx);
    mpq_shake256_absorb(&ctx, input, sizeof(input));
    mpq_shake256_finalize(&ctx);

    uint8_t buf[DSA_POLYZ_PACKEDBYTES];  /* 64 groups of 4 x 18-bit = 576 bytes */
    mpq_shake256_squeeze(&ctx, buf, sizeof(buf));

    for (unsigned i = 0; i < DSA_N / 4; i++) {
        uint32_t v0 = (uint32_t)buf[9*i + 0]
                    | ((uint32_t)buf[9*i + 1] << 8)
                    | ((uint32_t)buf[9*i + 2] << 16);
        uint32_t v1 = ((uint32_t)buf[9*i + 2] >> 2)
                    | ((uint32_t)buf[9*i + 3] << 6)
                    | ((uint32_t)buf[9*i + 4] << 14);
        uint32_t v2 = ((uint32_t)buf[9*i + 4] >> 4)
                    | ((uint32_t)buf[9*i + 5] << 4)
                    | ((uint32_t)buf[9*i + 6] << 12);
        uint32_t v3 = ((uint32_t)buf[9*i + 6] >> 6)
                    | ((uint32_t)buf[9*i + 7] << 2)
                    | ((uint32_t)buf[9*i + 8] << 10);
        v0 &= 0x3ffffu;
        v1 &= 0x3ffffu;
        v2 &= 0x3ffffu;
        v3 &= 0x3ffffu;
        a->coeffs[4*i + 0] = (int32_t)(DSA_GAMMA1 - (int32_t)v0);
        a->coeffs[4*i + 1] = (int32_t)(DSA_GAMMA1 - (int32_t)v1);
        a->coeffs[4*i + 2] = (int32_t)(DSA_GAMMA1 - (int32_t)v2);
        a->coeffs[4*i + 3] = (int32_t)(DSA_GAMMA1 - (int32_t)v3);
    }
    minipq_zeroize(input, sizeof input);
    minipq_zeroize(&ctx, sizeof ctx);
    minipq_zeroize(buf, sizeof buf);
}
#elif DSA_GAMMA1 == (1 << 19)
static void mpq_dsa87_poly_uniform_gamma1(mpq_dsa_poly *a, const uint8_t seed[64], uint16_t nonce) {
    uint8_t input[64 + 2];
    memcpy(input, seed, 64);
    input[64] = (uint8_t)nonce;
    input[65] = (uint8_t)(nonce >> 8);

    mpq_keccak_ctx ctx;
    mpq_shake256_init(&ctx);
    mpq_shake256_absorb(&ctx, input, sizeof(input));
    mpq_shake256_finalize(&ctx);

    uint8_t buf[DSA_N / 2 * 5];  /* 128 pairs of 20-bit values = 5 bytes per pair = 640 bytes */
    mpq_shake256_squeeze(&ctx, buf, sizeof(buf));

    for (unsigned i = 0; i < DSA_N / 2; i++) {
        uint32_t v0 = (uint32_t)buf[5*i + 0]
                    | ((uint32_t)buf[5*i + 1] << 8)
                    | ((uint32_t)buf[5*i + 2] << 16);
        uint32_t v1 = (uint32_t)(buf[5*i + 2] >> 4)
                    | ((uint32_t)buf[5*i + 3] << 4)
                    | ((uint32_t)buf[5*i + 4] << 12);
        v0 &= 0xfffff;
        v1 &= 0xfffff;
        a->coeffs[2*i + 0] = (int32_t)(DSA_GAMMA1 - v0);
        a->coeffs[2*i + 1] = (int32_t)(DSA_GAMMA1 - v1);
    }
    minipq_zeroize(input, sizeof input);
    minipq_zeroize(&ctx, sizeof ctx);
    minipq_zeroize(buf, sizeof buf);
}
#else
#error "Unsupported DSA_GAMMA1"
#endif

static void mpq_dsa87_polyvecl_uniform_gamma1(mpq_dsa87_polyvecl *v, const uint8_t seed[64], uint16_t base_nonce) {
    for (unsigned i = 0; i < DSA_L; i++) {
        mpq_dsa87_poly_uniform_gamma1(&v->vec[i], seed, (uint16_t)(base_nonce * DSA_L + i));
    }
}

/**
 * @brief Samples the challenge polynomial @c c — a sparse {-1, 0, +1} vector.
 *
 * Exactly @c tau coefficients are non-zero (each ±1) and their
 * positions are determined by SHAKE-256 output of the commitment hash
 * @c c_tilde. Implements FIPS 204 SampleInBall.
 */
typedef struct {
    mpq_keccak_ctx ctx;
    uint8_t buf[136];
} mpq_dsa87_mldsa_challenge_ws;

static void mpq_dsa87_poly_challenge_with_ws(mpq_dsa_poly *c, const uint8_t seed[DSA_C_TILDE_BYTES],
                                   int wipe, mpq_dsa87_mldsa_challenge_ws *ws) {
    mpq_shake256_init(&ws->ctx);
    if (!wipe) mpq_keccak_public_unwiped(&ws->ctx);
    mpq_shake256_absorb(&ws->ctx, seed, DSA_C_TILDE_BYTES);
    mpq_shake256_finalize(&ws->ctx);

    mpq_shake256_squeeze(&ws->ctx, ws->buf, sizeof(ws->buf));

    uint64_t signs = 0;
    for (unsigned i = 0; i < 8; i++) signs |= (uint64_t)ws->buf[i] << (8 * i);
    unsigned pos = 8;

    for (unsigned i = 0; i < DSA_N; i++) c->coeffs[i] = 0;
    for (unsigned i = DSA_N - DSA_TAU; i < DSA_N; i++) {
        unsigned b;
        do {
            if (pos >= sizeof(ws->buf)) {
                mpq_shake256_squeeze(&ws->ctx, ws->buf, sizeof(ws->buf));
                pos = 0;
            }
            b = ws->buf[pos++];
        } while (b > i);

        c->coeffs[i]   = c->coeffs[b];
        c->coeffs[b]   = (int32_t)(1 - 2 * (signs & 1));
        signs >>= 1;
    }
    if (wipe) {
        minipq_zeroize(ws, sizeof(*ws));
    }
}

static void mpq_dsa87_poly_challenge(mpq_dsa_poly *c, const uint8_t seed[DSA_C_TILDE_BYTES], int wipe) {
    mpq_dsa87_mldsa_challenge_ws ws;
    mpq_dsa87_poly_challenge_with_ws(c, seed, wipe, &ws);
}

/* ========================================================================
 *  Parameter-dependent bitpacking helpers (eta, z, w1)
 * ====================================================================== */

#if DSA_ETA == 2
static void mpq_dsa87_polyeta_pack(uint8_t r[DSA_POLYETA_PACKEDBYTES], const mpq_dsa_poly *a) {
    uint8_t t[8];
    /* eta = 2: 3 bits per coefficient, 8 coeffs per 3 bytes = 96 bytes. */
    for (unsigned i = 0; i < DSA_N / 8; i++) {
        for (unsigned j = 0; j < 8; j++) {
            t[j] = (uint8_t)(DSA_ETA - a->coeffs[8*i + j]);
        }
        r[3*i + 0] = (uint8_t)((t[0] >> 0) | (t[1] << 3) | (t[2] << 6));
        r[3*i + 1] = (uint8_t)((t[2] >> 2) | (t[3] << 1) | (t[4] << 4) | (t[5] << 7));
        r[3*i + 2] = (uint8_t)((t[5] >> 1) | (t[6] << 2) | (t[7] << 5));
    }
    minipq_zeroize(t, sizeof t);
}

static void mpq_dsa87_polyeta_unpack(mpq_dsa_poly *r, const uint8_t a[DSA_POLYETA_PACKEDBYTES]) {
    for (unsigned i = 0; i < DSA_N / 8; i++) {
        r->coeffs[8*i + 0] = (int32_t)((a[3*i + 0] >> 0) & 7);
        r->coeffs[8*i + 1] = (int32_t)((a[3*i + 0] >> 3) & 7);
        r->coeffs[8*i + 2] = (int32_t)(((a[3*i + 0] >> 6) | (a[3*i + 1] << 2)) & 7);
        r->coeffs[8*i + 3] = (int32_t)((a[3*i + 1] >> 1) & 7);
        r->coeffs[8*i + 4] = (int32_t)((a[3*i + 1] >> 4) & 7);
        r->coeffs[8*i + 5] = (int32_t)(((a[3*i + 1] >> 7) | (a[3*i + 2] << 1)) & 7);
        r->coeffs[8*i + 6] = (int32_t)((a[3*i + 2] >> 2) & 7);
        r->coeffs[8*i + 7] = (int32_t)((a[3*i + 2] >> 5) & 7);
        for (unsigned j = 0; j < 8; j++) {
            r->coeffs[8*i + j] = DSA_ETA - r->coeffs[8*i + j];
        }
    }
}
#elif DSA_ETA == 4
static void mpq_dsa87_polyeta_pack(uint8_t r[DSA_POLYETA_PACKEDBYTES], const mpq_dsa_poly *a) {
    uint8_t t[2];
    /* eta = 4: 4 bits per coefficient, 2 coeffs per byte = 128 bytes. */
    for (unsigned i = 0; i < DSA_N / 2; i++) {
        t[0] = (uint8_t)(DSA_ETA - a->coeffs[2*i + 0]);
        t[1] = (uint8_t)(DSA_ETA - a->coeffs[2*i + 1]);
        r[i] = (uint8_t)(t[0] | (t[1] << 4));
    }
    minipq_zeroize(t, sizeof t);
}

static void mpq_dsa87_polyeta_unpack(mpq_dsa_poly *r, const uint8_t a[DSA_POLYETA_PACKEDBYTES]) {
    for (unsigned i = 0; i < DSA_N / 2; i++) {
        r->coeffs[2*i + 0] = (int32_t)(a[i] & 0x0f);
        r->coeffs[2*i + 1] = (int32_t)(a[i] >> 4);
        r->coeffs[2*i + 0] = DSA_ETA - r->coeffs[2*i + 0];
        r->coeffs[2*i + 1] = DSA_ETA - r->coeffs[2*i + 1];
    }
}
#else
#error "Unsupported DSA_ETA"
#endif

#if DSA_GAMMA1 == (1 << 17)
static void mpq_dsa87_polyz_pack(uint8_t r[DSA_POLYZ_PACKEDBYTES], const mpq_dsa_poly *a) {
    uint32_t t[4];
    for (unsigned i = 0; i < DSA_N / 4; i++) {
        for (unsigned j = 0; j < 4; j++) t[j] = (uint32_t)(DSA_GAMMA1 - a->coeffs[4*i + j]);
        r[9*i + 0] = (uint8_t)(t[0]);
        r[9*i + 1] = (uint8_t)(t[0] >> 8);
        r[9*i + 2] = (uint8_t)((t[0] >> 16) | (t[1] << 2));
        r[9*i + 3] = (uint8_t)(t[1] >> 6);
        r[9*i + 4] = (uint8_t)((t[1] >> 14) | (t[2] << 4));
        r[9*i + 5] = (uint8_t)(t[2] >> 4);
        r[9*i + 6] = (uint8_t)((t[2] >> 12) | (t[3] << 6));
        r[9*i + 7] = (uint8_t)(t[3] >> 2);
        r[9*i + 8] = (uint8_t)(t[3] >> 10);
    }
    minipq_zeroize(t, sizeof t);
}

static void mpq_dsa87_polyz_unpack(mpq_dsa_poly *r, const uint8_t *a) {
    for (unsigned i = 0; i < DSA_N / 4; i++) {
        uint32_t v0 = (uint32_t)a[9*i + 0]
                    | ((uint32_t)a[9*i + 1] << 8)
                    | ((uint32_t)a[9*i + 2] << 16);
        uint32_t v1 = ((uint32_t)a[9*i + 2] >> 2)
                    | ((uint32_t)a[9*i + 3] << 6)
                    | ((uint32_t)a[9*i + 4] << 14);
        uint32_t v2 = ((uint32_t)a[9*i + 4] >> 4)
                    | ((uint32_t)a[9*i + 5] << 4)
                    | ((uint32_t)a[9*i + 6] << 12);
        uint32_t v3 = ((uint32_t)a[9*i + 6] >> 6)
                    | ((uint32_t)a[9*i + 7] << 2)
                    | ((uint32_t)a[9*i + 8] << 10);
        r->coeffs[4*i + 0] = (int32_t)(DSA_GAMMA1 - (int32_t)(v0 & 0x3ffffu));
        r->coeffs[4*i + 1] = (int32_t)(DSA_GAMMA1 - (int32_t)(v1 & 0x3ffffu));
        r->coeffs[4*i + 2] = (int32_t)(DSA_GAMMA1 - (int32_t)(v2 & 0x3ffffu));
        r->coeffs[4*i + 3] = (int32_t)(DSA_GAMMA1 - (int32_t)(v3 & 0x3ffffu));
    }
}
#elif DSA_GAMMA1 == (1 << 19)
static void mpq_dsa87_polyz_pack(uint8_t r[DSA_POLYZ_PACKEDBYTES], const mpq_dsa_poly *a) {
    uint32_t t[4];
    for (unsigned i = 0; i < DSA_N / 4; i++) {
        for (unsigned j = 0; j < 4; j++) t[j] = (uint32_t)(DSA_GAMMA1 - a->coeffs[4*i + j]);
        r[10*i + 0] = (uint8_t)(t[0]);
        r[10*i + 1] = (uint8_t)(t[0] >> 8);
        r[10*i + 2] = (uint8_t)(t[0] >> 16);
        r[10*i + 2] |= (uint8_t)(t[1] << 4);
        r[10*i + 3] = (uint8_t)(t[1] >> 4);
        r[10*i + 4] = (uint8_t)(t[1] >> 12);
        r[10*i + 5] = (uint8_t)(t[2]);
        r[10*i + 6] = (uint8_t)(t[2] >> 8);
        r[10*i + 7] = (uint8_t)(t[2] >> 16);
        r[10*i + 7] |= (uint8_t)(t[3] << 4);
        r[10*i + 8] = (uint8_t)(t[3] >> 4);
        r[10*i + 9] = (uint8_t)(t[3] >> 12);
    }
}

static void mpq_dsa87_polyz_unpack(mpq_dsa_poly *r, const uint8_t *a) {
    for (unsigned i = 0; i < DSA_N / 4; i++) {
        r->coeffs[4*i + 0]  = (int32_t)a[10*i + 0];
        r->coeffs[4*i + 0] |= (int32_t)a[10*i + 1] << 8;
        r->coeffs[4*i + 0] |= (int32_t)a[10*i + 2] << 16;
        r->coeffs[4*i + 0] &= 0xFFFFF;

        r->coeffs[4*i + 1]  = (int32_t)a[10*i + 2] >> 4;
        r->coeffs[4*i + 1] |= (int32_t)a[10*i + 3] << 4;
        r->coeffs[4*i + 1] |= (int32_t)a[10*i + 4] << 12;
        r->coeffs[4*i + 1] &= 0xFFFFF;

        r->coeffs[4*i + 2]  = (int32_t)a[10*i + 5];
        r->coeffs[4*i + 2] |= (int32_t)a[10*i + 6] << 8;
        r->coeffs[4*i + 2] |= (int32_t)a[10*i + 7] << 16;
        r->coeffs[4*i + 2] &= 0xFFFFF;

        r->coeffs[4*i + 3]  = (int32_t)a[10*i + 7] >> 4;
        r->coeffs[4*i + 3] |= (int32_t)a[10*i + 8] << 4;
        r->coeffs[4*i + 3] |= (int32_t)a[10*i + 9] << 12;
        r->coeffs[4*i + 3] &= 0xFFFFF;

        for (unsigned j = 0; j < 4; j++) r->coeffs[4*i + j] = DSA_GAMMA1 - r->coeffs[4*i + j];
    }
}
#else
#error "Unsupported DSA_GAMMA1"
#endif

#if DSA_GAMMA2 == ((DSA_Q - 1) / 88)
static void mpq_dsa87_polyw1_pack(uint8_t r[DSA_POLYW1_PACKEDBYTES], const mpq_dsa_poly *a) {
    for (unsigned i = 0; i < DSA_N / 4; i++) {
        r[3*i + 0] = (uint8_t)(a->coeffs[4*i + 0] | (a->coeffs[4*i + 1] << 6));
        r[3*i + 1] = (uint8_t)((a->coeffs[4*i + 1] >> 2) | (a->coeffs[4*i + 2] << 4));
        r[3*i + 2] = (uint8_t)((a->coeffs[4*i + 2] >> 4) | (a->coeffs[4*i + 3] << 2));
    }
}
#elif DSA_GAMMA2 == ((DSA_Q - 1) / 32)
static void mpq_dsa87_polyw1_pack(uint8_t r[DSA_POLYW1_PACKEDBYTES], const mpq_dsa_poly *a) {
    for (unsigned i = 0; i < DSA_N / 2; i++) {
        r[i] = (uint8_t)(a->coeffs[2*i + 0] | (a->coeffs[2*i + 1] << 4));
    }
}
#else
#error "Unsupported DSA_GAMMA2"
#endif

/* ========================================================================
 *  Top-level pack/unpack of pk, sk and the signature
 * ====================================================================== */

/**
 * @brief Packs the public key as @c rho || pack(t1).
 */
static void mpq_dsa87_pack_pk(uint8_t pk[DSA_API_PUBLIC_KEY_SIZE], const uint8_t rho[DSA_SEEDBYTES], const mpq_dsa87_polyveck *t1) {
    memcpy(pk, rho, DSA_SEEDBYTES);
    for (unsigned i = 0; i < DSA_K; i++) {
        mpq_dsa_polyt1_pack(pk + DSA_SEEDBYTES + i * DSA_POLYT1_PACKEDBYTES, &t1->vec[i]);
    }
}

static void mpq_dsa87_unpack_pk(uint8_t rho[DSA_SEEDBYTES], mpq_dsa87_polyveck *t1, const uint8_t pk[DSA_API_PUBLIC_KEY_SIZE]) {
    memcpy(rho, pk, DSA_SEEDBYTES);
    for (unsigned i = 0; i < DSA_K; i++) {
        mpq_dsa_polyt1_unpack(&t1->vec[i], pk + DSA_SEEDBYTES + i * DSA_POLYT1_PACKEDBYTES);
    }
}

/**
 * @brief Packs the secret key as @c rho || K || tr || pack(s1) || pack(s2) || pack(t0).
 *
 *  - @c K  is the per-key pseudorandom seed used in deterministic signing
 *  - @c tr = SHAKE-256(pk) is precomputed to bind the public key to mu
 */
static void mpq_dsa87_pack_sk(uint8_t sk[DSA_API_SECRET_KEY_SIZE],
                    const uint8_t rho[DSA_SEEDBYTES],
                    const uint8_t key[DSA_SEEDBYTES],
                    const uint8_t tr[DSA_TRBYTES],
                    const mpq_dsa87_polyvecl *s1, const mpq_dsa87_polyveck *s2, const mpq_dsa87_polyveck *t0) {
    uint8_t *p = sk;
    memcpy(p, rho, DSA_SEEDBYTES); p += DSA_SEEDBYTES;
    memcpy(p, key, DSA_SEEDBYTES); p += DSA_SEEDBYTES;
    memcpy(p, tr,  DSA_TRBYTES);   p += DSA_TRBYTES;
    for (unsigned i = 0; i < DSA_L; i++) { mpq_dsa87_polyeta_pack(p, &s1->vec[i]); p += DSA_POLYETA_PACKEDBYTES; }
    for (unsigned i = 0; i < DSA_K; i++) { mpq_dsa87_polyeta_pack(p, &s2->vec[i]); p += DSA_POLYETA_PACKEDBYTES; }
    for (unsigned i = 0; i < DSA_K; i++) { mpq_dsa_polyt0_pack(p, &t0->vec[i]);  p += DSA_POLYT0_PACKEDBYTES; }
}

static void mpq_dsa87_unpack_sk(uint8_t rho[DSA_SEEDBYTES],
                      uint8_t key[DSA_SEEDBYTES],
                      uint8_t tr[DSA_TRBYTES],
                      mpq_dsa87_polyvecl *s1, mpq_dsa87_polyveck *s2, mpq_dsa87_polyveck *t0,
                      const uint8_t sk[DSA_API_SECRET_KEY_SIZE]) {
    const uint8_t *p = sk;
    memcpy(rho, p, DSA_SEEDBYTES); p += DSA_SEEDBYTES;
    memcpy(key, p, DSA_SEEDBYTES); p += DSA_SEEDBYTES;
    memcpy(tr,  p, DSA_TRBYTES);   p += DSA_TRBYTES;
    for (unsigned i = 0; i < DSA_L; i++) { mpq_dsa87_polyeta_unpack(&s1->vec[i], p); p += DSA_POLYETA_PACKEDBYTES; }
    for (unsigned i = 0; i < DSA_K; i++) { mpq_dsa87_polyeta_unpack(&s2->vec[i], p); p += DSA_POLYETA_PACKEDBYTES; }
    for (unsigned i = 0; i < DSA_K; i++) { mpq_dsa_polyt0_unpack(&t0->vec[i], p);  p += DSA_POLYT0_PACKEDBYTES; }
}

/**
 * @brief Packs the signature as @c c_tilde || pack(z) || encode(h).
 *
 * The hint @c h is encoded as a list of (up to @c omega) "1-positions"
 * concatenated across the k polys, with running offsets stored in the
 * trailing @c k bytes — this is the run-length encoding from FIPS 204.
 */
static void mpq_dsa87_pack_sig(uint8_t sig[DSA_API_SIGNATURE_SIZE],
                     const uint8_t c[DSA_C_TILDE_BYTES],
                     const mpq_dsa87_polyvecl *z, const mpq_dsa87_polyveck *h) {
    memcpy(sig, c, DSA_C_TILDE_BYTES);
    sig += DSA_C_TILDE_BYTES;
    for (unsigned i = 0; i < DSA_L; i++) { mpq_dsa87_polyz_pack(sig, &z->vec[i]); sig += DSA_POLYZ_PACKEDBYTES; }

    /* Encode hint */
    memset(sig, 0, DSA_OMEGA + DSA_K);
    unsigned k = 0;
    for (unsigned i = 0; i < DSA_K; i++) {
        for (unsigned j = 0; j < DSA_N; j++) {
            if (h->vec[i].coeffs[j] != 0) {
                sig[k++] = (uint8_t)j;
            }
        }
        sig[DSA_OMEGA + i] = (uint8_t)k;
    }
}

/**
 * @brief Inverse of @c mpq_dsa87_pack_sig. Returns -1 on malformed hint encoding.
 *
 * The hint encoding has narrow validity: positions must be sorted
 * within each mpq_dsa_poly and the offsets monotonic, otherwise we reject up
 * front before attempting any expensive arithmetic.
 */
static int mpq_dsa87_unpack_sig(uint8_t c[DSA_C_TILDE_BYTES],
                      mpq_dsa87_polyvecl *z, mpq_dsa87_polyveck *h,
                      const uint8_t sig[DSA_API_SIGNATURE_SIZE]) {
    memcpy(c, sig, DSA_C_TILDE_BYTES);
    sig += DSA_C_TILDE_BYTES;
    for (unsigned i = 0; i < DSA_L; i++) { mpq_dsa87_polyz_unpack(&z->vec[i], sig); sig += DSA_POLYZ_PACKEDBYTES; }

    /* Decode hint */
    unsigned k = 0;
    for (unsigned i = 0; i < DSA_K; i++) {
        for (unsigned j = 0; j < DSA_N; j++) h->vec[i].coeffs[j] = 0;
        if (sig[DSA_OMEGA + i] < k || sig[DSA_OMEGA + i] > DSA_OMEGA) return -1;
        for (unsigned j = k; j < sig[DSA_OMEGA + i]; j++) {
            if (j > k && sig[j] <= sig[j - 1]) return -1;
            h->vec[i].coeffs[sig[j]] = 1;
        }
        k = sig[DSA_OMEGA + i];
    }
    for (unsigned j = k; j < DSA_OMEGA; j++) {
        if (sig[j] != 0) return -1;
    }
    return 0;
}

/* ========================================================================
 *  Matrix expansion
 * ====================================================================== */

/**
 * @brief Expands the public seed @p rho into the k×l matrix A in NTT form.
 */
static void mpq_dsa87_polyvec_matrix_expand(mpq_dsa87_polyvecl mat[DSA_K], const uint8_t rho[DSA_SEEDBYTES]) {
    uint8_t input[DSA_SEEDBYTES + 2];
    memcpy(input, rho, DSA_SEEDBYTES);
    for (unsigned i = 0; i < DSA_K; i++) {
        for (unsigned j = 0; j < DSA_L; j++) {
            input[DSA_SEEDBYTES + 0] = (uint8_t)j;
            input[DSA_SEEDBYTES + 1] = (uint8_t)i;
            mpq_dsa_poly_uniform(&mat[i].vec[j], input);
        }
    }
}

/**
 * @brief Computes @c t = A * v in NTT domain (one inner product per row of A).
 */
static void mpq_dsa87_polyvec_matrix_pointwise_montgomery(mpq_dsa87_polyveck *t, const mpq_dsa87_polyvecl mat[DSA_K],
                                                const mpq_dsa87_polyvecl *v, mpq_dsa_poly *acc_t) {
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa87_polyvecl_pointwise_acc_montgomery(&t->vec[i], &mat[i], v, acc_t);
}

/* ========================================================================
 *  Public API & Explicit Katman-1 Workspaces (B09)
 * ====================================================================== */

typedef struct {
    mpq_keccak_ctx ctx;
    mpq_dsa87_polyvecl s1;
    mpq_dsa87_polyvecl s1hat;
    mpq_dsa87_polyveck s2;
    mpq_dsa87_polyveck t;
    mpq_dsa87_polyveck t0;
    mpq_dsa_poly acc_t;
    uint8_t expanded[128];
    uint8_t tr[DSA_TRBYTES];
    uint8_t input[DSA_SEEDBYTES + 2];
} mpq_dsa87_mldsa_keypair_ws;

static void mpq_dsa87_keypair_derand_with_ws(uint8_t pk[DSA_API_PUBLIC_KEY_SIZE],
                                   uint8_t sk[DSA_API_SECRET_KEY_SIZE],
                                   const uint8_t seed[32],
                                   mpq_dsa87_mldsa_keypair_ws *ws) {
    memcpy(ws->input, seed, DSA_SEEDBYTES);
    ws->input[DSA_SEEDBYTES + 0] = (uint8_t)DSA_K;
    ws->input[DSA_SEEDBYTES + 1] = (uint8_t)DSA_L;

    mpq_shake256_init(&ws->ctx);
    mpq_shake256_absorb(&ws->ctx, ws->input, sizeof(ws->input));
    mpq_shake256_finalize(&ws->ctx);
    mpq_shake256_squeeze(&ws->ctx, ws->expanded, sizeof(ws->expanded));

    const uint8_t *rho_p      = ws->expanded;
    const uint8_t *rhoprime_p = ws->expanded + 32;
    const uint8_t *key_p      = ws->expanded + 32 + 64;

    mpq_dsa87_polyvecl mat[DSA_K];
    mpq_dsa87_polyvec_matrix_expand(mat, rho_p);

    mpq_dsa87_polyvecl_uniform_eta(&ws->s1, rhoprime_p, 0);
    mpq_dsa87_polyveck_uniform_eta(&ws->s2, rhoprime_p, DSA_L);

    ws->s1hat = ws->s1;
    mpq_dsa87_polyvecl_ntt(&ws->s1hat);

    mpq_dsa87_polyvec_matrix_pointwise_montgomery(&ws->t, mat, &ws->s1hat, &ws->acc_t);
    mpq_dsa87_polyveck_reduce(&ws->t);
    mpq_dsa87_polyveck_invntt_tomont(&ws->t);

    mpq_dsa87_polyveck_add(&ws->t, &ws->t, &ws->s2);
    mpq_dsa87_polyveck_caddq(&ws->t);

    mpq_dsa87_polyveck t1;
    mpq_dsa87_polyveck_power2round(&t1, &ws->t0, &ws->t);

    mpq_dsa87_pack_pk(pk, rho_p, &t1);

    mpq_shake256_init(&ws->ctx);
    mpq_keccak_public_unwiped(&ws->ctx);
    mpq_shake256_absorb(&ws->ctx, pk, DSA_API_PUBLIC_KEY_SIZE);
    mpq_shake256_finalize(&ws->ctx);
    mpq_shake256_squeeze(&ws->ctx, ws->tr, sizeof(ws->tr));

    mpq_dsa87_pack_sk(sk, rho_p, key_p, ws->tr, &ws->s1, &ws->s2, &ws->t0);
    minipq_zeroize(ws, sizeof(*ws));
}

/**
 * @brief Deterministic key generation from a 32-byte seed.
 */
MPQ_INTERNAL void DSA_FN_KEYPAIR_DERAND(uint8_t pk[DSA_API_PUBLIC_KEY_SIZE],
                           uint8_t sk[DSA_API_SECRET_KEY_SIZE],
                           const uint8_t seed[32]) {
    mpq_dsa87_mldsa_keypair_ws ws;
    mpq_dsa87_keypair_derand_with_ws(pk, sk, seed, &ws);
}



/**
 * @brief Shared signing workspace (FIPS 204 §3.6.3).
 *
 * Holds all secret-key vectors (unpacked directly into s1hat/s2hat/t0hat and
 * transformed in-place to avoid redundant un-NTT copies), seeds/digests
 * (key, tr, mu, rhoprime), all 12 candidate objects (y, z, cs1, w, w1, w0,
 * tmpk, h, cp, w1_packed, c_tilde, ks), SampleInBall scratch (chal), and
 * matrix inner-product scratch (acc_t). Each rejected attempt overwrites the
 * candidate slots in-place across the uniform rejection-sampling flow, and
 * mpq_dsa87_sign_derand_with_ws unconditionally zeroes the entire workspace prior to
 * returning on both rc == 0 and rc == -1.
 */
typedef struct {
    mpq_keccak_ctx ks;
    mpq_dsa87_mldsa_challenge_ws chal;
    mpq_dsa87_polyvecl s1hat;
    mpq_dsa87_polyveck s2hat;
    mpq_dsa87_polyveck t0hat;
    mpq_dsa87_polyvecl y;
    mpq_dsa87_polyvecl z;
    mpq_dsa87_polyvecl cs1;
    mpq_dsa87_polyveck w;
    mpq_dsa87_polyveck w1;
    mpq_dsa87_polyveck w0;
    mpq_dsa87_polyveck tmpk;
    mpq_dsa87_polyveck h;
    mpq_dsa_poly cp;
    mpq_dsa_poly acc_t;
    uint8_t rho[DSA_SEEDBYTES];
    uint8_t key[DSA_SEEDBYTES];
    uint8_t tr[DSA_TRBYTES];
    uint8_t mu[64];
    uint8_t rhoprime[64];
    uint8_t w1_packed[DSA_K * DSA_POLYW1_PACKEDBYTES];
    uint8_t c_tilde[DSA_C_TILDE_BYTES];
} mpq_dsa87_mldsa_sign_ws;

static int mpq_dsa87_sign_derand_with_ws(uint8_t sig[DSA_API_SIGNATURE_SIZE],
                               const uint8_t *msg, size_t msg_len,
                               const uint8_t *ctx_str, size_t ctx_len,
                               const uint8_t sk[DSA_API_SECRET_KEY_SIZE],
                               const uint8_t rnd[32],
                               int max_attempts,
                               mpq_dsa87_mldsa_sign_ws *ws) {
    if (ctx_len > 255)
        return -1;

    mpq_dsa87_unpack_sk(ws->rho, ws->key, ws->tr, &ws->s1hat, &ws->s2hat, &ws->t0hat, sk);
    mpq_dsa_compute_mu(ws->mu, ws->tr, ctx_str, ctx_len, msg, msg_len);

    /* rhoprime = H(K || rnd || mu); wipe raw K immediately after derivation. */
    mpq_shake256_init(&ws->ks);
    mpq_shake256_absorb(&ws->ks, ws->key, DSA_SEEDBYTES);
    mpq_shake256_absorb(&ws->ks, rnd, 32);
    mpq_shake256_absorb(&ws->ks, ws->mu, sizeof(ws->mu));
    mpq_shake256_finalize(&ws->ks);
    mpq_shake256_squeeze(&ws->ks, ws->rhoprime, sizeof(ws->rhoprime));
    minipq_zeroize(ws->key, sizeof(ws->key));
    minipq_zeroize(&ws->ks, sizeof(ws->ks));

    mpq_dsa87_polyvecl mat[DSA_K];
    mpq_dsa87_polyvec_matrix_expand(mat, ws->rho);

    mpq_dsa87_polyvecl_ntt(&ws->s1hat);
    mpq_dsa87_polyveck_ntt(&ws->s2hat);
    mpq_dsa87_polyveck_ntt(&ws->t0hat);

    int rc = -1;
    uint16_t kappa = 0;
    for (int attempt = 0; attempt < max_attempts; attempt++) {
        mpq_dsa87_polyvecl_uniform_gamma1(&ws->y, ws->rhoprime, kappa);
        kappa++;

        ws->z = ws->y;
        mpq_dsa87_polyvecl_ntt(&ws->z);

        mpq_dsa87_polyvec_matrix_pointwise_montgomery(&ws->w, mat, &ws->z, &ws->acc_t);
        mpq_dsa87_polyveck_reduce(&ws->w);
        mpq_dsa87_polyveck_invntt_tomont(&ws->w);
        mpq_dsa87_polyveck_caddq(&ws->w);

        mpq_dsa87_polyveck_decompose(&ws->w1, &ws->w0, &ws->w);

        for (unsigned i = 0; i < DSA_K; i++) {
            mpq_dsa87_polyw1_pack(ws->w1_packed + i * DSA_POLYW1_PACKEDBYTES, &ws->w1.vec[i]);
        }

        mpq_shake256_init(&ws->ks);
        mpq_shake256_absorb(&ws->ks, ws->mu, sizeof(ws->mu));
        mpq_shake256_absorb(&ws->ks, ws->w1_packed, sizeof(ws->w1_packed));
        mpq_shake256_finalize(&ws->ks);
        mpq_shake256_squeeze(&ws->ks, ws->c_tilde, sizeof(ws->c_tilde));
        minipq_zeroize(&ws->ks, sizeof(ws->ks));

        mpq_dsa87_poly_challenge_with_ws(&ws->cp, ws->c_tilde, 1, &ws->chal);
        mpq_dsa_poly_ntt(&ws->cp);

        mpq_dsa87_polyvecl_pointwise_poly_montgomery(&ws->cs1, &ws->cp, &ws->s1hat);
        mpq_dsa87_polyvecl_invntt_tomont(&ws->cs1);
        mpq_dsa87_polyvecl_add(&ws->z, &ws->y, &ws->cs1);
        mpq_dsa87_polyvecl_reduce(&ws->z);
        /* Evaluate z, r0, ct0, and mpq_dsa87_make_hint uniformly within an attempt
         * without short-circuit branches. After mpq_dsa87_polyveck_reduce, |w0[i]| <= 6283009
         * and |tmpk[i]| <= 6283009, so w0 + tmpk stays within |a0| <= 12566018 << INT32_MAX
         * even if an earlier check failed; only on an accepted attempt (!bad) is
         * the public signature packed and the loop exited. */
        uint32_t bad = (uint32_t)mpq_dsa87_polyvecl_chknorm(&ws->z, DSA_GAMMA1 - DSA_BETA);

        mpq_dsa87_polyveck_pointwise_poly_montgomery(&ws->tmpk, &ws->cp, &ws->s2hat);
        mpq_dsa87_polyveck_invntt_tomont(&ws->tmpk);
        mpq_dsa87_polyveck_sub(&ws->w0, &ws->w0, &ws->tmpk);
        mpq_dsa87_polyveck_reduce(&ws->w0);
        bad |= (uint32_t)mpq_dsa87_polyveck_chknorm(&ws->w0, DSA_GAMMA2 - DSA_BETA);

        mpq_dsa87_polyveck_pointwise_poly_montgomery(&ws->tmpk, &ws->cp, &ws->t0hat);
        mpq_dsa87_polyveck_invntt_tomont(&ws->tmpk);
        mpq_dsa87_polyveck_reduce(&ws->tmpk);
        bad |= (uint32_t)mpq_dsa87_polyveck_chknorm(&ws->tmpk, DSA_GAMMA2);

        mpq_dsa87_polyveck_add(&ws->w0, &ws->w0, &ws->tmpk);
        unsigned ones = mpq_dsa87_polyveck_make_hint(&ws->h, &ws->w0, &ws->w1);
        bad |= ((uint32_t)DSA_OMEGA - (uint32_t)ones) >> 31;
        bad = mpq_ct_barrier_u32(bad);

        if (!bad) {
            mpq_dsa87_pack_sig(sig, ws->c_tilde, &ws->z, &ws->h);
            rc = 0;
            break;
        }
    }

    minipq_zeroize(ws, sizeof(*ws));
    return rc;
}

/**
 * @brief Deterministic-with-explicit-randomness signing (Fiat-Shamir-with-aborts).
 */
MPQ_INTERNAL int DSA_FN_SIGN_DERAND(uint8_t sig[DSA_API_SIGNATURE_SIZE],
                       const uint8_t *msg, size_t msg_len,
                       const uint8_t *ctx_str, size_t ctx_len,
                       const uint8_t sk[DSA_API_SECRET_KEY_SIZE],
                       const uint8_t rnd[32]) {
    mpq_dsa87_mldsa_sign_ws ws;
    return mpq_dsa87_sign_derand_with_ws(sig, msg, msg_len, ctx_str, ctx_len, sk, rnd, 1000, &ws);
}



/**
 * @brief Verifies an ML-DSA signature.
 *
 *  1. Decode @c (c_tilde, z, h) from @p sig; reject if @c |z|_inf >= gamma1 - beta.
 *  2. Recompute @c mu and @c c = SampleInBall(c_tilde).
 *  3. Compute @c w' = UseHint(h, A*z - c * 2^d * t1) and pack its high bits.
 *  4. Accept iff @c c_tilde == H(mu || pack(w'1)).
 *
 * @return 0 if the signature is valid, -1 otherwise.
 */
MPQ_INTERNAL int DSA_FN_VERIFY(const uint8_t sig[DSA_API_SIGNATURE_SIZE],
                  const uint8_t *msg, size_t msg_len,
                  const uint8_t *ctx_str, size_t ctx_len,
                  const uint8_t pk[DSA_API_PUBLIC_KEY_SIZE]) {
    if (ctx_len > 255) return -1;

    uint8_t rho[DSA_SEEDBYTES];
    mpq_dsa87_polyveck t1;
    mpq_dsa87_unpack_pk(rho, &t1, pk);

    uint8_t c_tilde[DSA_C_TILDE_BYTES];
    mpq_dsa87_polyvecl z;
    mpq_dsa87_polyveck h;
    if (mpq_dsa87_unpack_sig(c_tilde, &z, &h, sig) != 0) return -1;
    if (mpq_dsa87_polyvecl_chknorm(&z, DSA_GAMMA1 - DSA_BETA)) return -1;

    uint8_t tr[64];
    {
        mpq_keccak_ctx ks;
        mpq_shake256_init(&ks);
        mpq_keccak_public_unwiped(&ks);
        mpq_shake256_absorb(&ks, pk, DSA_API_PUBLIC_KEY_SIZE);
        mpq_shake256_finalize(&ks);
        mpq_shake256_squeeze(&ks, tr, sizeof(tr));
    }

    uint8_t mu[64];
    mpq_dsa_compute_mu(mu, tr, ctx_str, ctx_len, msg, msg_len);

    mpq_dsa_poly cp;
    mpq_dsa87_poly_challenge(&cp, c_tilde, 0);

    mpq_dsa87_polyvecl mat[DSA_K];
    mpq_dsa87_polyvec_matrix_expand(mat, rho);

    mpq_dsa87_polyvecl_ntt(&z);
    mpq_dsa87_polyveck w1;
    mpq_dsa_poly acc_t;
    mpq_dsa87_polyvec_matrix_pointwise_montgomery(&w1, mat, &z, &acc_t);

    mpq_dsa_poly_ntt(&cp);
    mpq_dsa87_polyveck_shiftl(&t1);
    mpq_dsa87_polyveck_ntt(&t1);
    mpq_dsa87_polyveck ct1;
    mpq_dsa87_polyveck_pointwise_poly_montgomery(&ct1, &cp, &t1);

    mpq_dsa87_polyveck_sub(&w1, &w1, &ct1);
    mpq_dsa87_polyveck_reduce(&w1);
    mpq_dsa87_polyveck_invntt_tomont(&w1);
    mpq_dsa87_polyveck_caddq(&w1);
    mpq_dsa87_polyveck_use_hint(&w1, &w1, &h);

    uint8_t w1_packed[DSA_K * DSA_POLYW1_PACKEDBYTES];
    for (unsigned i = 0; i < DSA_K; i++) mpq_dsa87_polyw1_pack(w1_packed + i * DSA_POLYW1_PACKEDBYTES, &w1.vec[i]);

    uint8_t c_tilde_check[DSA_C_TILDE_BYTES];
    {
        mpq_keccak_ctx ks;
        mpq_shake256_init(&ks);
        mpq_keccak_public_unwiped(&ks);
        mpq_shake256_absorb(&ks, mu, sizeof(mu));
        mpq_shake256_absorb(&ks, w1_packed, sizeof(w1_packed));
        mpq_shake256_finalize(&ks);
        mpq_shake256_squeeze(&ks, c_tilde_check, sizeof(c_tilde_check));
    }

    return mpq_ct_eq(c_tilde, c_tilde_check, sizeof(c_tilde)) ? 0 : -1;
}

#undef DSA_K
#undef DSA_L
#undef DSA_ETA
#undef DSA_TAU
#undef DSA_BETA
#undef DSA_GAMMA1
#undef DSA_GAMMA2
#undef DSA_OMEGA
#undef DSA_C_TILDE_BYTES
#undef DSA_POLYZ_PACKEDBYTES
#undef DSA_POLYW1_PACKEDBYTES
#undef DSA_POLYETA_PACKEDBYTES
#undef DSA_FN_KEYPAIR_DERAND
#undef DSA_FN_SIGN_DERAND
#undef DSA_FN_VERIFY
#undef DSA_API_PUBLIC_KEY_SIZE
#undef DSA_API_SECRET_KEY_SIZE
#undef DSA_API_SIGNATURE_SIZE
#undef DSA_POLYVECH_PACKEDBYTES
#undef DSA_PUBLICKEYBYTES
#undef DSA_SECRETKEYBYTES
#undef DSA_SIGNATUREBYTES

/*
 * src/api.c — Public minipq_* dispatch and contract validation layer.
 *
 * Enforces:
 *  - Parameter set validity (MINIPQ_ERR_INVALID_ARG)
 *  - Non-NULL pointers and explicit rng != NULL on randomized APIs
 *  - Exact runtime buffer lengths and ctx_len <= 255 (MINIPQ_ERR_INVALID_LEN)
 *  - Mandatory FIPS 203 §7.2 (ek) and §7.3 (dk) checks (MINIPQ_ERR_INVALID_KEY)
 *  - Zeroization of correctly sized output buffers on error
 *
 * Aliasing is NOT checked at runtime; callers must pass disjoint output buffers.
 *
 * Copyright (c) 2026 Ugur Toprakdeviren
 * SPDX-License-Identifier: MIT
 */

static void mpq_wipe_if_sized(uint8_t *buf, size_t len, size_t expected) {
    if (buf && len == expected) {
        minipq_zeroize(buf, expected);
    }
}

static int mpq_is_kem(minipq_alg alg) {
    return alg == MINIPQ_MLKEM512 || alg == MINIPQ_MLKEM768 || alg == MINIPQ_MLKEM1024;
}

static int mpq_is_dsa(minipq_alg alg) {
    return alg == MINIPQ_MLDSA44 || alg == MINIPQ_MLDSA65 || alg == MINIPQ_MLDSA87;
}

int minipq_get_sizes(minipq_alg alg, minipq_sizes *sizes) {
    if (!sizes) {
        return MINIPQ_ERR_INVALID_ARG;
    }
    memset(sizes, 0, sizeof(*sizes));
    switch (alg) {
        case MINIPQ_MLKEM512:
            sizes->pk = MINIPQ_MLKEM512_PK_BYTES;
            sizes->sk = MINIPQ_MLKEM512_SK_BYTES;
            sizes->ct = MINIPQ_MLKEM512_CT_BYTES;
            sizes->ss = MINIPQ_MLKEM512_SS_BYTES;
            return MINIPQ_OK;
        case MINIPQ_MLKEM768:
            sizes->pk = MINIPQ_MLKEM768_PK_BYTES;
            sizes->sk = MINIPQ_MLKEM768_SK_BYTES;
            sizes->ct = MINIPQ_MLKEM768_CT_BYTES;
            sizes->ss = MINIPQ_MLKEM768_SS_BYTES;
            return MINIPQ_OK;
        case MINIPQ_MLKEM1024:
            sizes->pk = MINIPQ_MLKEM1024_PK_BYTES;
            sizes->sk = MINIPQ_MLKEM1024_SK_BYTES;
            sizes->ct = MINIPQ_MLKEM1024_CT_BYTES;
            sizes->ss = MINIPQ_MLKEM1024_SS_BYTES;
            return MINIPQ_OK;
        case MINIPQ_MLDSA44:
            sizes->pk  = MINIPQ_MLDSA44_PK_BYTES;
            sizes->sk  = MINIPQ_MLDSA44_SK_BYTES;
            sizes->sig = MINIPQ_MLDSA44_SIG_BYTES;
            return MINIPQ_OK;
        case MINIPQ_MLDSA65:
            sizes->pk  = MINIPQ_MLDSA65_PK_BYTES;
            sizes->sk  = MINIPQ_MLDSA65_SK_BYTES;
            sizes->sig = MINIPQ_MLDSA65_SIG_BYTES;
            return MINIPQ_OK;
        case MINIPQ_MLDSA87:
            sizes->pk  = MINIPQ_MLDSA87_PK_BYTES;
            sizes->sk  = MINIPQ_MLDSA87_SK_BYTES;
            sizes->sig = MINIPQ_MLDSA87_SIG_BYTES;
            return MINIPQ_OK;
        default:
            return MINIPQ_ERR_INVALID_ARG;
    }
}

/* ============================================================================
 *  ML-KEM (FIPS 203)
 * ============================================================================ */

int minipq_kem_keypair_derand(minipq_alg alg, uint8_t *pk, size_t pk_len,
                              uint8_t *sk, size_t sk_len,
                              const uint8_t *d, size_t d_len,
                              const uint8_t *z, size_t z_len) {
    minipq_sizes sz;
    if (!mpq_is_kem(alg) || minipq_get_sizes(alg, &sz) != MINIPQ_OK) {
        return MINIPQ_ERR_INVALID_ARG;
    }
    if (!pk || !sk || !d || !z) {
        mpq_wipe_if_sized(pk, pk_len, sz.pk);
        mpq_wipe_if_sized(sk, sk_len, sz.sk);
        return MINIPQ_ERR_INVALID_ARG;
    }
    if (pk_len != sz.pk || sk_len != sz.sk ||
        d_len != MINIPQ_SEED_BYTES || z_len != MINIPQ_SEED_BYTES) {
        mpq_wipe_if_sized(pk, pk_len, sz.pk);
        mpq_wipe_if_sized(sk, sk_len, sz.sk);
        return MINIPQ_ERR_INVALID_LEN;
    }

    switch (alg) {
        case MINIPQ_MLKEM512:  mpq_kem512_keypair_derand(pk, sk, d, z);  return MINIPQ_OK;
        case MINIPQ_MLKEM768:  mpq_kem768_keypair_derand(pk, sk, d, z);  return MINIPQ_OK;
        case MINIPQ_MLKEM1024: mpq_kem1024_keypair_derand(pk, sk, d, z); return MINIPQ_OK;
        default:               return MINIPQ_ERR_INVALID_ARG;
    }
}

int minipq_kem_keypair(minipq_alg alg, uint8_t *pk, size_t pk_len,
                       uint8_t *sk, size_t sk_len,
                       minipq_rng_fn rng, void *rng_ctx) {
    minipq_sizes sz;
    if (!mpq_is_kem(alg) || minipq_get_sizes(alg, &sz) != MINIPQ_OK) {
        return MINIPQ_ERR_INVALID_ARG;
    }
    if (!pk || !sk || !rng) {
        mpq_wipe_if_sized(pk, pk_len, sz.pk);
        mpq_wipe_if_sized(sk, sk_len, sz.sk);
        return MINIPQ_ERR_INVALID_ARG;
    }
    if (pk_len != sz.pk || sk_len != sz.sk) {
        mpq_wipe_if_sized(pk, pk_len, sz.pk);
        mpq_wipe_if_sized(sk, sk_len, sz.sk);
        return MINIPQ_ERR_INVALID_LEN;
    }

    uint8_t d[MINIPQ_SEED_BYTES];
    uint8_t z[MINIPQ_SEED_BYTES];
    if (rng(d, sizeof(d), rng_ctx) != 0 || rng(z, sizeof(z), rng_ctx) != 0) {
        minipq_zeroize(d, sizeof(d));
        minipq_zeroize(z, sizeof(z));
        minipq_zeroize(pk, sz.pk);
        minipq_zeroize(sk, sz.sk);
        return MINIPQ_ERR_RNG;
    }

    int rc = minipq_kem_keypair_derand(alg, pk, pk_len, sk, sk_len, d, sizeof(d), z, sizeof(z));
    minipq_zeroize(d, sizeof(d));
    minipq_zeroize(z, sizeof(z));
    return rc;
}

static int mpq_check_ek_dispatch(minipq_alg alg, const uint8_t *ek) {
    switch (alg) {
        case MINIPQ_MLKEM512:  return mpq_kem512_check_ek(ek);
        case MINIPQ_MLKEM768:  return mpq_kem768_check_ek(ek);
        case MINIPQ_MLKEM1024: return mpq_kem1024_check_ek(ek);
        default:               return -1;
    }
}

static int mpq_check_dk_dispatch(minipq_alg alg, const uint8_t *dk) {
    switch (alg) {
        case MINIPQ_MLKEM512:  return mpq_kem512_check_dk(dk);
        case MINIPQ_MLKEM768:  return mpq_kem768_check_dk(dk);
        case MINIPQ_MLKEM1024: return mpq_kem1024_check_dk(dk);
        default:               return -1;
    }
}

int minipq_kem_encaps_derand(minipq_alg alg, uint8_t *ct, size_t ct_len,
                             uint8_t *ss, size_t ss_len,
                             const uint8_t *pk, size_t pk_len,
                             const uint8_t *m, size_t m_len) {
    minipq_sizes sz;
    if (!mpq_is_kem(alg) || minipq_get_sizes(alg, &sz) != MINIPQ_OK) {
        return MINIPQ_ERR_INVALID_ARG;
    }
    if (!ct || !ss || !pk || !m) {
        mpq_wipe_if_sized(ct, ct_len, sz.ct);
        mpq_wipe_if_sized(ss, ss_len, sz.ss);
        return MINIPQ_ERR_INVALID_ARG;
    }
    if (ct_len != sz.ct || ss_len != sz.ss ||
        pk_len != sz.pk || m_len != MINIPQ_SEED_BYTES) {
        mpq_wipe_if_sized(ct, ct_len, sz.ct);
        mpq_wipe_if_sized(ss, ss_len, sz.ss);
        return MINIPQ_ERR_INVALID_LEN;
    }
    if (mpq_check_ek_dispatch(alg, pk) != 0) {
        minipq_zeroize(ct, sz.ct);
        minipq_zeroize(ss, sz.ss);
        return MINIPQ_ERR_INVALID_KEY;
    }

    switch (alg) {
        case MINIPQ_MLKEM512:  mpq_kem512_encaps_derand(ct, ss, pk, m);  return MINIPQ_OK;
        case MINIPQ_MLKEM768:  mpq_kem768_encaps_derand(ct, ss, pk, m);  return MINIPQ_OK;
        case MINIPQ_MLKEM1024: mpq_kem1024_encaps_derand(ct, ss, pk, m); return MINIPQ_OK;
        default:               return MINIPQ_ERR_INVALID_ARG;
    }
}

int minipq_kem_encaps(minipq_alg alg, uint8_t *ct, size_t ct_len,
                      uint8_t *ss, size_t ss_len,
                      const uint8_t *pk, size_t pk_len,
                      minipq_rng_fn rng, void *rng_ctx) {
    minipq_sizes sz;
    if (!mpq_is_kem(alg) || minipq_get_sizes(alg, &sz) != MINIPQ_OK) {
        return MINIPQ_ERR_INVALID_ARG;
    }
    if (!ct || !ss || !pk || !rng) {
        mpq_wipe_if_sized(ct, ct_len, sz.ct);
        mpq_wipe_if_sized(ss, ss_len, sz.ss);
        return MINIPQ_ERR_INVALID_ARG;
    }
    if (ct_len != sz.ct || ss_len != sz.ss || pk_len != sz.pk) {
        mpq_wipe_if_sized(ct, ct_len, sz.ct);
        mpq_wipe_if_sized(ss, ss_len, sz.ss);
        return MINIPQ_ERR_INVALID_LEN;
    }
    /* Validate ek BEFORE requesting randomness. */
    if (mpq_check_ek_dispatch(alg, pk) != 0) {
        minipq_zeroize(ct, sz.ct);
        minipq_zeroize(ss, sz.ss);
        return MINIPQ_ERR_INVALID_KEY;
    }

    uint8_t m[MINIPQ_SEED_BYTES];
    if (rng(m, sizeof(m), rng_ctx) != 0) {
        minipq_zeroize(m, sizeof(m));
        minipq_zeroize(ct, sz.ct);
        minipq_zeroize(ss, sz.ss);
        return MINIPQ_ERR_RNG;
    }

    switch (alg) {
        case MINIPQ_MLKEM512:  mpq_kem512_encaps_derand(ct, ss, pk, m);  break;
        case MINIPQ_MLKEM768:  mpq_kem768_encaps_derand(ct, ss, pk, m);  break;
        case MINIPQ_MLKEM1024: mpq_kem1024_encaps_derand(ct, ss, pk, m); break;
        default:               minipq_zeroize(m, sizeof(m)); return MINIPQ_ERR_INVALID_ARG;
    }
    minipq_zeroize(m, sizeof(m));
    return MINIPQ_OK;
}

int minipq_kem_decaps(minipq_alg alg, uint8_t *ss, size_t ss_len,
                      const uint8_t *ct, size_t ct_len,
                      const uint8_t *sk, size_t sk_len) {
    minipq_sizes sz;
    if (!mpq_is_kem(alg) || minipq_get_sizes(alg, &sz) != MINIPQ_OK) {
        return MINIPQ_ERR_INVALID_ARG;
    }
    if (!ss || !ct || !sk) {
        mpq_wipe_if_sized(ss, ss_len, sz.ss);
        return MINIPQ_ERR_INVALID_ARG;
    }
    if (ss_len != sz.ss || ct_len != sz.ct || sk_len != sz.sk) {
        mpq_wipe_if_sized(ss, ss_len, sz.ss);
        return MINIPQ_ERR_INVALID_LEN;
    }
    if (mpq_check_dk_dispatch(alg, sk) != 0) {
        minipq_zeroize(ss, sz.ss);
        return MINIPQ_ERR_INVALID_KEY;
    }

    switch (alg) {
        case MINIPQ_MLKEM512:  (void)mpq_kem512_decaps(ss, ct, sk);  return MINIPQ_OK;
        case MINIPQ_MLKEM768:  (void)mpq_kem768_decaps(ss, ct, sk);  return MINIPQ_OK;
        case MINIPQ_MLKEM1024: (void)mpq_kem1024_decaps(ss, ct, sk); return MINIPQ_OK;
        default:               return MINIPQ_ERR_INVALID_ARG;
    }
}

/* ============================================================================
 *  ML-DSA (FIPS 204 External Pure API)
 * ============================================================================ */

int minipq_dsa_keypair_derand(minipq_alg alg, uint8_t *pk, size_t pk_len,
                              uint8_t *sk, size_t sk_len,
                              const uint8_t *seed, size_t seed_len) {
    minipq_sizes sz;
    if (!mpq_is_dsa(alg) || minipq_get_sizes(alg, &sz) != MINIPQ_OK) {
        return MINIPQ_ERR_INVALID_ARG;
    }
    if (!pk || !sk || !seed) {
        mpq_wipe_if_sized(pk, pk_len, sz.pk);
        mpq_wipe_if_sized(sk, sk_len, sz.sk);
        return MINIPQ_ERR_INVALID_ARG;
    }
    if (pk_len != sz.pk || sk_len != sz.sk || seed_len != MINIPQ_SEED_BYTES) {
        mpq_wipe_if_sized(pk, pk_len, sz.pk);
        mpq_wipe_if_sized(sk, sk_len, sz.sk);
        return MINIPQ_ERR_INVALID_LEN;
    }

    switch (alg) {
        case MINIPQ_MLDSA44: mpq_dsa44_keypair_derand(pk, sk, seed); return MINIPQ_OK;
        case MINIPQ_MLDSA65: mpq_dsa65_keypair_derand(pk, sk, seed); return MINIPQ_OK;
        case MINIPQ_MLDSA87: mpq_dsa87_keypair_derand(pk, sk, seed); return MINIPQ_OK;
        default:             return MINIPQ_ERR_INVALID_ARG;
    }
}

int minipq_dsa_keypair(minipq_alg alg, uint8_t *pk, size_t pk_len,
                       uint8_t *sk, size_t sk_len,
                       minipq_rng_fn rng, void *rng_ctx) {
    minipq_sizes sz;
    if (!mpq_is_dsa(alg) || minipq_get_sizes(alg, &sz) != MINIPQ_OK) {
        return MINIPQ_ERR_INVALID_ARG;
    }
    if (!pk || !sk || !rng) {
        mpq_wipe_if_sized(pk, pk_len, sz.pk);
        mpq_wipe_if_sized(sk, sk_len, sz.sk);
        return MINIPQ_ERR_INVALID_ARG;
    }
    if (pk_len != sz.pk || sk_len != sz.sk) {
        mpq_wipe_if_sized(pk, pk_len, sz.pk);
        mpq_wipe_if_sized(sk, sk_len, sz.sk);
        return MINIPQ_ERR_INVALID_LEN;
    }

    uint8_t seed[MINIPQ_SEED_BYTES];
    if (rng(seed, sizeof(seed), rng_ctx) != 0) {
        minipq_zeroize(seed, sizeof(seed));
        minipq_zeroize(pk, sz.pk);
        minipq_zeroize(sk, sz.sk);
        return MINIPQ_ERR_RNG;
    }

    int rc = minipq_dsa_keypair_derand(alg, pk, pk_len, sk, sk_len, seed, sizeof(seed));
    minipq_zeroize(seed, sizeof(seed));
    return rc;
}

int minipq_dsa_sign_derand(minipq_alg alg, uint8_t *sig, size_t sig_len,
                           const uint8_t *msg, size_t msg_len,
                           const uint8_t *ctx, size_t ctx_len,
                           const uint8_t *sk, size_t sk_len,
                           const uint8_t *rnd, size_t rnd_len) {
    minipq_sizes sz;
    if (!mpq_is_dsa(alg) || minipq_get_sizes(alg, &sz) != MINIPQ_OK) {
        return MINIPQ_ERR_INVALID_ARG;
    }
    if (!sig || !sk || !rnd || (msg_len > 0 && !msg) || (ctx_len > 0 && !ctx)) {
        mpq_wipe_if_sized(sig, sig_len, sz.sig);
        return MINIPQ_ERR_INVALID_ARG;
    }
    if (sig_len != sz.sig || sk_len != sz.sk ||
        rnd_len != MINIPQ_SEED_BYTES || ctx_len > MINIPQ_MLDSA_MAX_CTX_BYTES) {
        mpq_wipe_if_sized(sig, sig_len, sz.sig);
        return MINIPQ_ERR_INVALID_LEN;
    }

    int rc = -1;
    switch (alg) {
        case MINIPQ_MLDSA44: rc = mpq_dsa44_sign_derand(sig, msg, msg_len, ctx, ctx_len, sk, rnd); break;
        case MINIPQ_MLDSA65: rc = mpq_dsa65_sign_derand(sig, msg, msg_len, ctx, ctx_len, sk, rnd); break;
        case MINIPQ_MLDSA87: rc = mpq_dsa87_sign_derand(sig, msg, msg_len, ctx, ctx_len, sk, rnd); break;
        default:             return MINIPQ_ERR_INVALID_ARG;
    }
    if (rc != 0) {
        minipq_zeroize(sig, sz.sig);
        return MINIPQ_ERR_INTERNAL;
    }
    return MINIPQ_OK;
}

int minipq_dsa_sign_deterministic(minipq_alg alg, uint8_t *sig, size_t sig_len,
                                  const uint8_t *msg, size_t msg_len,
                                  const uint8_t *ctx, size_t ctx_len,
                                  const uint8_t *sk, size_t sk_len) {
    static const uint8_t zero_rnd[MINIPQ_SEED_BYTES] = {0};
    return minipq_dsa_sign_derand(alg, sig, sig_len, msg, msg_len,
                                  ctx, ctx_len, sk, sk_len,
                                  zero_rnd, sizeof(zero_rnd));
}

int minipq_dsa_sign(minipq_alg alg, uint8_t *sig, size_t sig_len,
                    const uint8_t *msg, size_t msg_len,
                    const uint8_t *ctx, size_t ctx_len,
                    const uint8_t *sk, size_t sk_len,
                    minipq_rng_fn rng, void *rng_ctx) {
    minipq_sizes sz;
    if (!mpq_is_dsa(alg) || minipq_get_sizes(alg, &sz) != MINIPQ_OK) {
        return MINIPQ_ERR_INVALID_ARG;
    }
    if (!sig || !sk || !rng || (msg_len > 0 && !msg) || (ctx_len > 0 && !ctx)) {
        mpq_wipe_if_sized(sig, sig_len, sz.sig);
        return MINIPQ_ERR_INVALID_ARG;
    }
    if (sig_len != sz.sig || sk_len != sz.sk || ctx_len > MINIPQ_MLDSA_MAX_CTX_BYTES) {
        mpq_wipe_if_sized(sig, sig_len, sz.sig);
        return MINIPQ_ERR_INVALID_LEN;
    }

    uint8_t rnd[MINIPQ_SEED_BYTES];
    if (rng(rnd, sizeof(rnd), rng_ctx) != 0) {
        minipq_zeroize(rnd, sizeof(rnd));
        minipq_zeroize(sig, sz.sig);
        return MINIPQ_ERR_RNG;
    }

    int rc = minipq_dsa_sign_derand(alg, sig, sig_len, msg, msg_len,
                                    ctx, ctx_len, sk, sk_len, rnd, sizeof(rnd));
    minipq_zeroize(rnd, sizeof(rnd));
    return rc;
}

int minipq_dsa_verify(minipq_alg alg, const uint8_t *sig, size_t sig_len,
                      const uint8_t *msg, size_t msg_len,
                      const uint8_t *ctx, size_t ctx_len,
                      const uint8_t *pk, size_t pk_len) {
    minipq_sizes sz;
    if (!mpq_is_dsa(alg) || minipq_get_sizes(alg, &sz) != MINIPQ_OK) {
        return MINIPQ_ERR_INVALID_ARG;
    }
    if (!sig || !pk || (msg_len > 0 && !msg) || (ctx_len > 0 && !ctx)) {
        return MINIPQ_ERR_INVALID_ARG;
    }
    if (sig_len != sz.sig || pk_len != sz.pk || ctx_len > MINIPQ_MLDSA_MAX_CTX_BYTES) {
        return MINIPQ_ERR_INVALID_LEN;
    }

    int rc = -1;
    switch (alg) {
        case MINIPQ_MLDSA44: rc = mpq_dsa44_verify(sig, msg, msg_len, ctx, ctx_len, pk); break;
        case MINIPQ_MLDSA65: rc = mpq_dsa65_verify(sig, msg, msg_len, ctx, ctx_len, pk); break;
        case MINIPQ_MLDSA87: rc = mpq_dsa87_verify(sig, msg, msg_len, ctx, ctx_len, pk); break;
        default:             return MINIPQ_ERR_INVALID_ARG;
    }
    return rc == 0 ? MINIPQ_OK : MINIPQ_ERR_VERIFY;
}
