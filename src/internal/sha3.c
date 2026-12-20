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

#include <string.h>

#include "keccak.h"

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
