// ReSharper disable CppNonInlineFunctionDefinitionInHeaderFile

/*
 * This is a parameterized implementation template, not a public header.
 * Each including translation unit defines its own external API symbols.
 * External function definitions are intentional.
 *
 * Include once per translation unit after defining the parameter set
 * and public API aliases. ML-DSA-44, ML-DSA-65, and ML-DSA-87 are enabled.
 */
#ifndef MINIPQ_MLDSA_IMPL_H
#define MINIPQ_MLDSA_IMPL_H

#include "mldsa_core.h"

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
typedef struct { poly vec[DSA_K]; } polyveck;

/**
 * @brief l-vector of polynomials (used for s1, y, z, …).
 */
typedef struct { poly vec[DSA_L]; } polyvecl;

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
static int32_t decompose(int32_t a, int32_t *a0) {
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
static int32_t decompose(int32_t a, int32_t *a0) {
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
static unsigned int make_hint(int32_t a0, int32_t a1) {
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
static int32_t use_hint(int32_t a, unsigned int hint) {
    int32_t a0;
    int32_t a1 = decompose(a, &a0);
    if (hint == 0) return a1;
    if (a0 > 0) return (a1 == 43) ? 0 : a1 + 1;
    return (a1 == 0) ? 43 : a1 - 1;
}
#elif DSA_GAMMA2 == ((DSA_Q - 1) / 32)
static int32_t use_hint(int32_t a, unsigned int hint) {
    int32_t a0;
    int32_t a1 = decompose(a, &a0);
    if (hint == 0) return a1;
    if (a0 > 0) return (a1 == 15) ? 0 : a1 + 1;
    return (a1 == 0) ? 15 : a1 - 1;
}
#else
#error "Unsupported DSA_GAMMA2"
#endif

static void poly_decompose(poly *a1, poly *a0, const poly *a) {
    for (unsigned i = 0; i < DSA_N; i++) {
        a1->coeffs[i] = decompose(a->coeffs[i], &a0->coeffs[i]);
    }
}

static unsigned poly_make_hint(poly *h, const poly *a0, const poly *a1) {
    unsigned s = 0;
    for (unsigned i = 0; i < DSA_N; i++) {
        h->coeffs[i] = (int32_t)make_hint(a0->coeffs[i], a1->coeffs[i]);
        s += (unsigned)h->coeffs[i];
    }
    return s;
}

static void poly_use_hint(poly *b, const poly *a, const poly *h) {
    for (unsigned i = 0; i < DSA_N; i++) {
        b->coeffs[i] = use_hint(a->coeffs[i], (unsigned)h->coeffs[i]);
    }
}

/* ========================================================================
 *  Polyvec helpers (poly arithmetic lifted to k- or l-vectors)
 * ====================================================================== */

static void polyvecl_uniform_eta(polyvecl *v, const uint8_t seed[64], uint16_t nonce);
static void polyveck_uniform_eta(polyveck *v, const uint8_t seed[64], uint16_t nonce);

static void polyvecl_ntt(polyvecl *v) { for (unsigned i = 0; i < DSA_L; i++) poly_ntt(&v->vec[i]); }
static void polyveck_ntt(polyveck *v) { for (unsigned i = 0; i < DSA_K; i++) poly_ntt(&v->vec[i]); }
static void polyvecl_invntt_tomont(polyvecl *v) { for (unsigned i = 0; i < DSA_L; i++) poly_invntt_tomont(&v->vec[i]); }
static void polyveck_invntt_tomont(polyveck *v) { for (unsigned i = 0; i < DSA_K; i++) poly_invntt_tomont(&v->vec[i]); }

static void polyvecl_pointwise_poly_montgomery(polyvecl *r, const poly *a, const polyvecl *v) {
    for (unsigned i = 0; i < DSA_L; i++) poly_pointwise_montgomery(&r->vec[i], a, &v->vec[i]);
}
static void polyveck_pointwise_poly_montgomery(polyveck *r, const poly *a, const polyveck *v) {
    for (unsigned i = 0; i < DSA_K; i++) poly_pointwise_montgomery(&r->vec[i], a, &v->vec[i]);
}

static void polyvecl_pointwise_acc_montgomery(poly *w, const polyvecl *u, const polyvecl *v,
                                              poly *acc_t) {
    poly_pointwise_montgomery(w, &u->vec[0], &v->vec[0]);
    for (unsigned i = 1; i < DSA_L; i++) {
        poly_pointwise_montgomery(acc_t, &u->vec[i], &v->vec[i]);
        poly_add(w, w, acc_t);
    }
}

static void polyvecl_add(polyvecl *r, const polyvecl *a, const polyvecl *b) {
    for (unsigned i = 0; i < DSA_L; i++) poly_add(&r->vec[i], &a->vec[i], &b->vec[i]);
}
static void polyveck_add(polyveck *r, const polyveck *a, const polyveck *b) {
    for (unsigned i = 0; i < DSA_K; i++) poly_add(&r->vec[i], &a->vec[i], &b->vec[i]);
}
static void polyveck_sub(polyveck *r, const polyveck *a, const polyveck *b) {
    for (unsigned i = 0; i < DSA_K; i++) poly_sub(&r->vec[i], &a->vec[i], &b->vec[i]);
}
static void polyveck_shiftl(polyveck *v) { for (unsigned i = 0; i < DSA_K; i++) poly_shiftl(&v->vec[i]); }
static void polyvecl_reduce(polyvecl *v) { for (unsigned i = 0; i < DSA_L; i++) poly_reduce(&v->vec[i]); }
static void polyveck_reduce(polyveck *v) { for (unsigned i = 0; i < DSA_K; i++) poly_reduce(&v->vec[i]); }
static void polyveck_caddq(polyveck *v) { for (unsigned i = 0; i < DSA_K; i++) poly_caddq(&v->vec[i]); }

static int polyvecl_chknorm(const polyvecl *v, int32_t bound) {
    uint32_t bad = 0;
    for (unsigned i = 0; i < DSA_L; i++) {
        bad |= (uint32_t)poly_chknorm(&v->vec[i], bound);
    }
    return (int)mpq_ct_barrier_u32(bad);
}
static int polyveck_chknorm(const polyveck *v, int32_t bound) {
    uint32_t bad = 0;
    for (unsigned i = 0; i < DSA_K; i++) {
        bad |= (uint32_t)poly_chknorm(&v->vec[i], bound);
    }
    return (int)mpq_ct_barrier_u32(bad);
}

static void polyveck_power2round(polyveck *v1, polyveck *v0, const polyveck *v) {
    for (unsigned i = 0; i < DSA_K; i++) poly_power2round(&v1->vec[i], &v0->vec[i], &v->vec[i]);
}
static void polyveck_decompose(polyveck *v1, polyveck *v0, const polyveck *v) {
    for (unsigned i = 0; i < DSA_K; i++) poly_decompose(&v1->vec[i], &v0->vec[i], &v->vec[i]);
}

static unsigned polyveck_make_hint(polyveck *h, const polyveck *v0, const polyveck *v1) {
    unsigned s = 0;
    for (unsigned i = 0; i < DSA_K; i++) s += poly_make_hint(&h->vec[i], &v0->vec[i], &v1->vec[i]);
    return s;
}
static void polyveck_use_hint(polyveck *w, const polyveck *u, const polyveck *h) {
    for (unsigned i = 0; i < DSA_K; i++) poly_use_hint(&w->vec[i], &u->vec[i], &h->vec[i]);
}

/* ========================================================================
 *  Parameter-dependent sampling routines (eta, gamma1, challenge)
 * ====================================================================== */

/**
 * @brief Rejection-samples coefficients in [-eta, eta] from a SHAKE stream.
 */
#if DSA_ETA == 2
static unsigned rej_eta(int32_t *a, unsigned len, const uint8_t *buf, unsigned buflen) {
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
static unsigned rej_eta(int32_t *a, unsigned len, const uint8_t *buf, unsigned buflen) {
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
static void poly_uniform_eta(poly *a, const uint8_t seed[64], uint16_t nonce) {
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
        unsigned got = rej_eta(a->coeffs + ctr, DSA_N - ctr, buf, sizeof(buf));
        ctr += got;
    }
    minipq_zeroize(input, sizeof input);
    minipq_zeroize(&ctx, sizeof ctx);
    minipq_zeroize(buf, sizeof buf);
}

static void polyvecl_uniform_eta(polyvecl *v, const uint8_t seed[64], uint16_t nonce) {
    for (unsigned i = 0; i < DSA_L; i++) poly_uniform_eta(&v->vec[i], seed, nonce++);
}
static void polyveck_uniform_eta(polyveck *v, const uint8_t seed[64], uint16_t nonce) {
    for (unsigned i = 0; i < DSA_K; i++) poly_uniform_eta(&v->vec[i], seed, nonce++);
}

/**
 * @brief Samples a polynomial with coefficients uniform in (-gamma1, gamma1].
 */
#if DSA_GAMMA1 == (1 << 17)
static void poly_uniform_gamma1(poly *a, const uint8_t seed[64], uint16_t nonce) {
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
static void poly_uniform_gamma1(poly *a, const uint8_t seed[64], uint16_t nonce) {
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

static void polyvecl_uniform_gamma1(polyvecl *v, const uint8_t seed[64], uint16_t base_nonce) {
    for (unsigned i = 0; i < DSA_L; i++) {
        poly_uniform_gamma1(&v->vec[i], seed, (uint16_t)(base_nonce * DSA_L + i));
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
} mldsa_challenge_ws;

static void poly_challenge_with_ws(poly *c, const uint8_t seed[DSA_C_TILDE_BYTES],
                                   int wipe, mldsa_challenge_ws *ws) {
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

static void poly_challenge(poly *c, const uint8_t seed[DSA_C_TILDE_BYTES], int wipe) {
    mldsa_challenge_ws ws;
    poly_challenge_with_ws(c, seed, wipe, &ws);
}

/* ========================================================================
 *  Parameter-dependent bitpacking helpers (eta, z, w1)
 * ====================================================================== */

#if DSA_ETA == 2
static void polyeta_pack(uint8_t r[DSA_POLYETA_PACKEDBYTES], const poly *a) {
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

static void polyeta_unpack(poly *r, const uint8_t a[DSA_POLYETA_PACKEDBYTES]) {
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
static void polyeta_pack(uint8_t r[DSA_POLYETA_PACKEDBYTES], const poly *a) {
    uint8_t t[2];
    /* eta = 4: 4 bits per coefficient, 2 coeffs per byte = 128 bytes. */
    for (unsigned i = 0; i < DSA_N / 2; i++) {
        t[0] = (uint8_t)(DSA_ETA - a->coeffs[2*i + 0]);
        t[1] = (uint8_t)(DSA_ETA - a->coeffs[2*i + 1]);
        r[i] = (uint8_t)(t[0] | (t[1] << 4));
    }
    minipq_zeroize(t, sizeof t);
}

static void polyeta_unpack(poly *r, const uint8_t a[DSA_POLYETA_PACKEDBYTES]) {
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
static void polyz_pack(uint8_t r[DSA_POLYZ_PACKEDBYTES], const poly *a) {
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

static void polyz_unpack(poly *r, const uint8_t *a) {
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
static void polyz_pack(uint8_t r[DSA_POLYZ_PACKEDBYTES], const poly *a) {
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

static void polyz_unpack(poly *r, const uint8_t *a) {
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
static void polyw1_pack(uint8_t r[DSA_POLYW1_PACKEDBYTES], const poly *a) {
    for (unsigned i = 0; i < DSA_N / 4; i++) {
        r[3*i + 0] = (uint8_t)(a->coeffs[4*i + 0] | (a->coeffs[4*i + 1] << 6));
        r[3*i + 1] = (uint8_t)((a->coeffs[4*i + 1] >> 2) | (a->coeffs[4*i + 2] << 4));
        r[3*i + 2] = (uint8_t)((a->coeffs[4*i + 2] >> 4) | (a->coeffs[4*i + 3] << 2));
    }
}
#elif DSA_GAMMA2 == ((DSA_Q - 1) / 32)
static void polyw1_pack(uint8_t r[DSA_POLYW1_PACKEDBYTES], const poly *a) {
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
static void pack_pk(uint8_t pk[DSA_API_PUBLIC_KEY_SIZE], const uint8_t rho[DSA_SEEDBYTES], const polyveck *t1) {
    memcpy(pk, rho, DSA_SEEDBYTES);
    for (unsigned i = 0; i < DSA_K; i++) {
        polyt1_pack(pk + DSA_SEEDBYTES + i * DSA_POLYT1_PACKEDBYTES, &t1->vec[i]);
    }
}

static void unpack_pk(uint8_t rho[DSA_SEEDBYTES], polyveck *t1, const uint8_t pk[DSA_API_PUBLIC_KEY_SIZE]) {
    memcpy(rho, pk, DSA_SEEDBYTES);
    for (unsigned i = 0; i < DSA_K; i++) {
        polyt1_unpack(&t1->vec[i], pk + DSA_SEEDBYTES + i * DSA_POLYT1_PACKEDBYTES);
    }
}

/**
 * @brief Packs the secret key as @c rho || K || tr || pack(s1) || pack(s2) || pack(t0).
 *
 *  - @c K  is the per-key pseudorandom seed used in deterministic signing
 *  - @c tr = SHAKE-256(pk) is precomputed to bind the public key to mu
 */
static void pack_sk(uint8_t sk[DSA_API_SECRET_KEY_SIZE],
                    const uint8_t rho[DSA_SEEDBYTES],
                    const uint8_t key[DSA_SEEDBYTES],
                    const uint8_t tr[DSA_TRBYTES],
                    const polyvecl *s1, const polyveck *s2, const polyveck *t0) {
    uint8_t *p = sk;
    memcpy(p, rho, DSA_SEEDBYTES); p += DSA_SEEDBYTES;
    memcpy(p, key, DSA_SEEDBYTES); p += DSA_SEEDBYTES;
    memcpy(p, tr,  DSA_TRBYTES);   p += DSA_TRBYTES;
    for (unsigned i = 0; i < DSA_L; i++) { polyeta_pack(p, &s1->vec[i]); p += DSA_POLYETA_PACKEDBYTES; }
    for (unsigned i = 0; i < DSA_K; i++) { polyeta_pack(p, &s2->vec[i]); p += DSA_POLYETA_PACKEDBYTES; }
    for (unsigned i = 0; i < DSA_K; i++) { polyt0_pack(p, &t0->vec[i]);  p += DSA_POLYT0_PACKEDBYTES; }
}

static void unpack_sk(uint8_t rho[DSA_SEEDBYTES],
                      uint8_t key[DSA_SEEDBYTES],
                      uint8_t tr[DSA_TRBYTES],
                      polyvecl *s1, polyveck *s2, polyveck *t0,
                      const uint8_t sk[DSA_API_SECRET_KEY_SIZE]) {
    const uint8_t *p = sk;
    memcpy(rho, p, DSA_SEEDBYTES); p += DSA_SEEDBYTES;
    memcpy(key, p, DSA_SEEDBYTES); p += DSA_SEEDBYTES;
    memcpy(tr,  p, DSA_TRBYTES);   p += DSA_TRBYTES;
    for (unsigned i = 0; i < DSA_L; i++) { polyeta_unpack(&s1->vec[i], p); p += DSA_POLYETA_PACKEDBYTES; }
    for (unsigned i = 0; i < DSA_K; i++) { polyeta_unpack(&s2->vec[i], p); p += DSA_POLYETA_PACKEDBYTES; }
    for (unsigned i = 0; i < DSA_K; i++) { polyt0_unpack(&t0->vec[i], p);  p += DSA_POLYT0_PACKEDBYTES; }
}

/**
 * @brief Packs the signature as @c c_tilde || pack(z) || encode(h).
 *
 * The hint @c h is encoded as a list of (up to @c omega) "1-positions"
 * concatenated across the k polys, with running offsets stored in the
 * trailing @c k bytes — this is the run-length encoding from FIPS 204.
 */
static void pack_sig(uint8_t sig[DSA_API_SIGNATURE_SIZE],
                     const uint8_t c[DSA_C_TILDE_BYTES],
                     const polyvecl *z, const polyveck *h) {
    memcpy(sig, c, DSA_C_TILDE_BYTES);
    sig += DSA_C_TILDE_BYTES;
    for (unsigned i = 0; i < DSA_L; i++) { polyz_pack(sig, &z->vec[i]); sig += DSA_POLYZ_PACKEDBYTES; }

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
 * @brief Inverse of @c pack_sig. Returns -1 on malformed hint encoding.
 *
 * The hint encoding has narrow validity: positions must be sorted
 * within each poly and the offsets monotonic, otherwise we reject up
 * front before attempting any expensive arithmetic.
 */
static int unpack_sig(uint8_t c[DSA_C_TILDE_BYTES],
                      polyvecl *z, polyveck *h,
                      const uint8_t sig[DSA_API_SIGNATURE_SIZE]) {
    memcpy(c, sig, DSA_C_TILDE_BYTES);
    sig += DSA_C_TILDE_BYTES;
    for (unsigned i = 0; i < DSA_L; i++) { polyz_unpack(&z->vec[i], sig); sig += DSA_POLYZ_PACKEDBYTES; }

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
static void polyvec_matrix_expand(polyvecl mat[DSA_K], const uint8_t rho[DSA_SEEDBYTES]) {
    uint8_t input[DSA_SEEDBYTES + 2];
    memcpy(input, rho, DSA_SEEDBYTES);
    for (unsigned i = 0; i < DSA_K; i++) {
        for (unsigned j = 0; j < DSA_L; j++) {
            input[DSA_SEEDBYTES + 0] = (uint8_t)j;
            input[DSA_SEEDBYTES + 1] = (uint8_t)i;
            poly_uniform(&mat[i].vec[j], input);
        }
    }
}

/**
 * @brief Computes @c t = A * v in NTT domain (one inner product per row of A).
 */
static void polyvec_matrix_pointwise_montgomery(polyveck *t, const polyvecl mat[DSA_K],
                                                const polyvecl *v, poly *acc_t) {
    for (unsigned i = 0; i < DSA_K; i++) polyvecl_pointwise_acc_montgomery(&t->vec[i], &mat[i], v, acc_t);
}

/* ========================================================================
 *  Public API & Explicit Katman-1 Workspaces (B09)
 * ====================================================================== */

typedef struct {
    mpq_keccak_ctx ctx;
    polyvecl s1;
    polyvecl s1hat;
    polyveck s2;
    polyveck t;
    polyveck t0;
    poly acc_t;
    uint8_t expanded[128];
    uint8_t tr[DSA_TRBYTES];
    uint8_t input[DSA_SEEDBYTES + 2];
} mldsa_keypair_ws;

static void keypair_derand_with_ws(uint8_t pk[DSA_API_PUBLIC_KEY_SIZE],
                                   uint8_t sk[DSA_API_SECRET_KEY_SIZE],
                                   const uint8_t seed[32],
                                   mldsa_keypair_ws *ws) {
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

    polyvecl mat[DSA_K];
    polyvec_matrix_expand(mat, rho_p);

    polyvecl_uniform_eta(&ws->s1, rhoprime_p, 0);
    polyveck_uniform_eta(&ws->s2, rhoprime_p, DSA_L);

    ws->s1hat = ws->s1;
    polyvecl_ntt(&ws->s1hat);

    polyvec_matrix_pointwise_montgomery(&ws->t, mat, &ws->s1hat, &ws->acc_t);
    polyveck_reduce(&ws->t);
    polyveck_invntt_tomont(&ws->t);

    polyveck_add(&ws->t, &ws->t, &ws->s2);
    polyveck_caddq(&ws->t);

    polyveck t1;
    polyveck_power2round(&t1, &ws->t0, &ws->t);

    pack_pk(pk, rho_p, &t1);

    mpq_shake256_init(&ws->ctx);
    mpq_keccak_public_unwiped(&ws->ctx);
    mpq_shake256_absorb(&ws->ctx, pk, DSA_API_PUBLIC_KEY_SIZE);
    mpq_shake256_finalize(&ws->ctx);
    mpq_shake256_squeeze(&ws->ctx, ws->tr, sizeof(ws->tr));

    pack_sk(sk, rho_p, key_p, ws->tr, &ws->s1, &ws->s2, &ws->t0);
    minipq_zeroize(ws, sizeof(*ws));
}

/**
 * @brief Deterministic key generation from a 32-byte seed.
 */
MPQ_INTERNAL void DSA_FN_KEYPAIR_DERAND(uint8_t pk[DSA_API_PUBLIC_KEY_SIZE],
                           uint8_t sk[DSA_API_SECRET_KEY_SIZE],
                           const uint8_t seed[32]) {
    mldsa_keypair_ws ws;
    keypair_derand_with_ws(pk, sk, seed, &ws);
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
 * sign_derand_with_ws unconditionally zeroes the entire workspace prior to
 * returning on both rc == 0 and rc == -1.
 */
typedef struct {
    mpq_keccak_ctx ks;
    mldsa_challenge_ws chal;
    polyvecl s1hat;
    polyveck s2hat;
    polyveck t0hat;
    polyvecl y;
    polyvecl z;
    polyvecl cs1;
    polyveck w;
    polyveck w1;
    polyveck w0;
    polyveck tmpk;
    polyveck h;
    poly cp;
    poly acc_t;
    uint8_t rho[DSA_SEEDBYTES];
    uint8_t key[DSA_SEEDBYTES];
    uint8_t tr[DSA_TRBYTES];
    uint8_t mu[64];
    uint8_t rhoprime[64];
    uint8_t w1_packed[DSA_K * DSA_POLYW1_PACKEDBYTES];
    uint8_t c_tilde[DSA_C_TILDE_BYTES];
} mldsa_sign_ws;

static int sign_derand_with_ws(uint8_t sig[DSA_API_SIGNATURE_SIZE],
                               const uint8_t *msg, size_t msg_len,
                               const uint8_t *ctx_str, size_t ctx_len,
                               const uint8_t sk[DSA_API_SECRET_KEY_SIZE],
                               const uint8_t rnd[32],
                               int max_attempts,
                               mldsa_sign_ws *ws) {
    if (ctx_len > 255)
        return -1;

    unpack_sk(ws->rho, ws->key, ws->tr, &ws->s1hat, &ws->s2hat, &ws->t0hat, sk);
    compute_mu(ws->mu, ws->tr, ctx_str, ctx_len, msg, msg_len);

    /* rhoprime = H(K || rnd || mu); wipe raw K immediately after derivation. */
    mpq_shake256_init(&ws->ks);
    mpq_shake256_absorb(&ws->ks, ws->key, DSA_SEEDBYTES);
    mpq_shake256_absorb(&ws->ks, rnd, 32);
    mpq_shake256_absorb(&ws->ks, ws->mu, sizeof(ws->mu));
    mpq_shake256_finalize(&ws->ks);
    mpq_shake256_squeeze(&ws->ks, ws->rhoprime, sizeof(ws->rhoprime));
    minipq_zeroize(ws->key, sizeof(ws->key));
    minipq_zeroize(&ws->ks, sizeof(ws->ks));

    polyvecl mat[DSA_K];
    polyvec_matrix_expand(mat, ws->rho);

    polyvecl_ntt(&ws->s1hat);
    polyveck_ntt(&ws->s2hat);
    polyveck_ntt(&ws->t0hat);

    int rc = -1;
    uint16_t kappa = 0;
    for (int attempt = 0; attempt < max_attempts; attempt++) {
        polyvecl_uniform_gamma1(&ws->y, ws->rhoprime, kappa);
        kappa++;

        ws->z = ws->y;
        polyvecl_ntt(&ws->z);

        polyvec_matrix_pointwise_montgomery(&ws->w, mat, &ws->z, &ws->acc_t);
        polyveck_reduce(&ws->w);
        polyveck_invntt_tomont(&ws->w);
        polyveck_caddq(&ws->w);

        polyveck_decompose(&ws->w1, &ws->w0, &ws->w);

        for (unsigned i = 0; i < DSA_K; i++) {
            polyw1_pack(ws->w1_packed + i * DSA_POLYW1_PACKEDBYTES, &ws->w1.vec[i]);
        }

        mpq_shake256_init(&ws->ks);
        mpq_shake256_absorb(&ws->ks, ws->mu, sizeof(ws->mu));
        mpq_shake256_absorb(&ws->ks, ws->w1_packed, sizeof(ws->w1_packed));
        mpq_shake256_finalize(&ws->ks);
        mpq_shake256_squeeze(&ws->ks, ws->c_tilde, sizeof(ws->c_tilde));
        minipq_zeroize(&ws->ks, sizeof(ws->ks));

        poly_challenge_with_ws(&ws->cp, ws->c_tilde, 1, &ws->chal);
        poly_ntt(&ws->cp);

        polyvecl_pointwise_poly_montgomery(&ws->cs1, &ws->cp, &ws->s1hat);
        polyvecl_invntt_tomont(&ws->cs1);
        polyvecl_add(&ws->z, &ws->y, &ws->cs1);
        polyvecl_reduce(&ws->z);
        /* Evaluate z, r0, ct0, and make_hint uniformly within an attempt
         * without short-circuit branches. After polyveck_reduce, |w0[i]| <= 6283009
         * and |tmpk[i]| <= 6283009, so w0 + tmpk stays within |a0| <= 12566018 << INT32_MAX
         * even if an earlier check failed; only on an accepted attempt (!bad) is
         * the public signature packed and the loop exited. */
        uint32_t bad = (uint32_t)polyvecl_chknorm(&ws->z, DSA_GAMMA1 - DSA_BETA);

        polyveck_pointwise_poly_montgomery(&ws->tmpk, &ws->cp, &ws->s2hat);
        polyveck_invntt_tomont(&ws->tmpk);
        polyveck_sub(&ws->w0, &ws->w0, &ws->tmpk);
        polyveck_reduce(&ws->w0);
        bad |= (uint32_t)polyveck_chknorm(&ws->w0, DSA_GAMMA2 - DSA_BETA);

        polyveck_pointwise_poly_montgomery(&ws->tmpk, &ws->cp, &ws->t0hat);
        polyveck_invntt_tomont(&ws->tmpk);
        polyveck_reduce(&ws->tmpk);
        bad |= (uint32_t)polyveck_chknorm(&ws->tmpk, DSA_GAMMA2);

        polyveck_add(&ws->w0, &ws->w0, &ws->tmpk);
        unsigned ones = polyveck_make_hint(&ws->h, &ws->w0, &ws->w1);
        bad |= ((uint32_t)DSA_OMEGA - (uint32_t)ones) >> 31;
        bad = mpq_ct_barrier_u32(bad);

        if (!bad) {
            pack_sig(sig, ws->c_tilde, &ws->z, &ws->h);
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
    mldsa_sign_ws ws;
    return sign_derand_with_ws(sig, msg, msg_len, ctx_str, ctx_len, sk, rnd, 1000, &ws);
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
    polyveck t1;
    unpack_pk(rho, &t1, pk);

    uint8_t c_tilde[DSA_C_TILDE_BYTES];
    polyvecl z;
    polyveck h;
    if (unpack_sig(c_tilde, &z, &h, sig) != 0) return -1;
    if (polyvecl_chknorm(&z, DSA_GAMMA1 - DSA_BETA)) return -1;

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
    compute_mu(mu, tr, ctx_str, ctx_len, msg, msg_len);

    poly cp;
    poly_challenge(&cp, c_tilde, 0);

    polyvecl mat[DSA_K];
    polyvec_matrix_expand(mat, rho);

    polyvecl_ntt(&z);
    polyveck w1;
    poly acc_t;
    polyvec_matrix_pointwise_montgomery(&w1, mat, &z, &acc_t);

    poly_ntt(&cp);
    polyveck_shiftl(&t1);
    polyveck_ntt(&t1);
    polyveck ct1;
    polyveck_pointwise_poly_montgomery(&ct1, &cp, &t1);

    polyveck_sub(&w1, &w1, &ct1);
    polyveck_reduce(&w1);
    polyveck_invntt_tomont(&w1);
    polyveck_caddq(&w1);
    polyveck_use_hint(&w1, &w1, &h);

    uint8_t w1_packed[DSA_K * DSA_POLYW1_PACKEDBYTES];
    for (unsigned i = 0; i < DSA_K; i++) polyw1_pack(w1_packed + i * DSA_POLYW1_PACKEDBYTES, &w1.vec[i]);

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

#endif /* MINIPQ_MLDSA_IMPL_H */
