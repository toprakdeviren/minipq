/*
 * Private ML-KEM arithmetic, encoding, and sampling primitives.
 * Shared by the parameter-set implementation template.
 */

#ifndef MINIPQ_MLKEM_CORE_H
#define MINIPQ_MLKEM_CORE_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include "internal/ct.h"
#include "internal/keccak.h"
#include "internal/internal.h"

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
} poly;

/**
 * @brief NTT twiddle factors in Montgomery domain.
 *
 * @c ZETAS[i] = zeta^BitRev7(i) * R mod q, signed in [-q/2, q/2),
 * with zeta = 17 and R = 2^16 (the Montgomery radix).
 */
static const int16_t ZETAS[128] = {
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
 * Used to bring partial products of NTT butterflies and basemul back
 * into a manageable range.
 *
 * @param a 32-bit signed integer to reduce.
 */
static int16_t montgomery_reduce(int32_t a) {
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
static int16_t barrett_reduce(int16_t a) {
    /* Precomputed floor((2^26 + q/2) / q); avoids division even at -O0. */
    const int16_t v = 20159;
    int16_t t = (int16_t)(((int32_t)v * a + (1 << 25)) >> 26);
    return (int16_t)(a - (int32_t)t * KEM_Q);
}

/**
 * @brief Maps a signed coefficient in [-q+1, q-1] to its canonical
 *        unsigned representative in [0, q).
 */
static uint16_t to_unsigned(int16_t a) {
    int16_t t = (int16_t)(a + (((int16_t)(a >> 15)) & KEM_Q));
    return (uint16_t)t;
}

/* Exact compression for canonical coefficients u in [0, q).
 * Division-free reciprocal arithmetic.
 */

static inline uint16_t compress_d1(uint16_t u) {
    return (uint16_t)(
        (((uint64_t)(((uint32_t)u << 1) + 1664u)
          * 315u) >> 20) & 1u);
}

static inline uint16_t compress_d4(uint16_t u) {
    return (uint16_t)(
        (((uint64_t)(((uint32_t)u << 4) + 1664u)
          * 315u) >> 20) & 15u);
}

static inline uint16_t compress_d10(uint16_t u) {
    return (uint16_t)(
        (((uint64_t)(((uint32_t)u << 10) + 1664u)
          * 161271u) >> 29) & 0x3ffu);
}

static inline uint16_t compress_d5(uint16_t u) {
    return (uint16_t)(
        (((uint64_t)(((uint32_t)u << 5) + 1664u)
          * 315u) >> 20) & 0x1fu);
}

static inline uint16_t compress_d11(uint16_t u) {
    return (uint16_t)(
        (((uint64_t)(((uint32_t)u << 11) + 1664u)
          * 161271u) >> 29) & 0x7ffu);
}

/* Decompression for d-bit values in [0, 2^d).
 * Exact rounded multiplication by q / 2^d.
 */

static inline int16_t decompress_d4(uint16_t t) {
    return (int16_t)(((uint32_t)t * KEM_Q + 8u) >> 4);
}

static inline int16_t decompress_d5(uint16_t t) {
    return (int16_t)(((uint32_t)t * KEM_Q + 16u) >> 5);
}

static inline int16_t decompress_d10(uint16_t t) {
    return (int16_t)(((uint32_t)t * KEM_Q + 512u) >> 10);
}

static inline int16_t decompress_d11(uint16_t t) {
    return (int16_t)(((uint32_t)t * KEM_Q + 1024u) >> 11);
}

/* Fixed-width little-endian bit packing.
 * Input values must fit within the specified bit width.
 * Unpacking returns values masked to that width.
 */

static inline void pack_d4(
    uint8_t r[1],
    const uint16_t t[2]
) {
    r[0] = (uint8_t)(t[0] | (t[1] << 4));
}

static inline void unpack_d4(
    uint16_t t[2],
    const uint8_t a[1]
) {
    t[0] = (uint16_t)(a[0] & 15u);
    t[1] = (uint16_t)(a[0] >> 4);
}

static inline void pack_d10(
    uint8_t r[5],
    const uint16_t t[4]
) {
    r[0] = (uint8_t)t[0];
    r[1] = (uint8_t)((t[0] >> 8) | (t[1] << 2));
    r[2] = (uint8_t)((t[1] >> 6) | (t[2] << 4));
    r[3] = (uint8_t)((t[2] >> 4) | (t[3] << 6));
    r[4] = (uint8_t)(t[3] >> 2);
}

static inline void unpack_d10(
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

static inline void pack_d5(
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

static inline void unpack_d5(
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

static inline void pack_d11(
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

static inline void unpack_d11(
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
 *  pointwise base-case multiply (see @c basemul).
 * ====================================================================== */

/**
 * @brief In-place forward NTT.
 *
 * Cooley-Tukey decimation-in-time butterflies, scanning layers from
 * @c len = 128 down to 2.
 */
static void poly_ntt(poly *r) {
    unsigned k = 1;

    for (unsigned len = 128; len >= 2; len >>= 1) {
        unsigned j;

        for (unsigned start = 0; start < KEM_N; start = j + len) {
            const int16_t zeta = ZETAS[k++];

            for (j = start; j < start + len; j++) {
                const int16_t t = montgomery_reduce(
                    (int32_t)zeta * r->coeffs[j + len]
                );

                r->coeffs[j + len] = (int16_t)(r->coeffs[j] - t);
                r->coeffs[j] = (int16_t)(r->coeffs[j] + t);
            }
        }
    }

    for (unsigned j = 0; j < KEM_N; j++) {
        r->coeffs[j] = barrett_reduce(r->coeffs[j]);
    }
}

/**
 * @brief In-place inverse NTT, leaving the result multiplied by R (Montgomery).
 *
 * Final scaling uses R^2 / 128 modulo q. Montgomery reduction
 * supplies the inverse-transform normalization and leaves one factor R.
 */
static void poly_invntt_tomont(poly *r) {
    unsigned int start, len, j, k;
    int16_t t, zeta;
    const int16_t f = 1441; /* mont^2 / 128 */

    k = 127;
    for (len = 2; len <= 128; len <<= 1) {
        for (start = 0; start < KEM_N; start = j + len) {
            zeta = ZETAS[k--];
            for (j = start; j < start + len; j++) {
                t = r->coeffs[j];
                r->coeffs[j]       = barrett_reduce((int16_t)(t + r->coeffs[j + len]));
                r->coeffs[j + len] = (int16_t)(r->coeffs[j + len] - t);
                r->coeffs[j + len] = montgomery_reduce((int32_t)zeta * r->coeffs[j + len]);
            }
        }
    }

    for (j = 0; j < KEM_N; j++) {
        r->coeffs[j] = montgomery_reduce((int32_t)f * r->coeffs[j]);
    }
}

/**
 * @brief Base-case NTT multiplication on a single Z_q[X]/(X^2 - zeta) factor.
 *
 * Computes @c (a0 + a1*X) * (b0 + b1*X) mod (X^2 - zeta), divided by R
 * because of the Montgomery reduction. The output remains in NTT form
 * with the corresponding Montgomery scaling.
 */
static void basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta) {
    r[0] = montgomery_reduce((int32_t)a[1] * b[1]);
    r[0] = montgomery_reduce((int32_t)r[0] * zeta);
    r[0] = (int16_t)(r[0] + montgomery_reduce((int32_t)a[0] * b[0]));
    r[1] = montgomery_reduce((int32_t)a[0] * b[1]);
    r[1] = (int16_t)(r[1] + montgomery_reduce((int32_t)a[1] * b[0]));
}

/**
 * @brief Pointwise multiplication of two polynomials in NTT form.
 *
 * Iterates over the 128 quadratic factors, alternating @c +zeta and
 * @c -zeta so that adjacent base-case multiplications operate on
 * conjugate factors (X^2 - zeta) and (X^2 + zeta).
 */
static void poly_basemul_acc(poly *r, const poly *a, const poly *b) {
    for (unsigned i = 0; i < KEM_N / 4; i++) {
        basemul(&r->coeffs[4 * i],     &a->coeffs[4 * i],     &b->coeffs[4 * i],      ZETAS[64 + i]);
        basemul(&r->coeffs[4 * i + 2], &a->coeffs[4 * i + 2], &b->coeffs[4 * i + 2], (int16_t)(-ZETAS[64 + i]));
    }
}

/* ========================================================================
 *  Polynomial arithmetic
 * ====================================================================== */

/**
 * @brief r = a + b (coefficient-wise, no reduction).
 */
static void poly_add(poly *r, const poly *a, const poly *b) {
    for (unsigned i = 0; i < KEM_N; i++) {
        r->coeffs[i] = (int16_t)(a->coeffs[i] + b->coeffs[i]);
    }
}

/**
 * @brief r = a - b (coefficient-wise, no reduction).
 */
static void poly_sub(poly *r, const poly *a, const poly *b) {
    for (unsigned i = 0; i < KEM_N; i++) {
        r->coeffs[i] = (int16_t)(a->coeffs[i] - b->coeffs[i]);
    }
}

/**
 * @brief Reduces every coefficient via Barrett.
 */
static void poly_reduce(poly *r) {
    for (unsigned i = 0; i < KEM_N; i++) {
        r->coeffs[i] = barrett_reduce(r->coeffs[i]);
    }
}

/**
 * @brief Multiplies each coefficient by R = 2^16 mod q (enters Montgomery domain).
 *
 * Done by multiplying with @c R^2 mod q = 1353 and applying one
 * Montgomery reduction.
 */
static void poly_tomont(poly *r) {
    const int16_t f = 1353; /* 2^32 mod q */
    for (unsigned i = 0; i < KEM_N; i++) {
        r->coeffs[i] = montgomery_reduce((int32_t)r->coeffs[i] * f);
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
static void poly_tobytes(uint8_t r[KEM_POLYBYTES], const poly *a) {
    for (unsigned i = 0; i < KEM_N / 2; i++) {
        uint16_t t0 = to_unsigned(a->coeffs[2 * i + 0]);
        uint16_t t1 = to_unsigned(a->coeffs[2 * i + 1]);
        r[3 * i + 0] = (uint8_t)(t0);
        r[3 * i + 1] = (uint8_t)((t0 >> 8) | (t1 << 4));
        r[3 * i + 2] = (uint8_t)(t1 >> 4);
    }
}

/**
 * @brief Decodes 12-bit coefficients without checking their canonical range.
 */
static void poly_frombytes(poly *r, const uint8_t a[KEM_POLYBYTES]) {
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
static void poly_frommsg(poly *r, const uint8_t msg[KEM_SYMBYTES]) {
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
 * @brief Inverse of @c poly_frommsg: recovers a 32-byte message from a poly.
 *
 * Each coefficient is rounded to its nearest message bit; the
 * Module-LWE noise budget permits correct decoding with overwhelming
 * probability for honestly generated ciphertexts.
 */
static void poly_tomsg(uint8_t msg[KEM_SYMBYTES], const poly *a) {
    for (unsigned i = 0; i < KEM_N / 8; i++) {
        msg[i] = 0;
        for (unsigned j = 0; j < 8; j++) {
            uint16_t t = to_unsigned(a->coeffs[8 * i + j]);
            t = compress_d1(t);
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
 * @brief Samples a poly from CBD with eta = 2.
 *
 * Consumes 4 input bytes per 8 output coefficients (2 * eta * N / 8
 * bytes total).
 */
static void poly_cbd2(poly *r, const uint8_t buf[2 * KEM_N / 4]) {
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
 * @brief Samples a poly from CBD with eta = 3.
 *
 * Consumes 3 input bytes per 4 output coefficients
 * (192 bytes for a 256-coefficient polynomial).
 */
static inline void poly_cbd3(
    poly *r,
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
static void prf_eta(uint8_t *out, size_t outlen, const uint8_t key[KEM_SYMBYTES], uint8_t nonce) {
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
static unsigned int rej_uniform(int16_t *r, unsigned len, const uint8_t *buf, unsigned buflen) {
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

#endif /* MINIPQ_MLKEM_CORE_H */
