/**
 * @file mldsa_core.h
 * @brief Parameter-independent ML-DSA (FIPS 204) ring arithmetic, NTT,
 *        sampling, t0/t1 bitpacking and mu hashing primitives.
 *
 * Shared internal core included by @c mldsa_impl.h. Contains only
 * definitions that are identical across all FIPS 204 ML-DSA parameter sets
 * (ring R_q = Z_q[X]/(X^256 + 1) with q = 8380417, d = 13).
 */
#ifndef MINIPQ_MLDSA_CORE_H
#define MINIPQ_MLDSA_CORE_H

#include <string.h>

#include "internal/ct.h"
#include "internal/keccak.h"
#include "internal/internal.h"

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
typedef struct { int32_t coeffs[DSA_N]; } poly;

/**
 * @brief NTT zetas in Montgomery domain.
 *
 * @c ZETAS[0] is 0. The formula does not hold at i = 0, and that entry
 * is not read: forward NTT starts at @c ZETAS[1] (@c ++k from 0),
 * inverse NTT stops at @c ZETAS[1]. For all other indices:
 * @c ZETAS[i] = zeta^BitRev8(i) * R mod q (signed in [-q/2, q/2))
 * with zeta = 1753 (a primitive 512-th root of unity mod q) and
 * R = 2^32 (the Montgomery radix used by the NTT here).
 */
static const int32_t ZETAS[256] = {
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
static int32_t montgomery_reduce(int64_t a) {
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
static int32_t reduce32(int32_t a) {
    int32_t t = (a + (1 << 22)) >> 23;
    t = a - t * DSA_Q;
    return t;
}

/**
 * @brief Adds q to negative values: maps signed [-q+1, q-1] to [0, q).
 */
static int32_t caddq(int32_t a) {
    uint32_t mask = 0u - ((uint32_t)a >> 31);
    return (int32_t)((uint32_t)a + (mask & (uint32_t)DSA_Q));
}

/**
 * @brief Splits @p a as a = a1 * 2^d + a0 with |a0| <= 2^(d-1).
 *
 * @return The high part a1; @p *a0 receives the low part.
 */
static int32_t power2round(int32_t a, int32_t *a0) {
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
static void poly_ntt(poly *a) {
    unsigned int len, start, j, k = 0;
    int32_t zeta, t;
    for (len = 128; len > 0; len >>= 1) {
        for (start = 0; start < DSA_N; start = j + len) {
            zeta = ZETAS[++k];
            for (j = start; j < start + len; j++) {
                t = montgomery_reduce((int64_t)zeta * a->coeffs[j + len]);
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
static void poly_invntt_tomont(poly *a) {
    unsigned int len, start, j, k = 256;
    int32_t t, zeta;
    const int32_t f = 41978; /* mont^2 / 256 */
    for (len = 1; len < DSA_N; len <<= 1) {
        for (start = 0; start < DSA_N; start = j + len) {
            zeta = -ZETAS[--k];
            for (j = start; j < start + len; j++) {
                t = a->coeffs[j];
                a->coeffs[j]       = t + a->coeffs[j + len];
                a->coeffs[j + len] = t - a->coeffs[j + len];
                a->coeffs[j + len] = montgomery_reduce((int64_t)zeta * a->coeffs[j + len]);
            }
        }
    }
    for (j = 0; j < DSA_N; j++) {
        a->coeffs[j] = montgomery_reduce((int64_t)f * a->coeffs[j]);
    }
}

/**
 * @brief Pointwise multiplication in NTT domain (Montgomery form).
 */
static void poly_pointwise_montgomery(poly *c, const poly *a, const poly *b) {
    for (unsigned i = 0; i < DSA_N; i++) {
        c->coeffs[i] = montgomery_reduce((int64_t)a->coeffs[i] * b->coeffs[i]);
    }
}

/* ========================================================================
 *  Polynomial arithmetic and bound checks
 *
 *  Operations here mostly do not reduce coefficients; the caller is
 *  expected to call @c poly_reduce / @c poly_caddq when canonical form
 *  is needed (e.g. before packing or norm checks).
 * ====================================================================== */

static void poly_add(poly *c, const poly *a, const poly *b) {
    for (unsigned i = 0; i < DSA_N; i++) c->coeffs[i] = a->coeffs[i] + b->coeffs[i];
}
static void poly_sub(poly *c, const poly *a, const poly *b) {
    for (unsigned i = 0; i < DSA_N; i++) c->coeffs[i] = a->coeffs[i] - b->coeffs[i];
}
static void poly_shiftl(poly *a) {
    for (unsigned i = 0; i < DSA_N; i++) a->coeffs[i] <<= DSA_D;
}
static void poly_reduce(poly *a) {
    for (unsigned i = 0; i < DSA_N; i++) a->coeffs[i] = reduce32(a->coeffs[i]);
}
static void poly_caddq(poly *a) {
    for (unsigned i = 0; i < DSA_N; i++) a->coeffs[i] = caddq(a->coeffs[i]);
}

/**
 * @brief Returns 1 if any |coefficient| >= @p bound, else 0.
 *
 * Used in the rejection-sampling step of signing to enforce the norm
 * constraints on @c z, @c r0 and @c ct0.
 */
static int poly_chknorm(const poly *a, int32_t bound) {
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

static void poly_power2round(poly *a1, poly *a0, const poly *a) {
    for (unsigned i = 0; i < DSA_N; i++) {
        a1->coeffs[i] = power2round(a->coeffs[i], &a0->coeffs[i]);
    }
}

/* ========================================================================
 *  Parameter-independent sampling and bitpacking (A, t0, t1, mu)
 * ====================================================================== */

/**
 * @brief Rejection-samples uniform-mod-q 23-bit values from a SHAKE stream.
 */
static unsigned rej_uniform(int32_t *a, unsigned len, const uint8_t *buf, unsigned buflen) {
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
static void poly_uniform(poly *a, const uint8_t seed[34]) {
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
        unsigned got = rej_uniform(a->coeffs + ctr, DSA_N - ctr, buf, have);
        ctr += got;
        off = have - (have / 3) * 3;
        for (unsigned i = 0; i < off; i++) buf[i] = buf[(have / 3) * 3 + i];
    }
}

/**
 * @brief Packs a polynomial of t0 coefficients (13 bits each).
 */
static void polyt0_pack(uint8_t r[DSA_POLYT0_PACKEDBYTES], const poly *a) {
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

static void polyt0_unpack(poly *r, const uint8_t a[DSA_POLYT0_PACKEDBYTES]) {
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

static void polyt1_pack(uint8_t r[DSA_POLYT1_PACKEDBYTES], const poly *a) {
    for (unsigned i = 0; i < DSA_N / 4; i++) {
        r[5*i + 0] = (uint8_t)(a->coeffs[4*i + 0]);
        r[5*i + 1] = (uint8_t)((a->coeffs[4*i + 0] >> 8) | (a->coeffs[4*i + 1] << 2));
        r[5*i + 2] = (uint8_t)((a->coeffs[4*i + 1] >> 6) | (a->coeffs[4*i + 2] << 4));
        r[5*i + 3] = (uint8_t)((a->coeffs[4*i + 2] >> 4) | (a->coeffs[4*i + 3] << 6));
        r[5*i + 4] = (uint8_t)(a->coeffs[4*i + 3] >> 2);
    }
}

static void polyt1_unpack(poly *r, const uint8_t a[DSA_POLYT1_PACKEDBYTES]) {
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
static void compute_mu(uint8_t mu[64], const uint8_t tr[64], const uint8_t *ctx, size_t ctx_len,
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

#endif /* MINIPQ_MLDSA_CORE_H */
