// ReSharper disable CppNonInlineFunctionDefinitionInHeaderFile

/*
 * This is a parameterized implementation template, not a public header.
 * Each including translation unit defines its own external API symbols.
 * External function definitions are intentional.
 *
 * Include once per translation unit after defining the parameter set
 * and public API aliases. ML-KEM-512, ML-KEM-768, and ML-KEM-1024 are enabled.
 */
#ifndef MINIPQ_MLKEM_IMPL_H
#define MINIPQ_MLKEM_IMPL_H

#include "mlkem_core.h"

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
    poly vec[KEM_K];
} polyvec;

/* ========================================================================
 *  Polyvec helpers (poly arithmetic lifted to k-vectors)
 * ====================================================================== */

static void polyvec_add(polyvec *r, const polyvec *a, const polyvec *b) {
    for (unsigned i = 0; i < KEM_K; i++) {
        poly_add(&r->vec[i], &a->vec[i], &b->vec[i]);
    }
}

static void polyvec_ntt(polyvec *r) {
    for (unsigned i = 0; i < KEM_K; i++) {
        poly_ntt(&r->vec[i]);
    }
}

static void polyvec_invntt_tomont(polyvec *r) {
    for (unsigned i = 0; i < KEM_K; i++) {
        poly_invntt_tomont(&r->vec[i]);
    }
}

static void polyvec_reduce(polyvec *r) {
    for (unsigned i = 0; i < KEM_K; i++) {
        poly_reduce(&r->vec[i]);
    }
}

/**
 * @brief Inner product in NTT domain: r = sum_i a[i] * b[i] (in Montgomery form).
 */
static void polyvec_basemul_acc_montgomery(poly *r, const polyvec *a, const polyvec *b) {
    poly t;
    poly_basemul_acc(r, &a->vec[0], &b->vec[0]);
    for (unsigned i = 1; i < KEM_K; i++) {
        poly_basemul_acc(&t, &a->vec[i], &b->vec[i]);
        for (unsigned j = 0; j < KEM_N; j++) {
            r->coeffs[j] = (int16_t)(r->coeffs[j] + t.coeffs[j]);
        }
    }
    poly_reduce(r);
    minipq_zeroize(&t, sizeof t);
}

/* ========================================================================
 *  Compression / decompression of ciphertext components
 *
 *  Compress_d(x) = round(x * 2^d / q), Decompress_d(y) = round(y * q / 2^d).
 *  The ciphertext widths are selected by KEM_DU and KEM_DV.
 * ====================================================================== */

/**
 * @brief Compresses a poly with d = KEM_DV (used for the ciphertext component v).
 */
static void poly_compress_dv(
    uint8_t r[KEM_POLYCOMPRESSEDBYTES],
    const poly *a
) {
#if KEM_DV == 4
    uint16_t t[2];

    for (unsigned i = 0; i < KEM_N / 2; i++) {
        t[0] = compress_d4(
            to_unsigned(a->coeffs[2 * i + 0]));

        t[1] = compress_d4(
            to_unsigned(a->coeffs[2 * i + 1]));

        pack_d4(r + i, t);
    }
#elif KEM_DV == 5
    uint16_t t[8];

    for (unsigned i = 0; i < KEM_N / 8; i++) {
        for (unsigned m = 0; m < 8; m++) {
            t[m] = compress_d5(to_unsigned(a->coeffs[8 * i + m]));
        }
        pack_d5(r + 5 * i, t);
    }
#else
#error "Unsupported KEM_DV"
#endif
}

/**
 * @brief Decompresses the packed ciphertext component v (lossy reconstruction).
 */
static void poly_decompress_dv(
    poly *r,
    const uint8_t a[KEM_POLYCOMPRESSEDBYTES]
) {
#if KEM_DV == 4
    uint16_t t[2];

    for (unsigned i = 0; i < KEM_N / 2; i++) {
        unpack_d4(t, a + i);

        r->coeffs[2 * i + 0] = decompress_d4(t[0]);
        r->coeffs[2 * i + 1] = decompress_d4(t[1]);
    }
#elif KEM_DV == 5
    uint16_t t[8];

    for (unsigned i = 0; i < KEM_N / 8; i++) {
        unpack_d5(t, a + 5 * i);
        for (unsigned m = 0; m < 8; m++) {
            r->coeffs[8 * i + m] = decompress_d5(t[m]);
        }
    }
#else
#error "Unsupported KEM_DV"
#endif
}

/**
 * @brief Compresses a polyvec with d = KEM_DU (used for the ciphertext component u).
 */
static void polyvec_compress_du(
    uint8_t r[KEM_POLYVECCOMPRESSEDBYTES],
    const polyvec *a
) {
#if KEM_DU == 10
    uint16_t t[4];

    for (unsigned i = 0; i < KEM_K; i++) {
        for (unsigned j = 0; j < KEM_N / 4; j++) {
            for (unsigned m = 0; m < 4; m++) {
                uint16_t u = to_unsigned(a->vec[i].coeffs[4 * j + m]);
                t[m] = compress_d10(u);
            }
            pack_d10(r, t);
            r += 5;
        }
    }
#elif KEM_DU == 11
    uint16_t t[8];

    for (unsigned i = 0; i < KEM_K; i++) {
        for (unsigned j = 0; j < KEM_N / 8; j++) {
            for (unsigned m = 0; m < 8; m++) {
                uint16_t u = to_unsigned(a->vec[i].coeffs[8 * j + m]);
                t[m] = compress_d11(u);
            }
            pack_d11(r, t);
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
static void polyvec_decompress_du(
    polyvec *r,
    const uint8_t a[KEM_POLYVECCOMPRESSEDBYTES]
) {
#if KEM_DU == 10
    uint16_t t[4];

    for (unsigned i = 0; i < KEM_K; i++) {
        for (unsigned j = 0; j < KEM_N / 4; j++) {
            unpack_d10(t, a);
            for (unsigned m = 0; m < 4; m++) {
                r->vec[i].coeffs[4 * j + m] = decompress_d10(t[m]);
            }
            a += 5;
        }
    }
#elif KEM_DU == 11
    uint16_t t[8];

    for (unsigned i = 0; i < KEM_K; i++) {
        for (unsigned j = 0; j < KEM_N / 8; j++) {
            unpack_d11(t, a);
            for (unsigned m = 0; m < 8; m++) {
                r->vec[i].coeffs[8 * j + m] = decompress_d11(t[m]);
            }
            a += 11;
        }
    }
#else
#error "Unsupported KEM_DU"
#endif
}

static void polyvec_tobytes(uint8_t r[KEM_POLYVECBYTES], const polyvec *a) {
    for (unsigned i = 0; i < KEM_K; i++) {
        poly_tobytes(r + i * KEM_POLYBYTES, &a->vec[i]);
    }
}

static void polyvec_frombytes(polyvec *r, const uint8_t a[KEM_POLYVECBYTES]) {
    for (unsigned i = 0; i < KEM_K; i++) {
        poly_frombytes(&r->vec[i], a + i * KEM_POLYBYTES);
    }
}

/**
 * @brief Samples a noise polynomial with parameter eta1 (used for s, e, and r).
 */
static void poly_getnoise_eta1(poly *r, const uint8_t seed[KEM_SYMBYTES], uint8_t nonce) {
    uint8_t buf[KEM_ETA1 * KEM_N / 4];
    _Static_assert(sizeof(buf) == 64u * KEM_ETA1, "Invalid eta1 PRF buffer size");
    prf_eta(buf, sizeof(buf), seed, nonce);
#if KEM_ETA1 == 2
    poly_cbd2(r, buf);
#elif KEM_ETA1 == 3
    poly_cbd3(r, buf);
#else
#error "Unsupported KEM_ETA1"
#endif
    minipq_zeroize(buf, sizeof buf);
}

/**
 * @brief Samples a noise polynomial with parameter eta2 (used for e1 and e2).
 */
static void poly_getnoise_eta2(poly *r, const uint8_t seed[KEM_SYMBYTES], uint8_t nonce) {
    uint8_t buf[KEM_ETA2 * KEM_N / 4];
    _Static_assert(sizeof(buf) == 64u * KEM_ETA2, "Invalid eta2 PRF buffer size");
    prf_eta(buf, sizeof(buf), seed, nonce);
#if KEM_ETA2 == 2
    poly_cbd2(r, buf);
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
static void gen_matrix(polyvec a[KEM_K],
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
                unsigned got = rej_uniform(a[i].vec[j].coeffs + ctr, KEM_N - ctr, buf, sizeof(buf));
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
static void indcpa_keypair_derand(uint8_t pk[KEM_INDCPA_PUBLICKEYBYTES],
                                  uint8_t sk[KEM_INDCPA_SECRETKEYBYTES],
                                  const uint8_t coins[KEM_SYMBYTES]) {
    uint8_t buf[2 * KEM_SYMBYTES];
    uint8_t input[KEM_SYMBYTES + 1];
    memcpy(input, coins, KEM_SYMBYTES);
    input[KEM_SYMBYTES] = (uint8_t)KEM_K;
    mpq_sha3_512(buf, input, sizeof(input));

    const uint8_t *rho = buf;
    const uint8_t *sigma = buf + KEM_SYMBYTES;

    polyvec a[KEM_K];
    gen_matrix(a, rho, 0);

    polyvec s, e;
    uint8_t nonce = 0;
    for (unsigned i = 0; i < KEM_K; i++) {
        poly_getnoise_eta1(&s.vec[i], sigma, nonce++);
    }
    for (unsigned i = 0; i < KEM_K; i++) {
        poly_getnoise_eta1(&e.vec[i], sigma, nonce++);
    }

    polyvec_ntt(&s);
    polyvec_ntt(&e);

    polyvec t_hat;
    for (unsigned i = 0; i < KEM_K; i++) {
        polyvec_basemul_acc_montgomery(&t_hat.vec[i], &a[i], &s);
        poly_tomont(&t_hat.vec[i]);
    }
    polyvec_add(&t_hat, &t_hat, &e);
    polyvec_reduce(&t_hat);

    polyvec_tobytes(pk, &t_hat);
    memcpy(pk + KEM_POLYVECBYTES, rho, KEM_SYMBYTES);
    polyvec_tobytes(sk, &s);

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
static void indcpa_enc(uint8_t c[KEM_INDCPA_CIPHERTEXTBYTES],
                       const uint8_t m[KEM_SYMBYTES],
                       const uint8_t pk[KEM_INDCPA_PUBLICKEYBYTES],
                       const uint8_t coins[KEM_SYMBYTES]) {
    polyvec t_hat;
    polyvec_frombytes(&t_hat, pk);

    const uint8_t *rho = pk + KEM_POLYVECBYTES;

    polyvec at[KEM_K];
    gen_matrix(at, rho, 1);

    polyvec rvec, e1;
    poly e2;
    uint8_t nonce = 0;
    for (unsigned i = 0; i < KEM_K; i++) {
        poly_getnoise_eta1(&rvec.vec[i], coins, nonce++);
    }
    for (unsigned i = 0; i < KEM_K; i++) {
        poly_getnoise_eta2(&e1.vec[i], coins, nonce++);
    }
    poly_getnoise_eta2(&e2, coins, nonce);

    polyvec_ntt(&rvec);

    polyvec u;
    for (unsigned i = 0; i < KEM_K; i++) {
        polyvec_basemul_acc_montgomery(&u.vec[i], &at[i], &rvec);
    }
    polyvec_invntt_tomont(&u);
    polyvec_add(&u, &u, &e1);
    polyvec_reduce(&u);

    poly v;
    polyvec_basemul_acc_montgomery(&v, &t_hat, &rvec);
    poly_invntt_tomont(&v);
    poly_add(&v, &v, &e2);

    poly mp;
    poly_frommsg(&mp, m);
    poly_add(&v, &v, &mp);
    poly_reduce(&v);

    polyvec_compress_du(c, &u);
    poly_compress_dv(c + KEM_POLYVECCOMPRESSEDBYTES, &v);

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
static void indcpa_dec(uint8_t m[KEM_SYMBYTES],
                       const uint8_t c[KEM_INDCPA_CIPHERTEXTBYTES],
                       const uint8_t sk[KEM_INDCPA_SECRETKEYBYTES]) {
    polyvec u, s;
    polyvec_decompress_du(&u, c);
    poly v;
    poly_decompress_dv(&v, c + KEM_POLYVECCOMPRESSEDBYTES);

    polyvec_frombytes(&s, sk);

    polyvec_ntt(&u);

    poly mp;
    polyvec_basemul_acc_montgomery(&mp, &s, &u);
    poly_invntt_tomont(&mp);

    poly_sub(&mp, &v, &mp);
    poly_reduce(&mp);

    poly_tomsg(m, &mp);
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
    indcpa_keypair_derand(pk, sk, d);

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

    indcpa_enc(ct, m, pk, kr + KEM_SYMBYTES);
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
    indcpa_dec(m_prime, ct, sk_pke);

    uint8_t buf[2 * KEM_SYMBYTES];
    memcpy(buf, m_prime, KEM_SYMBYTES);
    memcpy(buf + KEM_SYMBYTES, h, KEM_SYMBYTES);

    uint8_t kr[2 * KEM_SYMBYTES];
    mpq_sha3_512(kr, buf, sizeof(buf));

    /* Recompute c' = K-PKE.Encrypt(pk, m', r') */
    uint8_t c_prime[KEM_INDCPA_CIPHERTEXTBYTES];
    indcpa_enc(c_prime, m_prime, pk_pke, kr + KEM_SYMBYTES);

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

#endif /* MINIPQ_MLKEM_IMPL_H */
