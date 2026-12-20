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

#include "internal/internal.h"

#include <string.h>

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
