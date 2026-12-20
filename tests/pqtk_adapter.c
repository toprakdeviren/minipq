/*
 * tests/pqtk_adapter.c — pq-testkit custom backend adapter for minipq.
 *
 * Works with EITHER the modular src/ build or the 2-file dist/minipq.c build:
 *   make -C /path/to/pq-testkit test BACKEND=custom \
 *     CUSTOM_SRCS="/path/to/minipq/dist/minipq.c /path/to/minipq/tests/pqtk_adapter.c" \
 *     CUSTOM_CFLAGS="-I/path/to/minipq/dist" \
 *     RUNNER_ARGS="--no-mandatory"
 *
 * Honest capability disclosure:
 *  - SHA-3/SHAKE are private in minipq -> FIPS 202 hooks NULL (SKIP).
 *  - FIPS 204 internal Alg. 7/8 are intentionally omitted -> internal hooks NULL (SKIP).
 *  - FIPS 203 §7.2 (ek) and §7.3 (dk) checks are enforced directly inside
 *    minipq_kem_encaps_derand / minipq_kem_decaps (no separate check hooks needed).
 */

#include "pqtk_backend.h"
#include "minipq.h"

static minipq_alg map_kem(pqtk_mlkem_param_t p) {
    switch (p) {
        case PQTK_MLKEM_512:  return MINIPQ_MLKEM512;
        case PQTK_MLKEM_768:  return MINIPQ_MLKEM768;
        case PQTK_MLKEM_1024: return MINIPQ_MLKEM1024;
    }
    return MINIPQ_ALG_NONE;
}

static minipq_alg map_dsa(pqtk_mldsa_param_t p) {
    switch (p) {
        case PQTK_MLDSA_44: return MINIPQ_MLDSA44;
        case PQTK_MLDSA_65: return MINIPQ_MLDSA65;
        case PQTK_MLDSA_87: return MINIPQ_MLDSA87;
    }
    return MINIPQ_ALG_NONE;
}

static int mpq_b_mlkem_keygen_internal(
    pqtk_mlkem_param_t p, uint8_t *ek, uint8_t *dk, const uint8_t d[32], const uint8_t z[32]
) {
    pqtk_mlkem_sizes_t sz = pqtk_mlkem_sizes(p);
    return minipq_kem_keypair_derand(map_kem(p), ek, sz.ek_bytes, dk, sz.dk_bytes, d, 32, z, 32);
}

static int mpq_b_mlkem_encaps_internal(
    pqtk_mlkem_param_t p, uint8_t *ct, uint8_t ss[32], const uint8_t *ek, const uint8_t m[32]
) {
    pqtk_mlkem_sizes_t sz = pqtk_mlkem_sizes(p);
    return minipq_kem_encaps_derand(map_kem(p), ct, sz.ct_bytes, ss, 32, ek, sz.ek_bytes, m, 32);
}

static int mpq_b_mlkem_decaps(
    pqtk_mlkem_param_t p, uint8_t ss[32], const uint8_t *ct, const uint8_t *dk
) {
    pqtk_mlkem_sizes_t sz = pqtk_mlkem_sizes(p);
    return minipq_kem_decaps(map_kem(p), ss, 32, ct, sz.ct_bytes, dk, sz.dk_bytes);
}

static int mpq_b_mldsa_keygen_seed(
    pqtk_mldsa_param_t p, uint8_t *pk, uint8_t *sk, const uint8_t xi[32]
) {
    pqtk_mldsa_sizes_t sz = pqtk_mldsa_sizes(p);
    return minipq_dsa_keypair_derand(map_dsa(p), pk, sz.pk_bytes, sk, sz.sk_bytes, xi, 32);
}

static int mpq_b_mldsa_sign_ctx(
    pqtk_mldsa_param_t p, uint8_t *sig, size_t *sig_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    const uint8_t rnd[32], const uint8_t *sk
) {
    pqtk_mldsa_sizes_t sz = pqtk_mldsa_sizes(p);
    int rc = minipq_dsa_sign_derand(map_dsa(p), sig, sz.sig_bytes,
                                    msg, msg_len, ctx, ctx_len,
                                    sk, sz.sk_bytes, rnd, 32);
    if (rc == MINIPQ_OK) {
        *sig_len = sz.sig_bytes;
    }
    return rc;
}

static int mpq_b_mldsa_verify_ctx(
    pqtk_mldsa_param_t p, const uint8_t *sig, size_t sig_len,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    const uint8_t *pk
) {
    pqtk_mldsa_sizes_t sz = pqtk_mldsa_sizes(p);
    return minipq_dsa_verify(map_dsa(p), sig, sig_len, msg, msg_len, ctx, ctx_len, pk, sz.pk_bytes);
}

static const pqtk_backend_t MINIPQ_BACKEND = {
    .name = "minipq",
    .version = "v0.1 (from LC 828b09597e09)",
    .behavior_note = "Mandatory FIPS 203 §7.2/§7.3 checks enforced inside encaps/decaps; native derand APIs; SHA-3/SHAKE private; FIPS 204 internal Alg. 7/8 omitted.",
    .caps = PQTK_CAP_MLKEM_KAT |
            PQTK_CAP_MLKEM_EK_CHECK |
            PQTK_CAP_MLKEM_DK_CHECK |
            PQTK_CAP_MLDSA_KEYGEN_SEED |
            PQTK_CAP_MLDSA_SIGN_EXT |
            PQTK_CAP_MLDSA_VERIFY_EXT,
    .adapter_notes = 0,
    .sha3_256 = NULL,
    .sha3_512 = NULL,
    .shake128 = NULL,
    .shake256 = NULL,
    .mlkem_keygen_internal = mpq_b_mlkem_keygen_internal,
    .mlkem_encaps_internal = mpq_b_mlkem_encaps_internal,
    .mlkem_decaps = mpq_b_mlkem_decaps,
    .mlkem_check_ek = NULL, /* Enforced directly inside minipq_kem_encaps_derand */
    .mlkem_check_dk = NULL, /* Enforced directly inside minipq_kem_decaps */
    .mldsa_keygen_seed = mpq_b_mldsa_keygen_seed,
    .mldsa_sign_ctx = mpq_b_mldsa_sign_ctx,
    .mldsa_verify_ctx = mpq_b_mldsa_verify_ctx,
    .mldsa_sign_internal = NULL,
    .mldsa_verify_internal = NULL
};

const pqtk_backend_t *pqtk_get_backend(void) {
    return &MINIPQ_BACKEND;
}
