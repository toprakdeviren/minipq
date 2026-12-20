/*
 * minipq.h — Minimal Post-Quantum Cryptography for C (v0.1)
 * FIPS 203 (ML-KEM-512/768/1024) · FIPS 204 (ML-DSA-44/65/87)
 * An open-source engineering project from SML (https://sml.chat).
 * Contract & details: docs/API.md
 * SPDX-License-Identifier: MIT
 */

#ifndef MINIPQ_H
#define MINIPQ_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes */
#define MINIPQ_OK               0
#define MINIPQ_ERR_INVALID_ARG (-1)
#define MINIPQ_ERR_INVALID_LEN (-2)
#define MINIPQ_ERR_INVALID_KEY (-3)
#define MINIPQ_ERR_VERIFY      (-4)
#define MINIPQ_ERR_RNG         (-5)
#define MINIPQ_ERR_INTERNAL    (-6)

/* Parameter set selector */
typedef enum {
    MINIPQ_ALG_NONE  = 0,
    MINIPQ_MLKEM512  = 1,
    MINIPQ_MLKEM768  = 2,
    MINIPQ_MLKEM1024 = 3,
    MINIPQ_MLDSA44   = 4,
    MINIPQ_MLDSA65   = 5,
    MINIPQ_MLDSA87   = 6
} minipq_alg;

typedef struct {
    size_t pk;
    size_t sk;
    size_t ct;
    size_t ss;
    size_t sig;
} minipq_sizes;

/* Caller-supplied CSPRNG callback (0 on success, non-zero on failure). */
typedef int (*minipq_rng_fn)(uint8_t *out, size_t len, void *ctx);

/* Compile-time buffer size constants (bytes) */
#define MINIPQ_SEED_BYTES           32u
#define MINIPQ_MLDSA_MAX_CTX_BYTES 255u

#define MINIPQ_MLKEM512_PK_BYTES    800u
#define MINIPQ_MLKEM512_SK_BYTES   1632u
#define MINIPQ_MLKEM512_CT_BYTES    768u
#define MINIPQ_MLKEM512_SS_BYTES     32u

#define MINIPQ_MLKEM768_PK_BYTES   1184u
#define MINIPQ_MLKEM768_SK_BYTES   2400u
#define MINIPQ_MLKEM768_CT_BYTES   1088u
#define MINIPQ_MLKEM768_SS_BYTES     32u

#define MINIPQ_MLKEM1024_PK_BYTES  1568u
#define MINIPQ_MLKEM1024_SK_BYTES  3168u
#define MINIPQ_MLKEM1024_CT_BYTES  1568u
#define MINIPQ_MLKEM1024_SS_BYTES    32u

#define MINIPQ_MLDSA44_PK_BYTES    1312u
#define MINIPQ_MLDSA44_SK_BYTES    2560u
#define MINIPQ_MLDSA44_SIG_BYTES   2420u

#define MINIPQ_MLDSA65_PK_BYTES    1952u
#define MINIPQ_MLDSA65_SK_BYTES    4032u
#define MINIPQ_MLDSA65_SIG_BYTES   3309u

#define MINIPQ_MLDSA87_PK_BYTES    2592u
#define MINIPQ_MLDSA87_SK_BYTES    4896u
#define MINIPQ_MLDSA87_SIG_BYTES   4627u

/* Metadata & memory hygiene */
int  minipq_get_sizes(minipq_alg alg, minipq_sizes *sizes);
void minipq_zeroize(void *buf, size_t len);

/* Standard API: ML-KEM (FIPS 203; mandatory §7.2 ek / §7.3 dk checks) */
int minipq_kem_keypair(minipq_alg alg, uint8_t *pk, size_t pk_len,
                       uint8_t *sk, size_t sk_len,
                       minipq_rng_fn rng, void *rng_ctx);
int minipq_kem_encaps(minipq_alg alg, uint8_t *ct, size_t ct_len,
                      uint8_t *ss, size_t ss_len,
                      const uint8_t *pk, size_t pk_len,
                      minipq_rng_fn rng, void *rng_ctx);
int minipq_kem_decaps(minipq_alg alg, uint8_t *ss, size_t ss_len,
                      const uint8_t *ct, size_t ct_len,
                      const uint8_t *sk, size_t sk_len);

/* Standard API: ML-DSA (FIPS 204 external pure; hedged sign requires rng) */
int minipq_dsa_keypair(minipq_alg alg, uint8_t *pk, size_t pk_len,
                       uint8_t *sk, size_t sk_len,
                       minipq_rng_fn rng, void *rng_ctx);
int minipq_dsa_sign(minipq_alg alg, uint8_t *sig, size_t sig_len,
                    const uint8_t *msg, size_t msg_len,
                    const uint8_t *ctx, size_t ctx_len,
                    const uint8_t *sk, size_t sk_len,
                    minipq_rng_fn rng, void *rng_ctx);
int minipq_dsa_verify(minipq_alg alg, const uint8_t *sig, size_t sig_len,
                      const uint8_t *msg, size_t msg_len,
                      const uint8_t *ctx, size_t ctx_len,
                      const uint8_t *pk, size_t pk_len);

/* Deterministic / explicit-seed API (KATs & intentional deterministic use) */
int minipq_kem_keypair_derand(minipq_alg alg, uint8_t *pk, size_t pk_len,
                              uint8_t *sk, size_t sk_len,
                              const uint8_t *d, size_t d_len,
                              const uint8_t *z, size_t z_len);
int minipq_kem_encaps_derand(minipq_alg alg, uint8_t *ct, size_t ct_len,
                             uint8_t *ss, size_t ss_len,
                             const uint8_t *pk, size_t pk_len,
                             const uint8_t *m, size_t m_len);
int minipq_dsa_keypair_derand(minipq_alg alg, uint8_t *pk, size_t pk_len,
                              uint8_t *sk, size_t sk_len,
                              const uint8_t *seed, size_t seed_len);
int minipq_dsa_sign_deterministic(minipq_alg alg, uint8_t *sig, size_t sig_len,
                                  const uint8_t *msg, size_t msg_len,
                                  const uint8_t *ctx, size_t ctx_len,
                                  const uint8_t *sk, size_t sk_len);
int minipq_dsa_sign_derand(minipq_alg alg, uint8_t *sig, size_t sig_len,
                           const uint8_t *msg, size_t msg_len,
                           const uint8_t *ctx, size_t ctx_len,
                           const uint8_t *sk, size_t sk_len,
                           const uint8_t *rnd, size_t rnd_len);

#ifdef __cplusplus
}
#endif

#endif /* MINIPQ_H */
