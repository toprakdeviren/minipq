/*
 * src/internal/internal.h — Internal declarations for modular minipq builds.
 * Not part of the public API; in dist/minipq.c all internal symbols are static.
 */
#ifndef MINIPQ_INTERNAL_H
#define MINIPQ_INTERNAL_H

#include "minipq.h"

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

#endif /* MINIPQ_INTERNAL_H */
