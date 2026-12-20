/*
 * campaign_win_bcrypt.c — Native Windows BCryptGenRandom integration test for
 * minipq across all 6 standardized parameter sets (ML-KEM-512/768/1024 and
 * ML-DSA-44/65/87).
 *
 * Links against bcrypt.lib (Windows CNG CSPRNG).
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>

#include "minipq.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef _MSC_VER
#pragma comment(lib, "bcrypt.lib")
#endif

static int win_bcrypt_rng(uint8_t *out, size_t len, void *ctx) {
    (void)ctx;
    if (len == 0) return 0;
    if (len > 0xFFFFFFFFu) return -1;
    NTSTATUS st = BCryptGenRandom(NULL, (PUCHAR)out, (ULONG)len,
                                  BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return (st == 0) ? 0 : -1;
}

static int test_kem_bcrypt(minipq_alg alg, const char *name, int iters) {
    minipq_sizes sz;
    if (minipq_get_sizes(alg, &sz) != MINIPQ_OK) return -1;

    uint8_t pk[MINIPQ_MLKEM1024_PK_BYTES];
    uint8_t sk[MINIPQ_MLKEM1024_SK_BYTES];
    uint8_t ct[MINIPQ_MLKEM1024_CT_BYTES];
    uint8_t ss1[MINIPQ_MLKEM1024_SS_BYTES];
    uint8_t ss2[MINIPQ_MLKEM1024_SS_BYTES];
    uint8_t ss_bad[MINIPQ_MLKEM1024_SS_BYTES];

    for (int i = 0; i < iters; i++) {
        if (minipq_kem_keypair(alg, pk, sz.pk, sk, sz.sk, win_bcrypt_rng, NULL) != MINIPQ_OK) {
            fprintf(stderr, "FAIL %s keypair iter %d\n", name, i);
            return -1;
        }
        if (minipq_kem_encaps(alg, ct, sz.ct, ss1, sz.ss, pk, sz.pk, win_bcrypt_rng, NULL) != MINIPQ_OK) {
            fprintf(stderr, "FAIL %s encaps iter %d\n", name, i);
            return -1;
        }
        if (minipq_kem_decaps(alg, ss2, sz.ss, ct, sz.ct, sk, sz.sk) != MINIPQ_OK) {
            fprintf(stderr, "FAIL %s decaps iter %d\n", name, i);
            return -1;
        }
        if (memcmp(ss1, ss2, sz.ss) != 0) {
            fprintf(stderr, "FAIL %s shared secret mismatch iter %d\n", name, i);
            return -1;
        }
        /* Implicit rejection on tampered ciphertext */
        ct[i % sz.ct] ^= 0x01;
        if (minipq_kem_decaps(alg, ss_bad, sz.ss, ct, sz.ct, sk, sz.sk) != MINIPQ_OK) {
            fprintf(stderr, "FAIL %s implicit rejection rc iter %d\n", name, i);
            return -1;
        }
        if (memcmp(ss1, ss_bad, sz.ss) == 0) {
            fprintf(stderr, "FAIL %s implicit rejection matched valid ss iter %d\n", name, i);
            return -1;
        }
    }

    minipq_zeroize(sk, sizeof(sk));
    minipq_zeroize(ss1, sizeof(ss1));
    minipq_zeroize(ss2, sizeof(ss2));
    minipq_zeroize(ss_bad, sizeof(ss_bad));

    printf("  [PASS] %-11s BCryptGenRandom (%d rounds: keypair + encaps + decaps + implicit-reject)\n",
           name, iters);
    return 0;
}

static int test_dsa_bcrypt(minipq_alg alg, const char *name, int iters) {
    minipq_sizes sz;
    if (minipq_get_sizes(alg, &sz) != MINIPQ_OK) return -1;

    uint8_t pk[MINIPQ_MLDSA87_PK_BYTES];
    uint8_t sk[MINIPQ_MLDSA87_SK_BYTES];
    uint8_t sig[MINIPQ_MLDSA87_SIG_BYTES];
    uint8_t msg[64];
    const uint8_t ctx[] = "minipq-win-bcrypt";

    for (int i = 0; i < iters; i++) {
        if (win_bcrypt_rng(msg, sizeof(msg), NULL) != 0) return -1;
        if (minipq_dsa_keypair(alg, pk, sz.pk, sk, sz.sk, win_bcrypt_rng, NULL) != MINIPQ_OK) {
            fprintf(stderr, "FAIL %s keypair iter %d\n", name, i);
            return -1;
        }
        if (minipq_dsa_sign(alg, sig, sz.sig, msg, sizeof(msg),
                            ctx, sizeof(ctx) - 1, sk, sz.sk,
                            win_bcrypt_rng, NULL) != MINIPQ_OK) {
            fprintf(stderr, "FAIL %s sign iter %d\n", name, i);
            return -1;
        }
        if (minipq_dsa_verify(alg, sig, sz.sig, msg, sizeof(msg),
                              ctx, sizeof(ctx) - 1, pk, sz.pk) != MINIPQ_OK) {
            fprintf(stderr, "FAIL %s verify iter %d\n", name, i);
            return -1;
        }
        /* Tampered message must fail */
        msg[0] ^= 0x80;
        if (minipq_dsa_verify(alg, sig, sz.sig, msg, sizeof(msg),
                              ctx, sizeof(ctx) - 1, pk, sz.pk) != MINIPQ_ERR_VERIFY) {
            fprintf(stderr, "FAIL %s tampered msg accepted iter %d\n", name, i);
            return -1;
        }
    }

    minipq_zeroize(sk, sizeof(sk));
    printf("  [PASS] %-11s BCryptGenRandom (%d rounds: keypair + hedged-sign + verify + tamper-reject)\n",
           name, iters);
    return 0;
}

int main(void) {
    printf("===============================================================================\n");
    printf("minipq v0.1 — Native Windows BCryptGenRandom Verification\n");
    printf("===============================================================================\n");

    if (test_kem_bcrypt(MINIPQ_MLKEM512,  "ML-KEM-512",  50) != 0) return 1;
    if (test_kem_bcrypt(MINIPQ_MLKEM768,  "ML-KEM-768",  50) != 0) return 1;
    if (test_kem_bcrypt(MINIPQ_MLKEM1024, "ML-KEM-1024", 50) != 0) return 1;
    if (test_dsa_bcrypt(MINIPQ_MLDSA44,   "ML-DSA-44",   20) != 0) return 1;
    if (test_dsa_bcrypt(MINIPQ_MLDSA65,   "ML-DSA-65",   20) != 0) return 1;
    if (test_dsa_bcrypt(MINIPQ_MLDSA87,   "ML-DSA-87",   20) != 0) return 1;

    /* 3*50*4 = 600 KEM ops, 3*20*4 = 240 DSA ops => 840 ops */
    printf("-------------------------------------------------------------------------------\n");
    printf("WIN_BCRYPT_PASS  OPS=840  FAIL=0\n");
    printf("===============================================================================\n");
    return 0;
}
