#define _POSIX_C_SOURCE 200809L
/*
 * campaign_stress_fuzz.c — High-iteration randomized round-trips, implicit
 * rejection, and mutation fuzzing on dist/minipq.c (run under Release and
 * ASan+UBSan+LSan).
 */

#include "minipq.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static double campaign_now_sec(void) {
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart / (double)f.QuadPart;
}
#else
#include <time.h>
static double campaign_now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}
#endif

static uint64_t g_state = 0xD311BA17A2026ULL;
static uint64_t next_u64(void) {
    uint64_t x = g_state;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    g_state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static int fast_rng(uint8_t *out, size_t len, void *ctx) {
    (void)ctx;
    for (size_t i = 0; i < len; i++) {
        out[i] = (uint8_t)(next_u64() >> 56);
    }
    return 0;
}

static uint64_t g_rand_iters = 0, g_fuzz_iters = 0, g_ops = 0, g_asserts = 0, g_fails = 0;
#define CHECK(cond, msg) do { g_asserts++; if (!(cond)) { fprintf(stderr, "FAIL: %s\n", (msg)); g_fails++; return 1; } } while (0)

static int stress_kem(minipq_alg alg, const char *name, int iters) {
    minipq_sizes sz;
    minipq_get_sizes(alg, &sz);
    uint8_t *pk = malloc(sz.pk), *sk = malloc(sz.sk), *ct = malloc(sz.ct);
    uint8_t ss1[32], ss2[32], rej1[32], rej2[32];

    for (int i = 0; i < iters; i++) {
        CHECK(minipq_kem_keypair(alg, pk, sz.pk, sk, sz.sk, fast_rng, NULL) == MINIPQ_OK, "kg");
        CHECK(minipq_kem_encaps(alg, ct, sz.ct, ss1, 32, pk, sz.pk, fast_rng, NULL) == MINIPQ_OK, "enc");
        CHECK(minipq_kem_decaps(alg, ss2, 32, ct, sz.ct, sk, sz.sk) == MINIPQ_OK, "dec");
        CHECK(memcmp(ss1, ss2, 32) == 0, "ss match");

        /* Implicit rejection on random 1-bit CT flip */
        size_t pos = (size_t)(next_u64() % sz.ct);
        uint8_t bit = (uint8_t)(1u << (next_u64() & 7u));
        ct[pos] ^= bit;
        CHECK(minipq_kem_decaps(alg, rej1, 32, ct, sz.ct, sk, sz.sk) == MINIPQ_OK, "rej1");
        CHECK(minipq_kem_decaps(alg, rej2, 32, ct, sz.ct, sk, sz.sk) == MINIPQ_OK, "rej2");
        CHECK(memcmp(rej1, ss1, 32) != 0 && memcmp(rej1, rej2, 32) == 0, "rej det != valid");
        ct[pos] ^= bit;

        /* Mandatory §7.3 dk hash corruption rejection */
        sk[sz.sk - 33 - (i % 32)] ^= 0x01u;
        CHECK(minipq_kem_decaps(alg, ss2, 32, ct, sz.ct, sk, sz.sk) == MINIPQ_ERR_INVALID_KEY, "bad dk");

        g_rand_iters++;
        g_ops += 6;
    }
    free(pk); free(sk); free(ct);
    printf("  [PASS] %-12s randomized stress: %d iters (%d crypto ops)\n", name, iters, iters * 6);
    return 0;
}

static int stress_dsa(minipq_alg alg, const char *name, int iters) {
    minipq_sizes sz;
    minipq_get_sizes(alg, &sz);
    uint8_t *pk = malloc(sz.pk), *sk = malloc(sz.sk), *sig = malloc(sz.sig);
    uint8_t msg[256], ctx[255];

    for (int i = 0; i < iters; i++) {
        size_t mlen = (size_t)(next_u64() % 256);
        size_t clen = (size_t)(next_u64() % 256);
        fast_rng(msg, mlen, NULL);
        fast_rng(ctx, clen, NULL);
        CHECK(minipq_dsa_keypair(alg, pk, sz.pk, sk, sz.sk, fast_rng, NULL) == MINIPQ_OK, "dsa kg");
        CHECK(minipq_dsa_sign(alg, sig, sz.sig, msg, mlen, ctx, clen, sk, sz.sk, fast_rng, NULL) == MINIPQ_OK, "dsa sign");
        CHECK(minipq_dsa_verify(alg, sig, sz.sig, msg, mlen, ctx, clen, pk, sz.pk) == MINIPQ_OK, "dsa verify");
        size_t pos = (size_t)(next_u64() % sz.sig);
        sig[pos] ^= (uint8_t)(1u << (next_u64() & 7u));
        CHECK(minipq_dsa_verify(alg, sig, sz.sig, msg, mlen, ctx, clen, pk, sz.pk) == MINIPQ_ERR_VERIFY, "dsa bad sig");
        g_rand_iters++;
        g_ops += 4;
    }
    free(pk); free(sk); free(sig);
    printf("  [PASS] %-12s randomized stress: %d iters (%d crypto ops)\n", name, iters, iters * 4);
    return 0;
}

static int fuzz_all(int fuzz_iters) {
    static const minipq_alg kem_algs[3] = { MINIPQ_MLKEM512, MINIPQ_MLKEM768, MINIPQ_MLKEM1024 };
    static const minipq_alg dsa_algs[3] = { MINIPQ_MLDSA44,  MINIPQ_MLDSA65,  MINIPQ_MLDSA87  };
    uint8_t pk[3200], sk[4896], ct[1600], sig[4650], ss[32], msg[128], ctx[260];

    for (int i = 0; i < fuzz_iters; i++) {
        int mode = i % 3;
        if (mode == 0) {
            minipq_alg a = kem_algs[i % 3];
            minipq_sizes sz; minipq_get_sizes(a, &sz);
            size_t pk_len = (i % 5 == 0) ? (size_t)(next_u64() % (sz.pk + 16)) : sz.pk;
            fast_rng(pk, pk_len, NULL);
            int rc = minipq_kem_encaps(a, ct, sz.ct, ss, 32, pk, pk_len, fast_rng, NULL);
            CHECK(rc == MINIPQ_OK || rc == MINIPQ_ERR_INVALID_KEY || rc == MINIPQ_ERR_INVALID_LEN, "fuzz encaps rc");
        } else if (mode == 1) {
            minipq_alg a = kem_algs[i % 3];
            minipq_sizes sz; minipq_get_sizes(a, &sz);
            size_t sk_len = (i % 5 == 0) ? (size_t)(next_u64() % (sz.sk + 16)) : sz.sk;
            size_t ct_len = (i % 7 == 0) ? (size_t)(next_u64() % (sz.ct + 16)) : sz.ct;
            fast_rng(sk, sk_len, NULL);
            fast_rng(ct, ct_len, NULL);
            int rc = minipq_kem_decaps(a, ss, 32, ct, ct_len, sk, sk_len);
            CHECK(rc == MINIPQ_OK || rc == MINIPQ_ERR_INVALID_KEY || rc == MINIPQ_ERR_INVALID_LEN, "fuzz decaps rc");
        } else {
            minipq_alg a = dsa_algs[i % 3];
            minipq_sizes sz; minipq_get_sizes(a, &sz);
            size_t pk_len = (i % 7 == 0) ? (size_t)(next_u64() % (sz.pk + 16)) : sz.pk;
            size_t sig_len = (i % 5 == 0) ? (size_t)(next_u64() % (sz.sig + 16)) : sz.sig;
            size_t mlen = (size_t)(next_u64() % 128);
            size_t clen = (size_t)(next_u64() % 260);
            fast_rng(pk, pk_len, NULL);
            fast_rng(sig, sig_len, NULL);
            fast_rng(msg, mlen, NULL);
            fast_rng(ctx, clen, NULL);
            int rc = minipq_dsa_verify(a, sig, sig_len, msg, mlen, ctx, clen, pk, pk_len);
            CHECK(rc == MINIPQ_ERR_VERIFY || rc == MINIPQ_ERR_INVALID_LEN, "fuzz verify rc");
        }
        g_fuzz_iters++;
        g_ops++;
    }
    printf("  [PASS] Fuzzing (encaps/decaps/verify malformed inputs): %d iters (0 crashes/UB)\n", fuzz_iters);
    return 0;
}

int main(int argc, char **argv) {
    int kem_iters  = (argc > 1) ? atoi(argv[1]) : 3000;
    int dsa_iters  = (argc > 2) ? atoi(argv[2]) : 400;
    int fuzz_iters = (argc > 3) ? atoi(argv[3]) : 150000;

    double t0 = campaign_now_sec();
    printf("===============================================================================\n");
    printf("minipq v0.1 — Randomized Stress & Mutation Fuzzing Campaign\n");
    printf("===============================================================================\n");

    if (stress_kem(MINIPQ_MLKEM512,  "ML-KEM-512",  kem_iters) != 0) return 1;
    if (stress_kem(MINIPQ_MLKEM768,  "ML-KEM-768",  kem_iters) != 0) return 1;
    if (stress_kem(MINIPQ_MLKEM1024, "ML-KEM-1024", kem_iters) != 0) return 1;
    if (stress_dsa(MINIPQ_MLDSA44,   "ML-DSA-44",   dsa_iters) != 0) return 1;
    if (stress_dsa(MINIPQ_MLDSA65,   "ML-DSA-65",   dsa_iters) != 0) return 1;
    if (stress_dsa(MINIPQ_MLDSA87,   "ML-DSA-87",   dsa_iters) != 0) return 1;
    if (fuzz_all(fuzz_iters) != 0) return 1;

    double elapsed = campaign_now_sec() - t0;
    printf("-------------------------------------------------------------------------------\n");
    printf("RAND_ITERS=%llu  FUZZ_ITERS=%llu  OPS=%llu  ASSERTS=%llu  FAIL=%llu  TIME=%.2fs\n",
           (unsigned long long)g_rand_iters, (unsigned long long)g_fuzz_iters,
           (unsigned long long)g_ops, (unsigned long long)g_asserts,
           (unsigned long long)g_fails, elapsed);
    printf("===============================================================================\n");
    return 0;
}
