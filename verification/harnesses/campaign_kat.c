#define _POSIX_C_SOURCE 200809L
/*
 * campaign_kat.c — Full 3,463-vector NIST ACVP + C2SP Wycheproof verification
 * harness for minipq (targets dist/minipq.c directly or modular src/).
 *
 * When compiled with -DCAMPAIGN_INCLUDE_DIST, includes dist/minipq.c directly
 * in this test-only TU to verify private FIPS 202 (SHA3/SHAKE) vectors without
 * widening minipq's public API.
 */

#ifdef CAMPAIGN_INCLUDE_DIST
#include "dist/minipq.c"
#else
#include "minipq.h"
#endif

#include "kat_reader.h"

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

static uint64_t g_vectors = 0;
static uint64_t g_ops = 0;
static uint64_t g_asserts = 0;
static uint64_t g_pass = 0;
static uint64_t g_fail = 0;
static uint64_t g_skip = 0;
static uint64_t g_error = 0;

static void record_vec(int ok, const char *file, const char *tc, const char *reason) {
    g_vectors++;
    g_asserts++;
    if (ok) {
        g_pass++;
    } else {
        g_fail++;
        if (g_fail <= 20) {
            fprintf(stderr, "  [FAIL] %s tc=%s: %s\n", file, tc ? tc : "?", reason);
        }
    }
}

static uint8_t *hex_alloc(const kat_case_t *c, const char *key, size_t *out_len) {
    *out_len = 0;
    return kat_hex(c, key, out_len);
}
#define kat_get kat_str

#ifdef CAMPAIGN_INCLUDE_DIST
static void run_fips202_file(const char *fname, int kind) {
    kat_file_t f;
    if (kat_open(&f, fname) != 0) {
        fprintf(stderr, "ERROR: cannot open %s\n", fname);
        g_error++;
        return;
    }
    kat_case_t c;
    int n = 0, bad = 0;
    while (kat_next(&f, &c)) {
        const char *tc = kat_get(&c, "tc");
        size_t mlen = 0, dlen = 0;
        uint8_t *msg = hex_alloc(&c, "msg", &mlen);
        uint8_t *md  = hex_alloc(&c, "md", &dlen);
        if (!msg || !md) {
            free(msg); free(md);
            g_error++;
            continue;
        }
        uint8_t *got = (uint8_t *)malloc(dlen ? dlen : 1);
        if (!got) { free(msg); free(md); g_error++; continue; }

        if (kind == 0 && dlen == 32) {
            mpq_sha3_256(got, msg, mlen);
        } else if (kind == 1 && dlen == 64) {
            mpq_sha3_512(got, msg, mlen);
        } else if (kind == 2) {
            mpq_keccak_ctx kctx;
            mpq_shake128_init(&kctx);
            mpq_shake128_absorb(&kctx, msg, mlen);
            mpq_shake128_finalize(&kctx);
            mpq_shake128_squeeze(&kctx, got, dlen);
        } else if (kind == 3) {
            mpq_keccak_ctx kctx;
            mpq_shake256_init(&kctx);
            mpq_shake256_absorb(&kctx, msg, mlen);
            mpq_shake256_finalize(&kctx);
            mpq_shake256_squeeze(&kctx, got, dlen);
        }
        g_ops++;
        int ok = (memcmp(got, md, dlen) == 0);
        if (!ok) bad++;
        record_vec(ok, fname, tc, "digest mismatch");
        n++;
        free(got); free(msg); free(md);
    }
    if (kat_err(&f)) g_error++;
    kat_close(&f);
    printf("  [%-4s] %-34s %4d/%-4d vectors\n", bad ? "FAIL" : "PASS", fname, n - bad, n);
}
#endif

static void run_acvp_mlkem_keygen(const char *fname, minipq_alg alg) {
    kat_file_t f;
    if (kat_open(&f, fname) != 0) { g_error++; return; }
    minipq_sizes sz;
    minipq_get_sizes(alg, &sz);
    kat_case_t c;
    int n = 0, bad = 0;
    while (kat_next(&f, &c)) {
        const char *tc = kat_get(&c, "tc");
        size_t dl, zl, ekl, dkl;
        uint8_t *d = hex_alloc(&c, "d", &dl);
        uint8_t *z = hex_alloc(&c, "z", &zl);
        uint8_t *ek_exp = hex_alloc(&c, "ek", &ekl);
        uint8_t *dk_exp = hex_alloc(&c, "dk", &dkl);
        uint8_t *pk = (uint8_t *)malloc(sz.pk);
        uint8_t *sk = (uint8_t *)malloc(sz.sk);
        int rc = minipq_kem_keypair_derand(alg, pk, sz.pk, sk, sz.sk, d, dl, z, zl);
        g_ops++;
        int ok = (rc == MINIPQ_OK && ekl == sz.pk && dkl == sz.sk &&
                  memcmp(pk, ek_exp, sz.pk) == 0 && memcmp(sk, dk_exp, sz.sk) == 0);
        if (!ok) bad++;
        record_vec(ok, fname, tc, "keygen mismatch");
        n++;
        free(d); free(z); free(ek_exp); free(dk_exp); free(pk); free(sk);
    }
    if (kat_err(&f)) g_error++;
    kat_close(&f);
    printf("  [%-4s] %-34s %4d/%-4d vectors\n", bad ? "FAIL" : "PASS", fname, n - bad, n);
}

static void run_acvp_mlkem_encapdecap(const char *fname, minipq_alg alg) {
    kat_file_t f;
    if (kat_open(&f, fname) != 0) { g_error++; return; }
    minipq_sizes sz;
    minipq_get_sizes(alg, &sz);
    kat_case_t c;
    int n = 0, bad = 0;
    while (kat_next(&f, &c)) {
        const char *tc = kat_get(&c, "tc");
        const char *fn = kat_get(&c, "fn");
        if (fn && strcmp(fn, "encaps") == 0) {
            size_t ekl, ml, cl, kl;
            uint8_t *ek = hex_alloc(&c, "ek", &ekl);
            uint8_t *m  = hex_alloc(&c, "m", &ml);
            uint8_t *c_exp = hex_alloc(&c, "c", &cl);
            uint8_t *k_exp = hex_alloc(&c, "k", &kl);
            uint8_t *ct = (uint8_t *)malloc(sz.ct);
            uint8_t ss[32];
            int rc = minipq_kem_encaps_derand(alg, ct, sz.ct, ss, 32, ek, ekl, m, ml);
            g_ops++;
            int ok = (rc == MINIPQ_OK && cl == sz.ct && kl == 32 &&
                      memcmp(ct, c_exp, sz.ct) == 0 && memcmp(ss, k_exp, 32) == 0);
            if (!ok) bad++;
            record_vec(ok, fname, tc, "encaps mismatch");
            free(ek); free(m); free(c_exp); free(k_exp); free(ct);
        } else {
            size_t dkl, cl, kl;
            uint8_t *dk = hex_alloc(&c, "dk", &dkl);
            uint8_t *ct = hex_alloc(&c, "c", &cl);
            uint8_t *k_exp = hex_alloc(&c, "k", &kl);
            uint8_t ss[32];
            int rc = minipq_kem_decaps(alg, ss, 32, ct, cl, dk, dkl);
            g_ops++;
            int ok = (rc == MINIPQ_OK && kl == 32 && memcmp(ss, k_exp, 32) == 0);
            if (!ok) bad++;
            record_vec(ok, fname, tc, "decaps mismatch");
            free(dk); free(ct); free(k_exp);
        }
        n++;
    }
    if (kat_err(&f)) g_error++;
    kat_close(&f);
    printf("  [%-4s] %-34s %4d/%-4d vectors\n", bad ? "FAIL" : "PASS", fname, n - bad, n);
}

static void run_acvp_mlkem_keycheck(const char *fname, minipq_alg alg) {
    kat_file_t f;
    if (kat_open(&f, fname) != 0) { g_error++; return; }
    minipq_sizes sz;
    minipq_get_sizes(alg, &sz);
    kat_case_t c;
    int n = 0, bad = 0;
    while (kat_next(&f, &c)) {
        const char *tc = kat_get(&c, "tc");
        const char *kind = kat_get(&c, "kind");
        const char *passed = kat_get(&c, "passed");
        int want_ok = (passed && strcmp(passed, "1") == 0);
        size_t kl;
        uint8_t *key = hex_alloc(&c, "key", &kl);
        int rc = -1;
        if (kind && strcmp(kind, "ek") == 0) {
            uint8_t *ct = (uint8_t *)malloc(sz.ct);
            uint8_t ss[32], m[32];
            memset(m, 0x42, 32);
            rc = minipq_kem_encaps_derand(alg, ct, sz.ct, ss, 32, key, kl, m, 32);
            free(ct);
        } else {
            uint8_t *ct = (uint8_t *)calloc(1, sz.ct);
            uint8_t ss[32];
            rc = minipq_kem_decaps(alg, ss, 32, ct, sz.ct, key, kl);
            free(ct);
        }
        g_ops++;
        int ok = ((rc == MINIPQ_OK) == want_ok);
        if (!ok) bad++;
        record_vec(ok, fname, tc, "keycheck mismatch");
        n++;
        free(key);
    }
    if (kat_err(&f)) g_error++;
    kat_close(&f);
    printf("  [%-4s] %-34s %4d/%-4d vectors\n", bad ? "FAIL" : "PASS", fname, n - bad, n);
}

static void run_wycheproof_mlkem_keygen(const char *fname, minipq_alg alg) {
    kat_file_t f;
    if (kat_open(&f, fname) != 0) { g_error++; return; }
    minipq_sizes sz;
    minipq_get_sizes(alg, &sz);
    kat_case_t c;
    int n = 0, bad = 0;
    while (kat_next(&f, &c)) {
        const char *tc = kat_get(&c, "tc");
        const char *res = kat_get(&c, "result");
        int want_valid = (res && strcmp(res, "valid") == 0);
        size_t sl, ekl, dkl;
        uint8_t *seed = hex_alloc(&c, "seed", &sl);
        uint8_t *ek_exp = hex_alloc(&c, "ek", &ekl);
        uint8_t *dk_exp = hex_alloc(&c, "dk", &dkl);
        uint8_t *pk = (uint8_t *)malloc(sz.pk);
        uint8_t *sk = (uint8_t *)malloc(sz.sk);
        int ok = 0;
        if (sl == 64) {
            int rc = minipq_kem_keypair_derand(alg, pk, sz.pk, sk, sz.sk, seed, 32, seed + 32, 32);
            g_ops++;
            if (want_valid) {
                ok = (rc == MINIPQ_OK && ekl == sz.pk && dkl == sz.sk &&
                      memcmp(pk, ek_exp, sz.pk) == 0 && memcmp(sk, dk_exp, sz.sk) == 0);
            } else {
                ok = (rc != MINIPQ_OK);
            }
        } else {
            int rc = minipq_kem_keypair_derand(alg, pk, sz.pk, sk, sz.sk, seed, sl, seed, 0);
            g_ops++;
            ok = (!want_valid && rc != MINIPQ_OK);
        }
        if (!ok) bad++;
        record_vec(ok, fname, tc, "wycheproof keygen mismatch");
        n++;
        free(seed); free(ek_exp); free(dk_exp); free(pk); free(sk);
    }
    if (kat_err(&f)) g_error++;
    kat_close(&f);
    printf("  [%-4s] %-34s %4d/%-4d vectors\n", bad ? "FAIL" : "PASS", fname, n - bad, n);
}

static void run_wycheproof_mlkem_encaps(const char *fname, minipq_alg alg) {
    kat_file_t f;
    if (kat_open(&f, fname) != 0) { g_error++; return; }
    minipq_sizes sz;
    minipq_get_sizes(alg, &sz);
    kat_case_t c;
    int n = 0, bad = 0;
    while (kat_next(&f, &c)) {
        const char *tc = kat_get(&c, "tc");
        const char *res = kat_get(&c, "result");
        int want_valid = (res && strcmp(res, "valid") == 0);
        size_t ekl, ml, cl, kl;
        uint8_t *ek = hex_alloc(&c, "ek", &ekl);
        uint8_t *m  = hex_alloc(&c, "m", &ml);
        uint8_t *c_exp = hex_alloc(&c, "c", &cl);
        uint8_t *k_exp = hex_alloc(&c, "k", &kl);
        uint8_t *ct = (uint8_t *)malloc(sz.ct);
        uint8_t ss[32];
        int rc = minipq_kem_encaps_derand(alg, ct, sz.ct, ss, 32, ek, ekl, m, ml);
        g_ops++;
        int ok = 0;
        if (want_valid) {
            ok = (rc == MINIPQ_OK && cl == sz.ct && kl == 32 &&
                  memcmp(ct, c_exp, sz.ct) == 0 && memcmp(ss, k_exp, 32) == 0);
        } else {
            ok = (rc != MINIPQ_OK);
        }
        if (!ok) bad++;
        record_vec(ok, fname, tc, "wycheproof encaps mismatch");
        n++;
        free(ek); free(m); free(c_exp); free(k_exp); free(ct);
    }
    if (kat_err(&f)) g_error++;
    kat_close(&f);
    printf("  [%-4s] %-34s %4d/%-4d vectors\n", bad ? "FAIL" : "PASS", fname, n - bad, n);
}

static void run_wycheproof_mlkem_decaps(const char *fname, minipq_alg alg) {
    kat_file_t f;
    if (kat_open(&f, fname) != 0) { g_error++; return; }
    minipq_sizes sz;
    minipq_get_sizes(alg, &sz);
    kat_case_t c;
    int n = 0, bad = 0;
    while (kat_next(&f, &c)) {
        const char *tc = kat_get(&c, "tc");
        const char *res = kat_get(&c, "result");
        int want_valid = (res && strcmp(res, "valid") == 0);
        size_t dkl, cl, kl;
        uint8_t *dk = hex_alloc(&c, "dk", &dkl);
        uint8_t *ct = hex_alloc(&c, "c", &cl);
        uint8_t *k_exp = hex_alloc(&c, "k", &kl);
        uint8_t ss[32];
        int rc = minipq_kem_decaps(alg, ss, 32, ct, cl, dk, dkl);
        g_ops++;
        int ok = 0;
        if (want_valid) {
            ok = (rc == MINIPQ_OK && kl == 32 && memcmp(ss, k_exp, 32) == 0);
        } else {
            ok = (rc != MINIPQ_OK);
        }
        if (!ok) bad++;
        record_vec(ok, fname, tc, "wycheproof decaps mismatch");
        n++;
        free(dk); free(ct); free(k_exp);
    }
    if (kat_err(&f)) g_error++;
    kat_close(&f);
    printf("  [%-4s] %-34s %4d/%-4d vectors\n", bad ? "FAIL" : "PASS", fname, n - bad, n);
}

static void run_wycheproof_mlkem_combined(const char *fname, minipq_alg alg) {
    kat_file_t f;
    if (kat_open(&f, fname) != 0) { g_error++; return; }
    minipq_sizes sz;
    minipq_get_sizes(alg, &sz);
    kat_case_t c;
    int n = 0, bad = 0;
    while (kat_next(&f, &c)) {
        const char *tc = kat_get(&c, "tc");
        const char *res = kat_get(&c, "result");
        int want_valid = (res && strcmp(res, "valid") == 0);
        size_t sl, ekl, cl, kl;
        uint8_t *seed = hex_alloc(&c, "seed", &sl);
        uint8_t *ek_exp = hex_alloc(&c, "ek", &ekl);
        uint8_t *ct = hex_alloc(&c, "c", &cl);
        uint8_t *k_exp = hex_alloc(&c, "k", &kl);
        uint8_t *pk = (uint8_t *)malloc(sz.pk);
        uint8_t *sk = (uint8_t *)malloc(sz.sk);
        uint8_t ss[32];
        int ok = 0;
        if (sl == 64) {
            int rc1 = minipq_kem_keypair_derand(alg, pk, sz.pk, sk, sz.sk, seed, 32, seed + 32, 32);
            int rc2 = minipq_kem_decaps(alg, ss, 32, ct, cl, sk, sz.sk);
            g_ops += 2;
            if (want_valid) {
                ok = (rc1 == MINIPQ_OK && rc2 == MINIPQ_OK &&
                      ekl == sz.pk && memcmp(pk, ek_exp, sz.pk) == 0 &&
                      kl == 32 && memcmp(ss, k_exp, 32) == 0);
            } else {
                ok = (rc1 != MINIPQ_OK || rc2 != MINIPQ_OK);
            }
        } else {
            int rc1 = minipq_kem_keypair_derand(alg, pk, sz.pk, sk, sz.sk, seed, sl, seed, 0);
            g_ops++;
            ok = (!want_valid && rc1 != MINIPQ_OK);
        }
        if (!ok) bad++;
        record_vec(ok, fname, tc, "wycheproof combined mismatch");
        n++;
        free(seed); free(ek_exp); free(ct); free(k_exp); free(pk); free(sk);
    }
    if (kat_err(&f)) g_error++;
    kat_close(&f);
    printf("  [%-4s] %-34s %4d/%-4d vectors\n", bad ? "FAIL" : "PASS", fname, n - bad, n);
}

static void run_acvp_mldsa_keygen(const char *fname, minipq_alg alg) {
    kat_file_t f;
    if (kat_open(&f, fname) != 0) { g_error++; return; }
    minipq_sizes sz;
    minipq_get_sizes(alg, &sz);
    kat_case_t c;
    int n = 0, bad = 0;
    while (kat_next(&f, &c)) {
        const char *tc = kat_get(&c, "tc");
        size_t sl, pkl, skl;
        uint8_t *seed = hex_alloc(&c, "seed", &sl);
        uint8_t *pk_exp = hex_alloc(&c, "pk", &pkl);
        uint8_t *sk_exp = hex_alloc(&c, "sk", &skl);
        uint8_t *pk = (uint8_t *)malloc(sz.pk);
        uint8_t *sk = (uint8_t *)malloc(sz.sk);
        int rc = minipq_dsa_keypair_derand(alg, pk, sz.pk, sk, sz.sk, seed, sl);
        g_ops++;
        int ok = (rc == MINIPQ_OK && pkl == sz.pk && skl == sz.sk &&
                  memcmp(pk, pk_exp, sz.pk) == 0 && memcmp(sk, sk_exp, sz.sk) == 0);
        if (!ok) bad++;
        record_vec(ok, fname, tc, "dsa keygen mismatch");
        n++;
        free(seed); free(pk_exp); free(sk_exp); free(pk); free(sk);
    }
    if (kat_err(&f)) g_error++;
    kat_close(&f);
    printf("  [%-4s] %-34s %4d/%-4d vectors\n", bad ? "FAIL" : "PASS", fname, n - bad, n);
}

static void run_acvp_mldsa_siggen(const char *fname, minipq_alg alg) {
    kat_file_t f;
    if (kat_open(&f, fname) != 0) { g_error++; return; }
    minipq_sizes sz;
    minipq_get_sizes(alg, &sz);
    kat_case_t c;
    int n = 0, bad = 0;
    while (kat_next(&f, &c)) {
        const char *tc = kat_get(&c, "tc");
        const char *det = kat_get(&c, "det");
        size_t skl, ml, ctxl, rndl, sigl;
        uint8_t *sk = hex_alloc(&c, "sk", &skl);
        uint8_t *msg = hex_alloc(&c, "msg", &ml);
        uint8_t *ctx = hex_alloc(&c, "ctx", &ctxl);
        uint8_t *rnd = hex_alloc(&c, "rnd", &rndl);
        uint8_t *sig_exp = hex_alloc(&c, "sig", &sigl);
        uint8_t *sig = (uint8_t *)malloc(sz.sig);
        int rc;
        if (det && strcmp(det, "1") == 0) {
            rc = minipq_dsa_sign_deterministic(alg, sig, sz.sig, msg, ml, ctx, ctxl, sk, skl);
        } else {
            rc = minipq_dsa_sign_derand(alg, sig, sz.sig, msg, ml, ctx, ctxl, sk, skl, rnd, rndl);
        }
        g_ops++;
        int ok = (rc == MINIPQ_OK && sigl == sz.sig && memcmp(sig, sig_exp, sz.sig) == 0);
        if (!ok) bad++;
        record_vec(ok, fname, tc, "dsa siggen mismatch");
        n++;
        free(sk); free(msg); free(ctx); free(rnd); free(sig_exp); free(sig);
    }
    if (kat_err(&f)) g_error++;
    kat_close(&f);
    printf("  [%-4s] %-34s %4d/%-4d vectors\n", bad ? "FAIL" : "PASS", fname, n - bad, n);
}

static void run_mldsa_verify_file(const char *fname, minipq_alg alg, int is_wycheproof) {
    kat_file_t f;
    if (kat_open(&f, fname) != 0) { g_error++; return; }
    kat_case_t c;
    int n = 0, bad = 0;
    while (kat_next(&f, &c)) {
        const char *tc = kat_get(&c, "tc");
        int want_valid;
        if (is_wycheproof) {
            const char *res = kat_get(&c, "result");
            want_valid = (res && strcmp(res, "valid") == 0);
        } else {
            const char *passed = kat_get(&c, "passed");
            want_valid = (passed && strcmp(passed, "1") == 0);
        }
        size_t pkl, ml, ctxl, sigl;
        uint8_t *pk  = hex_alloc(&c, "pk", &pkl);
        uint8_t *msg = hex_alloc(&c, "msg", &ml);
        uint8_t *ctx = hex_alloc(&c, "ctx", &ctxl);
        uint8_t *sig = hex_alloc(&c, "sig", &sigl);
        int rc = minipq_dsa_verify(alg, sig, sigl, msg, ml, ctx, ctxl, pk, pkl);
        g_ops++;
        int ok = ((rc == MINIPQ_OK) == want_valid);
        if (!ok) bad++;
        record_vec(ok, fname, tc, "dsa verify mismatch");
        n++;
        free(pk); free(msg); free(ctx); free(sig);
    }
    if (kat_err(&f)) g_error++;
    kat_close(&f);
    printf("  [%-4s] %-34s %4d/%-4d vectors\n", bad ? "FAIL" : "PASS", fname, n - bad, n);
}

int main(void) {
    double t0 = campaign_now_sec();

    printf("===============================================================================\n");
    printf("minipq v0.1 — Full NIST ACVP + C2SP Wycheproof Vector Campaign\n");
    printf("===============================================================================\n");

#ifdef CAMPAIGN_INCLUDE_DIST
    run_fips202_file("acvp-sha3-256", 0);
    run_fips202_file("acvp-sha3-512", 1);
    run_fips202_file("acvp-shake128", 2);
    run_fips202_file("acvp-shake256", 3);
#endif

    run_acvp_mlkem_keygen("acvp-mlkem512-keygen", MINIPQ_MLKEM512);
    run_acvp_mlkem_keygen("acvp-mlkem768-keygen", MINIPQ_MLKEM768);
    run_acvp_mlkem_keygen("acvp-mlkem1024-keygen", MINIPQ_MLKEM1024);

    run_acvp_mlkem_encapdecap("acvp-mlkem512-encapdecap", MINIPQ_MLKEM512);
    run_acvp_mlkem_encapdecap("acvp-mlkem768-encapdecap", MINIPQ_MLKEM768);
    run_acvp_mlkem_encapdecap("acvp-mlkem1024-encapdecap", MINIPQ_MLKEM1024);

    run_acvp_mlkem_keycheck("acvp-mlkem512-keycheck", MINIPQ_MLKEM512);
    run_acvp_mlkem_keycheck("acvp-mlkem768-keycheck", MINIPQ_MLKEM768);
    run_acvp_mlkem_keycheck("acvp-mlkem1024-keycheck", MINIPQ_MLKEM1024);

    run_wycheproof_mlkem_keygen("wycheproof-mlkem512-keygen", MINIPQ_MLKEM512);
    run_wycheproof_mlkem_keygen("wycheproof-mlkem768-keygen", MINIPQ_MLKEM768);
    run_wycheproof_mlkem_keygen("wycheproof-mlkem1024-keygen", MINIPQ_MLKEM1024);

    run_wycheproof_mlkem_encaps("wycheproof-mlkem512-encaps", MINIPQ_MLKEM512);
    run_wycheproof_mlkem_encaps("wycheproof-mlkem768-encaps", MINIPQ_MLKEM768);
    run_wycheproof_mlkem_encaps("wycheproof-mlkem1024-encaps", MINIPQ_MLKEM1024);

    run_wycheproof_mlkem_decaps("wycheproof-mlkem512-decaps", MINIPQ_MLKEM512);
    run_wycheproof_mlkem_decaps("wycheproof-mlkem768-decaps", MINIPQ_MLKEM768);
    run_wycheproof_mlkem_decaps("wycheproof-mlkem1024-decaps", MINIPQ_MLKEM1024);

    run_wycheproof_mlkem_combined("wycheproof-mlkem512", MINIPQ_MLKEM512);
    run_wycheproof_mlkem_combined("wycheproof-mlkem768", MINIPQ_MLKEM768);
    run_wycheproof_mlkem_combined("wycheproof-mlkem1024", MINIPQ_MLKEM1024);

    run_acvp_mldsa_keygen("acvp-mldsa44-keygen", MINIPQ_MLDSA44);
    run_acvp_mldsa_keygen("acvp-mldsa65-keygen", MINIPQ_MLDSA65);
    run_acvp_mldsa_keygen("acvp-mldsa87-keygen", MINIPQ_MLDSA87);

    run_acvp_mldsa_siggen("acvp-mldsa44-siggen", MINIPQ_MLDSA44);
    run_acvp_mldsa_siggen("acvp-mldsa65-siggen", MINIPQ_MLDSA65);
    run_acvp_mldsa_siggen("acvp-mldsa87-siggen", MINIPQ_MLDSA87);

    run_mldsa_verify_file("acvp-mldsa44-sigver", MINIPQ_MLDSA44, 0);
    run_mldsa_verify_file("acvp-mldsa65-sigver", MINIPQ_MLDSA65, 0);
    run_mldsa_verify_file("acvp-mldsa87-sigver", MINIPQ_MLDSA87, 0);

    run_mldsa_verify_file("wycheproof-mldsa44-verify", MINIPQ_MLDSA44, 1);
    run_mldsa_verify_file("wycheproof-mldsa65-verify", MINIPQ_MLDSA65, 1);
    run_mldsa_verify_file("wycheproof-mldsa87-verify", MINIPQ_MLDSA87, 1);

    double elapsed = campaign_now_sec() - t0;

    printf("-------------------------------------------------------------------------------\n");
    printf("VECTORS=%llu  OPS=%llu  ASSERTS=%llu  PASS=%llu  FAIL=%llu  SKIP=%llu  ERROR=%llu  TIME=%.2fs\n",
           (unsigned long long)g_vectors, (unsigned long long)g_ops,
           (unsigned long long)g_asserts, (unsigned long long)g_pass,
           (unsigned long long)g_fail, (unsigned long long)g_skip,
           (unsigned long long)g_error, elapsed);
    printf("===============================================================================\n");
    return (g_fail == 0 && g_error == 0) ? 0 : 1;
}
