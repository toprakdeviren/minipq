#define _POSIX_C_SOURCE 200809L
/*
 * campaign_dudect.c — Empirical Welch t-test timing scan (dudect methodology)
 * on dist/minipq.c ML-KEM-512/768/1024 decapsulation (valid vs tampered CT)
 * plus a positive leaky control to calibrate detector sensitivity.
 *
 * NOTE: Empirical timing scans are NOT a formal proof of constant-time execution.
 */

#include "minipq.h"

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__x86_64__)
static inline uint64_t rdtsc_now(void) {
    uint32_t lo, hi;
    __asm__ volatile("lfence\nrdtsc" : "=a"(lo), "=d"(hi) :: "memory");
    return ((uint64_t)hi << 32) | lo;
}
#elif defined(__aarch64__)
static inline uint64_t rdtsc_now(void) {
    uint64_t t;
    __asm__ volatile("isb\nmrs %0, cntvct_el0" : "=r"(t) :: "memory");
    return t;
}
#else
#include <time.h>
static inline uint64_t rdtsc_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
#endif

static uint64_t g_s = 0x51DECA112026ULL;
static uint64_t rnd64(void) {
    uint64_t x = g_s;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    g_s = x;
    return x * 0x2545F4914F6CDD1DULL;
}
static int rng_cb(uint8_t *out, size_t len, void *ctx) {
    (void)ctx;
    for (size_t i = 0; i < len; i++) out[i] = (uint8_t)(rnd64() >> 56);
    return 0;
}

typedef struct { double n, mean, m2; } welford_t;
static void welford_push(welford_t *w, double x) {
    w->n += 1.0;
    double d = x - w->mean;
    w->mean += d / w->n;
    w->m2 += d * (x - w->mean);
}
static double welch_t(const welford_t *a, const welford_t *b) {
    double va = a->m2 / (a->n - 1.0);
    double vb = b->m2 / (b->n - 1.0);
    double denom = sqrt(va / a->n + vb / b->n);
    return denom > 0.0 ? fabs((a->mean - b->mean) / denom) : 0.0;
}

/* Positive leaky control: early-exit byte loop */
static volatile uint8_t g_sink;
static void leaky_control(const uint8_t *a, const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i]) { g_sink = a[i]; return; }
    }
    g_sink = 1;
}

static double run_kem_dudect(minipq_alg alg, const char *name, int samples) {
    minipq_sizes sz;
    minipq_get_sizes(alg, &sz);
    uint8_t *pk = malloc(sz.pk), *sk = malloc(sz.sk);
    uint8_t *ct_valid = malloc(sz.ct), *ct_bad = malloc(sz.ct);
    uint8_t ss[32];
    minipq_kem_keypair(alg, pk, sz.pk, sk, sz.sk, rng_cb, NULL);
    minipq_kem_encaps(alg, ct_valid, sz.ct, ss, 32, pk, sz.pk, rng_cb, NULL);
    memcpy(ct_bad, ct_valid, sz.ct);
    ct_bad[0] ^= 0x01u;

    /* Warmup */
    for (int i = 0; i < 500; i++) {
        minipq_kem_decaps(alg, ss, 32, (i & 1) ? ct_valid : ct_bad, sz.ct, sk, sz.sk);
    }

    welford_t w0 = {0}, w1 = {0};
    /* Collect trimmed timings (drop top 1% OS interrupts) */
    uint64_t *t0 = malloc((size_t)samples * sizeof(uint64_t));
    uint64_t *t1 = malloc((size_t)samples * sizeof(uint64_t));
    int n0 = 0, n1 = 0;
    for (int i = 0; i < samples; i++) {
        int cls = (int)(rnd64() & 1u);
        const uint8_t *ct = cls ? ct_bad : ct_valid;
        uint64_t a = rdtsc_now();
        minipq_kem_decaps(alg, ss, 32, ct, sz.ct, sk, sz.sk);
        uint64_t b = rdtsc_now();
        g_sink ^= ss[0];
        if (cls == 0) t0[n0++] = b - a;
        else          t1[n1++] = b - a;
    }

    /* Simple outlier cap: 3x median-approx (95th pct cutoff via mean*2) */
    double sum0 = 0, sum1 = 0;
    for (int i = 0; i < n0; i++) sum0 += (double)t0[i];
    for (int i = 0; i < n1; i++) sum1 += (double)t1[i];
    double cap = 2.0 * (sum0 / n0 + sum1 / n1) * 0.5;
    for (int i = 0; i < n0; i++) if ((double)t0[i] <= cap) welford_push(&w0, (double)t0[i]);
    for (int i = 0; i < n1; i++) if ((double)t1[i] <= cap) welford_push(&w1, (double)t1[i]);

    double t = welch_t(&w0, &w1);
    printf("  %-24s samples=%d  mean0=%.1f  mean1=%.1f  |t|=%.2f  (%s)\n",
           name, samples, w0.mean, w1.mean, t, t < 4.5 ? "PASS < 4.5" : "OBSERVATION >= 4.5");
    free(pk); free(sk); free(ct_valid); free(ct_bad); free(t0); free(t1);
    return t;
}

int main(void) {
    printf("===============================================================================\n");
    printf("minipq v0.1 — Empirical Timing Scan (dudect Welch t-test on dist/minipq.c)\n");
    printf("===============================================================================\n");

    /* Positive control (expected |t| >> 4.5) */
    uint8_t a[4096], b_same[4096], b_diff[4096];
    memset(a, 0x55, sizeof(a));
    memcpy(b_same, a, sizeof(a));
    memcpy(b_diff, a, sizeof(a));
    b_diff[0] ^= 0x01u;
    welford_t wc0 = {0}, wc1 = {0};
    for (int i = 0; i < 40000; i++) {
        int cls = (int)(rnd64() & 1u);
        uint64_t t0 = rdtsc_now();
        leaky_control(a, cls ? b_diff : b_same, sizeof(a));
        uint64_t t1 = rdtsc_now();
        if (cls == 0) welford_push(&wc0, (double)(t1 - t0));
        else          welford_push(&wc1, (double)(t1 - t0));
    }
    double tc = welch_t(&wc0, &wc1);
    printf("  %-24s samples=40000  |t|=%.2f  (%s)\n",
           "positive-leaky-control", tc, tc >= 4.5 ? "CALIBRATED (leak detected)" : "UNCALIBRATED");

    run_kem_dudect(MINIPQ_MLKEM512,  "mlkem512-decaps",  60000);
    run_kem_dudect(MINIPQ_MLKEM768,  "mlkem768-decaps",  60000);
    run_kem_dudect(MINIPQ_MLKEM1024, "mlkem1024-decaps", 60000);
    printf("===============================================================================\n");
    return 0;
}
