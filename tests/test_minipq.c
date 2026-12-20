/*
 * tests/test_minipq.c — Standalone API contract, round-trip, and negative
 * verification suite for minipq (runs against BOTH modular src/ and dist/).
 */

#include "minipq.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    uint64_t state;
    int fail_on_call;    /* >0: fail when calls >= fail_on_call */
    int partial_corrupt; /* 1: write partial bytes to out before returning -1 */
    int calls;
} test_rng_t;

static int test_rng_cb(uint8_t *out, size_t len, void *ctx) {
    test_rng_t *r = (test_rng_t *)ctx;
    r->calls++;
    if (r->fail_on_call > 0 && r->calls >= r->fail_on_call) {
        if (r->partial_corrupt && out && len > 0) {
            memset(out, 0xde, len / 2 + 1);
        }
        return -1;
    }
    for (size_t i = 0; i < len; i++) {
        uint64_t x = r->state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        r->state = x;
        out[i] = (uint8_t)((x * 0x2545F4914F6CDD1DULL) >> 56);
    }
    return 0;
}

static int is_all_byte(const uint8_t *buf, size_t len, uint8_t val) {
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != val) return 0;
    }
    return 1;
}

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, msg) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "  [FAIL] %s (line %d)\n", (msg), __LINE__); \
        g_fails++; \
    } \
} while (0)

#define TEST_KEM_SUITE(ALG, PK_SZ, SK_SZ, CT_SZ) do { \
    minipq_sizes sz; \
    CHECK(minipq_get_sizes((ALG), &sz) == MINIPQ_OK, #ALG " get_sizes"); \
    CHECK(sz.pk == (PK_SZ) && sz.sk == (SK_SZ) && sz.ct == (CT_SZ) && sz.ss == 32u && sz.sig == 0u, #ALG " sizes match"); \
    uint8_t pk[PK_SZ], sk[SK_SZ], ct[CT_SZ], ss1[32], ss2[32], ss_bad[32], ss_bad2[32]; \
    uint8_t d[32], z[32], m[32]; \
    memset(d, 0x11, 32); memset(z, 0x22, 32); memset(m, 0x33, 32); \
    test_rng_t rng = { 0x1020304050607080ULL ^ (uint64_t)(ALG), 0, 0, 0 }; \
    \
    /* 1. Valid round-trip */ \
    CHECK(minipq_kem_keypair((ALG), pk, sizeof(pk), sk, sizeof(sk), test_rng_cb, &rng) == MINIPQ_OK, #ALG " keypair"); \
    CHECK(minipq_kem_encaps((ALG), ct, sizeof(ct), ss1, sizeof(ss1), pk, sizeof(pk), test_rng_cb, &rng) == MINIPQ_OK, #ALG " encaps"); \
    CHECK(minipq_kem_decaps((ALG), ss2, sizeof(ss2), ct, sizeof(ct), sk, sizeof(sk)) == MINIPQ_OK, #ALG " decaps"); \
    CHECK(memcmp(ss1, ss2, 32) == 0, #ALG " shared secret match"); \
    \
    /* 2. Tampered ciphertext with valid dk -> MINIPQ_OK + deterministic implicit rejection != ss1 */ \
    ct[0] ^= 0x01u; \
    CHECK(minipq_kem_decaps((ALG), ss_bad, sizeof(ss_bad), ct, sizeof(ct), sk, sizeof(sk)) == MINIPQ_OK, #ALG " implicit reject ok"); \
    CHECK(minipq_kem_decaps((ALG), ss_bad2, sizeof(ss_bad2), ct, sizeof(ct), sk, sizeof(sk)) == MINIPQ_OK, #ALG " implicit reject repeat"); \
    CHECK(memcmp(ss_bad, ss1, 32) != 0, #ALG " implicit reject != valid ss"); \
    CHECK(memcmp(ss_bad, ss_bad2, 32) == 0, #ALG " implicit reject deterministic"); \
    ct[0] ^= 0x01u; \
    \
    /* 3. Mandatory FIPS 203 §7.2 ek check in encaps & encaps_derand */ \
    uint8_t bad_pk[PK_SZ]; \
    memcpy(bad_pk, pk, sizeof(pk)); \
    bad_pk[0] = 0xffu; bad_pk[1] = 0xffu; bad_pk[2] = 0xffu; \
    memset(ct, 0xaa, sizeof(ct)); memset(ss1, 0xaa, sizeof(ss1)); \
    int calls_before = rng.calls; \
    CHECK(minipq_kem_encaps((ALG), ct, sizeof(ct), ss1, sizeof(ss1), bad_pk, sizeof(bad_pk), test_rng_cb, &rng) == MINIPQ_ERR_INVALID_KEY, #ALG " encaps rejects invalid ek"); \
    CHECK(rng.calls == calls_before, #ALG " encaps skips rng on invalid ek"); \
    CHECK(is_all_byte(ct, sizeof(ct), 0) && is_all_byte(ss1, sizeof(ss1), 0), #ALG " encaps wipes outputs on invalid ek"); \
    memset(ct, 0xaa, sizeof(ct)); memset(ss1, 0xaa, sizeof(ss1)); \
    CHECK(minipq_kem_encaps_derand((ALG), ct, sizeof(ct), ss1, sizeof(ss1), bad_pk, sizeof(bad_pk), m, sizeof(m)) == MINIPQ_ERR_INVALID_KEY, #ALG " encaps_derand rejects invalid ek"); \
    CHECK(is_all_byte(ct, sizeof(ct), 0) && is_all_byte(ss1, sizeof(ss1), 0), #ALG " encaps_derand wipes outputs on invalid ek"); \
    \
    /* 4. Mandatory FIPS 203 §7.3 dk check in decaps */ \
    uint8_t bad_sk[SK_SZ]; \
    memcpy(bad_sk, sk, sizeof(sk)); \
    bad_sk[sizeof(bad_sk) - 40] ^= 0x80u; \
    memset(ss2, 0xaa, sizeof(ss2)); \
    CHECK(minipq_kem_decaps((ALG), ss2, sizeof(ss2), ct, sizeof(ct), bad_sk, sizeof(bad_sk)) == MINIPQ_ERR_INVALID_KEY, #ALG " decaps rejects invalid dk"); \
    CHECK(is_all_byte(ss2, sizeof(ss2), 0), #ALG " decaps wipes ss on invalid dk"); \
    \
    /* 5. RNG failures: 1st call, 2nd call, partial write before error, and encaps RNG failure */ \
    CHECK(minipq_kem_keypair((ALG), pk, sizeof(pk), sk, sizeof(sk), NULL, NULL) == MINIPQ_ERR_INVALID_ARG, #ALG " keypair rejects NULL rng"); \
    CHECK(minipq_kem_encaps((ALG), ct, sizeof(ct), ss1, sizeof(ss1), pk, sizeof(pk), NULL, NULL) == MINIPQ_ERR_INVALID_ARG, #ALG " encaps rejects NULL rng"); \
    \
    uint8_t tmp_pk[PK_SZ], tmp_sk[SK_SZ]; \
    test_rng_t fail1 = { 0x1234ULL, 1, 1, 0 }; \
    memset(tmp_pk, 0xbb, sizeof(tmp_pk)); memset(tmp_sk, 0xbb, sizeof(tmp_sk)); \
    CHECK(minipq_kem_keypair((ALG), tmp_pk, sizeof(tmp_pk), tmp_sk, sizeof(tmp_sk), test_rng_cb, &fail1) == MINIPQ_ERR_RNG, #ALG " keypair 1st RNG partial fail"); \
    CHECK(is_all_byte(tmp_pk, sizeof(tmp_pk), 0) && is_all_byte(tmp_sk, sizeof(tmp_sk), 0), #ALG " keypair wipes on 1st RNG fail"); \
    \
    test_rng_t fail2 = { 0x5678ULL, 2, 1, 0 }; \
    memset(tmp_pk, 0xbb, sizeof(tmp_pk)); memset(tmp_sk, 0xbb, sizeof(tmp_sk)); \
    CHECK(minipq_kem_keypair((ALG), tmp_pk, sizeof(tmp_pk), tmp_sk, sizeof(tmp_sk), test_rng_cb, &fail2) == MINIPQ_ERR_RNG, #ALG " keypair 2nd RNG partial fail"); \
    CHECK(fail2.calls == 2, #ALG " keypair actually reached 2nd RNG call"); \
    CHECK(is_all_byte(tmp_pk, sizeof(tmp_pk), 0) && is_all_byte(tmp_sk, sizeof(tmp_sk), 0), #ALG " keypair wipes on 2nd RNG fail"); \
    \
    /* Re-generate valid keypair for encaps RNG failure test */ \
    CHECK(minipq_kem_keypair((ALG), pk, sizeof(pk), sk, sizeof(sk), test_rng_cb, &rng) == MINIPQ_OK, #ALG " regen keypair"); \
    test_rng_t enc_fail = { 0x9999ULL, 1, 1, 0 }; \
    memset(ct, 0xcc, sizeof(ct)); memset(ss1, 0xcc, sizeof(ss1)); \
    CHECK(minipq_kem_encaps((ALG), ct, sizeof(ct), ss1, sizeof(ss1), pk, sizeof(pk), test_rng_cb, &enc_fail) == MINIPQ_ERR_RNG, #ALG " encaps RNG partial fail"); \
    CHECK(is_all_byte(ct, sizeof(ct), 0) && is_all_byte(ss1, sizeof(ss1), 0), #ALG " encaps wipes on RNG fail"); \
    \
    /* 6. Wrong lengths: wrong-sized output untouched, right-sized output wiped */ \
    memset(tmp_pk, 0x5a, sizeof(tmp_pk)); memset(tmp_sk, 0x6b, sizeof(tmp_sk)); \
    CHECK(minipq_kem_keypair((ALG), tmp_pk, sizeof(tmp_pk) - 1, tmp_sk, sizeof(tmp_sk), test_rng_cb, &rng) == MINIPQ_ERR_INVALID_LEN, #ALG " short pk"); \
    CHECK(is_all_byte(tmp_pk, sizeof(tmp_pk), 0x5a), #ALG " wrong-sized pk untouched"); \
    CHECK(is_all_byte(tmp_sk, sizeof(tmp_sk), 0), #ALG " right-sized sk wiped on pk len err"); \
    memset(ss1, 0x7c, sizeof(ss1)); \
    CHECK(minipq_kem_encaps((ALG), ct, sizeof(ct), ss1, 31, pk, sizeof(pk), test_rng_cb, &rng) == MINIPQ_ERR_INVALID_LEN, #ALG " short ss"); \
    CHECK(is_all_byte(ss1, sizeof(ss1), 0x7c), #ALG " wrong-sized ss untouched"); \
    CHECK(minipq_kem_decaps((ALG), ss2, sizeof(ss2), ct, sizeof(ct) - 1, sk, sizeof(sk)) == MINIPQ_ERR_INVALID_LEN, #ALG " short ct"); \
    \
    /* 7. NULL pointer matrix & deterministic API error paths */ \
    CHECK(minipq_kem_keypair((ALG), NULL, sizeof(pk), tmp_sk, sizeof(tmp_sk), test_rng_cb, &rng) == MINIPQ_ERR_INVALID_ARG, #ALG " keypair NULL pk"); \
    CHECK(minipq_kem_keypair((ALG), tmp_pk, sizeof(tmp_pk), NULL, sizeof(sk), test_rng_cb, &rng) == MINIPQ_ERR_INVALID_ARG, #ALG " keypair NULL sk"); \
    CHECK(minipq_kem_encaps((ALG), NULL, sizeof(ct), ss1, sizeof(ss1), pk, sizeof(pk), test_rng_cb, &rng) == MINIPQ_ERR_INVALID_ARG, #ALG " encaps NULL ct"); \
    CHECK(minipq_kem_encaps((ALG), ct, sizeof(ct), ss1, sizeof(ss1), NULL, sizeof(pk), test_rng_cb, &rng) == MINIPQ_ERR_INVALID_ARG, #ALG " encaps NULL pk"); \
    CHECK(minipq_kem_decaps((ALG), NULL, sizeof(ss2), ct, sizeof(ct), sk, sizeof(sk)) == MINIPQ_ERR_INVALID_ARG, #ALG " decaps NULL ss"); \
    CHECK(minipq_kem_decaps((ALG), ss2, sizeof(ss2), NULL, sizeof(ct), sk, sizeof(sk)) == MINIPQ_ERR_INVALID_ARG, #ALG " decaps NULL ct"); \
    CHECK(minipq_kem_decaps((ALG), ss2, sizeof(ss2), ct, sizeof(ct), NULL, sizeof(sk)) == MINIPQ_ERR_INVALID_ARG, #ALG " decaps NULL sk"); \
    CHECK(minipq_kem_keypair_derand((ALG), tmp_pk, sizeof(tmp_pk), tmp_sk, sizeof(tmp_sk), d, 31, z, 32) == MINIPQ_ERR_INVALID_LEN, #ALG " keypair_derand short d"); \
    CHECK(minipq_kem_keypair_derand((ALG), tmp_pk, sizeof(tmp_pk), tmp_sk, sizeof(tmp_sk), d, 32, NULL, 32) == MINIPQ_ERR_INVALID_ARG, #ALG " keypair_derand NULL z"); \
    CHECK(minipq_kem_encaps_derand((ALG), ct, sizeof(ct), ss1, sizeof(ss1), pk, sizeof(pk), m, 31) == MINIPQ_ERR_INVALID_LEN, #ALG " encaps_derand short m"); \
    \
    /* 8. Wrong family / invalid alg leaves output buffers untouched */ \
    memset(tmp_pk, 0x3e, sizeof(tmp_pk)); memset(tmp_sk, 0x4f, sizeof(tmp_sk)); \
    CHECK(minipq_dsa_keypair((ALG), tmp_pk, sizeof(tmp_pk), tmp_sk, sizeof(tmp_sk), test_rng_cb, &rng) == MINIPQ_ERR_INVALID_ARG, #ALG " rejected by dsa_keypair"); \
    CHECK(is_all_byte(tmp_pk, sizeof(tmp_pk), 0x3e) && is_all_byte(tmp_sk, sizeof(tmp_sk), 0x4f), #ALG " wrong family leaves buffers untouched"); \
    CHECK(minipq_kem_keypair(MINIPQ_ALG_NONE, tmp_pk, sizeof(tmp_pk), tmp_sk, sizeof(tmp_sk), test_rng_cb, &rng) == MINIPQ_ERR_INVALID_ARG, #ALG " ALG_NONE rejected"); \
    CHECK(is_all_byte(tmp_pk, sizeof(tmp_pk), 0x3e) && is_all_byte(tmp_sk, sizeof(tmp_sk), 0x4f), #ALG " ALG_NONE leaves buffers untouched"); \
    \
    minipq_zeroize(sk, sizeof(sk)); \
    minipq_zeroize(bad_sk, sizeof(bad_sk)); \
    minipq_zeroize(tmp_sk, sizeof(tmp_sk)); \
    minipq_zeroize(ss1, sizeof(ss1)); \
    minipq_zeroize(ss2, sizeof(ss2)); \
} while (0)

#define TEST_DSA_SUITE(ALG, PK_SZ, SK_SZ, SIG_SZ) do { \
    minipq_sizes sz; \
    CHECK(minipq_get_sizes((ALG), &sz) == MINIPQ_OK, #ALG " get_sizes"); \
    CHECK(sz.pk == (PK_SZ) && sz.sk == (SK_SZ) && sz.sig == (SIG_SZ) && sz.ct == 0u && sz.ss == 0u, #ALG " sizes match"); \
    uint8_t pk[PK_SZ], sk[SK_SZ], sig1[SIG_SZ], sig2[SIG_SZ], sig_det1[SIG_SZ], sig_det2[SIG_SZ]; \
    uint8_t msg[32] = "minipq ML-DSA test message 2026"; \
    const uint8_t ctx[] = "minipq-ctx"; \
    const uint8_t bad_ctx[] = "minipq-BAD"; \
    test_rng_t rng = { 0x9988776655443322ULL ^ (uint64_t)(ALG), 0, 0, 0 }; \
    \
    /* 1. Hedged keypair + sign + verify */ \
    CHECK(minipq_dsa_keypair((ALG), pk, sizeof(pk), sk, sizeof(sk), test_rng_cb, &rng) == MINIPQ_OK, #ALG " keypair"); \
    CHECK(minipq_dsa_sign((ALG), sig1, sizeof(sig1), msg, sizeof(msg), ctx, sizeof(ctx) - 1, sk, sizeof(sk), test_rng_cb, &rng) == MINIPQ_OK, #ALG " hedged sign 1"); \
    CHECK(minipq_dsa_sign((ALG), sig2, sizeof(sig2), msg, sizeof(msg), ctx, sizeof(ctx) - 1, sk, sizeof(sk), test_rng_cb, &rng) == MINIPQ_OK, #ALG " hedged sign 2"); \
    CHECK(memcmp(sig1, sig2, sizeof(sig1)) != 0, #ALG " hedged sigs differ"); \
    CHECK(minipq_dsa_verify((ALG), sig1, sizeof(sig1), msg, sizeof(msg), ctx, sizeof(ctx) - 1, pk, sizeof(pk)) == MINIPQ_OK, #ALG " verify hedged 1"); \
    CHECK(minipq_dsa_verify((ALG), sig2, sizeof(sig2), msg, sizeof(msg), ctx, sizeof(ctx) - 1, pk, sizeof(pk)) == MINIPQ_OK, #ALG " verify hedged 2"); \
    \
    /* 2. Explicit deterministic sign */ \
    CHECK(minipq_dsa_sign_deterministic((ALG), sig_det1, sizeof(sig_det1), msg, sizeof(msg), ctx, sizeof(ctx) - 1, sk, sizeof(sk)) == MINIPQ_OK, #ALG " det sign 1"); \
    CHECK(minipq_dsa_sign_deterministic((ALG), sig_det2, sizeof(sig_det2), msg, sizeof(msg), ctx, sizeof(ctx) - 1, sk, sizeof(sk)) == MINIPQ_OK, #ALG " det sign 2"); \
    CHECK(memcmp(sig_det1, sig_det2, sizeof(sig_det1)) == 0, #ALG " det sigs identical"); \
    CHECK(minipq_dsa_verify((ALG), sig_det1, sizeof(sig_det1), msg, sizeof(msg), ctx, sizeof(ctx) - 1, pk, sizeof(pk)) == MINIPQ_OK, #ALG " verify det"); \
    \
    /* 3. Boundary context lengths: 0 (NULL ptr), 255 (max valid), 256 (invalid) */ \
    CHECK(minipq_dsa_sign_deterministic((ALG), sig_det1, sizeof(sig_det1), NULL, 0, NULL, 0, sk, sizeof(sk)) == MINIPQ_OK, #ALG " empty msg/ctx sign"); \
    CHECK(minipq_dsa_verify((ALG), sig_det1, sizeof(sig_det1), NULL, 0, NULL, 0, pk, sizeof(pk)) == MINIPQ_OK, #ALG " empty msg/ctx verify"); \
    uint8_t ctx255[255]; memset(ctx255, 0x25, sizeof(ctx255)); \
    CHECK(minipq_dsa_sign((ALG), sig2, sizeof(sig2), msg, sizeof(msg), ctx255, 255, sk, sizeof(sk), test_rng_cb, &rng) == MINIPQ_OK, #ALG " ctx_len=255 sign accepted"); \
    CHECK(minipq_dsa_verify((ALG), sig2, sizeof(sig2), msg, sizeof(msg), ctx255, 255, pk, sizeof(pk)) == MINIPQ_OK, #ALG " ctx_len=255 verify accepted"); \
    uint8_t ctx256[256]; memset(ctx256, 0x42, sizeof(ctx256)); \
    int calls_before = rng.calls; \
    CHECK(minipq_dsa_sign((ALG), sig2, sizeof(sig2), msg, sizeof(msg), ctx256, 256, sk, sizeof(sk), test_rng_cb, &rng) == MINIPQ_ERR_INVALID_LEN, #ALG " sign rejects ctx=256"); \
    CHECK(rng.calls == calls_before, #ALG " sign skips rng on ctx=256"); \
    CHECK(minipq_dsa_sign_deterministic((ALG), sig2, sizeof(sig2), msg, sizeof(msg), ctx256, 256, sk, sizeof(sk)) == MINIPQ_ERR_INVALID_LEN, #ALG " det sign rejects ctx=256"); \
    CHECK(minipq_dsa_verify((ALG), sig1, sizeof(sig1), msg, sizeof(msg), ctx256, 256, pk, sizeof(pk)) == MINIPQ_ERR_INVALID_LEN, #ALG " verify rejects ctx=256"); \
    \
    /* 4. Negative verification */ \
    sig1[0] ^= 0x01u; \
    CHECK(minipq_dsa_verify((ALG), sig1, sizeof(sig1), msg, sizeof(msg), ctx, sizeof(ctx) - 1, pk, sizeof(pk)) == MINIPQ_ERR_VERIFY, #ALG " reject flipped sig"); \
    sig1[0] ^= 0x01u; \
    msg[0] ^= 0x01u; \
    CHECK(minipq_dsa_verify((ALG), sig1, sizeof(sig1), msg, sizeof(msg), ctx, sizeof(ctx) - 1, pk, sizeof(pk)) == MINIPQ_ERR_VERIFY, #ALG " reject flipped msg"); \
    msg[0] ^= 0x01u; \
    CHECK(minipq_dsa_verify((ALG), sig1, sizeof(sig1), msg, sizeof(msg), bad_ctx, sizeof(bad_ctx) - 1, pk, sizeof(pk)) == MINIPQ_ERR_VERIFY, #ALG " reject wrong ctx"); \
    \
    /* 5. NULL RNG rejected, DSA keypair & sign RNG partial-write failure wipe outputs */ \
    uint8_t tmp_pk[PK_SZ], tmp_sk[SK_SZ]; \
    test_rng_t kg_fail = { 0x44ULL, 1, 1, 0 }; \
    memset(tmp_pk, 0xaa, sizeof(tmp_pk)); memset(tmp_sk, 0xaa, sizeof(tmp_sk)); \
    CHECK(minipq_dsa_keypair((ALG), tmp_pk, sizeof(tmp_pk), tmp_sk, sizeof(tmp_sk), test_rng_cb, &kg_fail) == MINIPQ_ERR_RNG, #ALG " keypair RNG partial fail"); \
    CHECK(is_all_byte(tmp_pk, sizeof(tmp_pk), 0) && is_all_byte(tmp_sk, sizeof(tmp_sk), 0), #ALG " keypair wipes on RNG fail"); \
    memset(sig2, 0xcc, sizeof(sig2)); \
    CHECK(minipq_dsa_sign((ALG), sig2, sizeof(sig2), msg, sizeof(msg), NULL, 0, sk, sizeof(sk), NULL, NULL) == MINIPQ_ERR_INVALID_ARG, #ALG " sign rejects NULL rng"); \
    CHECK(is_all_byte(sig2, sizeof(sig2), 0), #ALG " sign wipes sig on NULL rng"); \
    test_rng_t s_fail = { 0x55ULL, 1, 1, 0 }; \
    memset(sig2, 0xcc, sizeof(sig2)); \
    CHECK(minipq_dsa_sign((ALG), sig2, sizeof(sig2), msg, sizeof(msg), NULL, 0, sk, sizeof(sk), test_rng_cb, &s_fail) == MINIPQ_ERR_RNG, #ALG " sign RNG partial fail"); \
    CHECK(is_all_byte(sig2, sizeof(sig2), 0), #ALG " sign wipes sig on RNG fail"); \
    \
    /* 6. NULL pointer matrix, wrong lengths, deterministic API error paths, wrong family */ \
    CHECK(minipq_dsa_sign((ALG), sig2, sizeof(sig2), NULL, 1, NULL, 0, sk, sizeof(sk), test_rng_cb, &rng) == MINIPQ_ERR_INVALID_ARG, #ALG " sign NULL msg with len>0"); \
    CHECK(minipq_dsa_sign((ALG), sig2, sizeof(sig2), msg, sizeof(msg), NULL, 1, sk, sizeof(sk), test_rng_cb, &rng) == MINIPQ_ERR_INVALID_ARG, #ALG " sign NULL ctx with len>0"); \
    CHECK(minipq_dsa_verify((ALG), NULL, sizeof(sig1), msg, sizeof(msg), NULL, 0, pk, sizeof(pk)) == MINIPQ_ERR_INVALID_ARG, #ALG " verify NULL sig"); \
    CHECK(minipq_dsa_verify((ALG), sig1, sizeof(sig1), msg, sizeof(msg), NULL, 0, NULL, sizeof(pk)) == MINIPQ_ERR_INVALID_ARG, #ALG " verify NULL pk"); \
    uint8_t seed[32] = {0}; \
    CHECK(minipq_dsa_keypair_derand((ALG), tmp_pk, sizeof(tmp_pk), tmp_sk, sizeof(tmp_sk), seed, 31) == MINIPQ_ERR_INVALID_LEN, #ALG " keypair_derand short seed"); \
    CHECK(minipq_dsa_sign_derand((ALG), sig2, sizeof(sig2), msg, sizeof(msg), NULL, 0, sk, sizeof(sk), seed, 31) == MINIPQ_ERR_INVALID_LEN, #ALG " sign_derand short rnd"); \
    CHECK(minipq_dsa_sign_derand((ALG), sig2, sizeof(sig2), msg, sizeof(msg), NULL, 0, sk, sizeof(sk), NULL, 32) == MINIPQ_ERR_INVALID_ARG, #ALG " sign_derand NULL rnd"); \
    memset(sig2, 0x8d, sizeof(sig2)); \
    CHECK(minipq_dsa_sign((ALG), sig2, sizeof(sig2) - 1, msg, sizeof(msg), NULL, 0, sk, sizeof(sk), test_rng_cb, &rng) == MINIPQ_ERR_INVALID_LEN, #ALG " sign short sig"); \
    CHECK(is_all_byte(sig2, sizeof(sig2), 0x8d), #ALG " wrong-sized sig untouched"); \
    CHECK(minipq_dsa_verify((ALG), sig1, sizeof(sig1) - 1, msg, sizeof(msg), ctx, sizeof(ctx) - 1, pk, sizeof(pk)) == MINIPQ_ERR_INVALID_LEN, #ALG " verify short sig"); \
    CHECK(minipq_dsa_verify((ALG), sig1, sizeof(sig1), msg, sizeof(msg), ctx, sizeof(ctx) - 1, pk, sizeof(pk) - 1) == MINIPQ_ERR_INVALID_LEN, #ALG " verify short pk"); \
    memset(tmp_pk, 0x9e, sizeof(tmp_pk)); memset(tmp_sk, 0xaf, sizeof(tmp_sk)); \
    CHECK(minipq_kem_keypair((ALG), tmp_pk, sizeof(tmp_pk), tmp_sk, sizeof(tmp_sk), test_rng_cb, &rng) == MINIPQ_ERR_INVALID_ARG, #ALG " rejected by kem_keypair"); \
    CHECK(is_all_byte(tmp_pk, sizeof(tmp_pk), 0x9e) && is_all_byte(tmp_sk, sizeof(tmp_sk), 0xaf), #ALG " wrong family leaves buffers untouched"); \
    \
    minipq_zeroize(sk, sizeof(sk)); \
    minipq_zeroize(tmp_sk, sizeof(tmp_sk)); \
} while (0)

int main(void) {
    printf("minipq v0.1 — API Contract & Round-Trip Suite\n");

    minipq_sizes bad_sz;
    CHECK(minipq_get_sizes(MINIPQ_ALG_NONE, &bad_sz) == MINIPQ_ERR_INVALID_ARG, "get_sizes ALG_NONE");
    CHECK(minipq_get_sizes((minipq_alg)99, &bad_sz) == MINIPQ_ERR_INVALID_ARG, "get_sizes invalid enum");
    CHECK(minipq_get_sizes(MINIPQ_MLKEM768, NULL) == MINIPQ_ERR_INVALID_ARG, "get_sizes NULL");

    TEST_KEM_SUITE(MINIPQ_MLKEM512,  MINIPQ_MLKEM512_PK_BYTES,  MINIPQ_MLKEM512_SK_BYTES,  MINIPQ_MLKEM512_CT_BYTES);
    TEST_KEM_SUITE(MINIPQ_MLKEM768,  MINIPQ_MLKEM768_PK_BYTES,  MINIPQ_MLKEM768_SK_BYTES,  MINIPQ_MLKEM768_CT_BYTES);
    TEST_KEM_SUITE(MINIPQ_MLKEM1024, MINIPQ_MLKEM1024_PK_BYTES, MINIPQ_MLKEM1024_SK_BYTES, MINIPQ_MLKEM1024_CT_BYTES);

    TEST_DSA_SUITE(MINIPQ_MLDSA44, MINIPQ_MLDSA44_PK_BYTES, MINIPQ_MLDSA44_SK_BYTES, MINIPQ_MLDSA44_SIG_BYTES);
    TEST_DSA_SUITE(MINIPQ_MLDSA65, MINIPQ_MLDSA65_PK_BYTES, MINIPQ_MLDSA65_SK_BYTES, MINIPQ_MLDSA65_SIG_BYTES);
    TEST_DSA_SUITE(MINIPQ_MLDSA87, MINIPQ_MLDSA87_PK_BYTES, MINIPQ_MLDSA87_SK_BYTES, MINIPQ_MLDSA87_SIG_BYTES);

    printf("Result: %d/%d checks passed (%d failed)\n", g_checks - g_fails, g_checks, g_fails);
    return g_fails == 0 ? 0 : 1;
}
