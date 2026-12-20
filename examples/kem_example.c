/*
 * examples/kem_example.c — Minimal ML-KEM-768 key exchange with OS CSPRNG.
 *
 * Drop-in build using dist/:
 *   cc -std=c11 -O2 -Idist examples/kem_example.c dist/minipq.c -o kem_example
 */

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "minipq.h"

#include <stdio.h>
#include <string.h>

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#include <stdlib.h>
static int os_rng(uint8_t *out, size_t len, void *ctx) {
    (void)ctx;
    arc4random_buf(out, len);
    return 0;
}
#elif defined(__linux__)
#include <errno.h>
#include <sys/random.h>
static int os_rng(uint8_t *out, size_t len, void *ctx) {
    (void)ctx;
    size_t done = 0;
    while (done < len) {
        ssize_t n = getrandom(out + done, len - done, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        done += (size_t)n;
    }
    return 0;
}
#else
#include <fcntl.h>
#include <unistd.h>
static int os_rng(uint8_t *out, size_t len, void *ctx) {
    (void)ctx;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    size_t done = 0;
    while (done < len) {
        ssize_t n = read(fd, out + done, len - done);
        if (n <= 0) { close(fd); return -1; }
        done += (size_t)n;
    }
    close(fd);
    return 0;
}
#endif

int main(void) {
    uint8_t pk[MINIPQ_MLKEM768_PK_BYTES];
    uint8_t sk[MINIPQ_MLKEM768_SK_BYTES];
    uint8_t ct[MINIPQ_MLKEM768_CT_BYTES];
    uint8_t ss_bob[MINIPQ_MLKEM768_SS_BYTES];
    uint8_t ss_alice[MINIPQ_MLKEM768_SS_BYTES];

    if (minipq_kem_keypair(MINIPQ_MLKEM768, pk, sizeof(pk), sk, sizeof(sk), os_rng, NULL) != MINIPQ_OK ||
        minipq_kem_encaps(MINIPQ_MLKEM768, ct, sizeof(ct), ss_bob, sizeof(ss_bob), pk, sizeof(pk), os_rng, NULL) != MINIPQ_OK ||
        minipq_kem_decaps(MINIPQ_MLKEM768, ss_alice, sizeof(ss_alice), ct, sizeof(ct), sk, sizeof(sk)) != MINIPQ_OK) {
        minipq_zeroize(sk, sizeof(sk));
        minipq_zeroize(ss_bob, sizeof(ss_bob));
        minipq_zeroize(ss_alice, sizeof(ss_alice));
        fprintf(stderr, "ML-KEM-768 operation failed\n");
        return 1;
    }

    int match = (memcmp(ss_bob, ss_alice, sizeof(ss_bob)) == 0);
    minipq_zeroize(sk, sizeof(sk));
    minipq_zeroize(ss_bob, sizeof(ss_bob));
    minipq_zeroize(ss_alice, sizeof(ss_alice));

    printf("ML-KEM-768 shared secret match: %s\n", match ? "YES" : "NO");
    return match ? 0 : 1;
}
