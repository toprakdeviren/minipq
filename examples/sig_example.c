/*
 * examples/sig_example.c — Minimal ML-DSA-65 signing & verification with OS CSPRNG.
 *
 * Drop-in build using dist/:
 *   cc -std=c11 -O2 -Idist examples/sig_example.c dist/minipq.c -o sig_example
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
    uint8_t pk[MINIPQ_MLDSA65_PK_BYTES];
    uint8_t sk[MINIPQ_MLDSA65_SK_BYTES];
    uint8_t sig[MINIPQ_MLDSA65_SIG_BYTES];
    const uint8_t msg[] = "Hello post-quantum world";
    const uint8_t ctx[] = "example-v1";

    if (minipq_dsa_keypair(MINIPQ_MLDSA65, pk, sizeof(pk), sk, sizeof(sk), os_rng, NULL) != MINIPQ_OK ||
        minipq_dsa_sign(MINIPQ_MLDSA65, sig, sizeof(sig), msg, sizeof(msg) - 1,
                        ctx, sizeof(ctx) - 1, sk, sizeof(sk), os_rng, NULL) != MINIPQ_OK) {
        minipq_zeroize(sk, sizeof(sk));
        fprintf(stderr, "ML-DSA-65 signing failed\n");
        return 1;
    }

    int rc = minipq_dsa_verify(MINIPQ_MLDSA65, sig, sizeof(sig), msg, sizeof(msg) - 1,
                               ctx, sizeof(ctx) - 1, pk, sizeof(pk));
    minipq_zeroize(sk, sizeof(sk));

    printf("ML-DSA-65 signature verify: %s\n", rc == MINIPQ_OK ? "VALID" : "INVALID");
    return rc == MINIPQ_OK ? 0 : 1;
}
