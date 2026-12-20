#ifndef MINIPQ_INTERNAL_CT_H
#define MINIPQ_INTERNAL_CT_H

#include <stdint.h>

/* Constant-time helpers (internal only; not exposed in the public header).
 *
 * mpq_ct_barrier_u32: hides a value from compiler value-range analysis. If a
 * mask derived from secret data (0 or ~0) is used directly, an optimizer may
 * deduce that the operation is a no-op when mask == 0 and emit a secret-
 * dependent conditional branch (e.g., tbz on arm64 or andl+je on x86_64 at
 * -O3 / -flto). Passing the mask through this barrier prevents such branch
 * generation across GCC and Clang optimization levels.
 *
 * GCC/Clang: empty inline asm ("+r") emits no instructions and only breaks
 * value propagation. Other compilers fall back to a volatile round-trip. */
#if defined(__GNUC__) || defined(__clang__)
static inline uint32_t mpq_ct_barrier_u32(uint32_t x) {
    __asm__("" : "+r"(x));
    return x;
}

#else
static inline uint32_t mpq_ct_barrier_u32(uint32_t x) {
    volatile uint32_t v = x;
    return v;
}

#endif

/* Map bit (0 or 1) to 0x00 or 0xff, opaque to the optimizer. */
static inline uint8_t mpq_ct_mask8(uint32_t bit) {
    return (uint8_t)mpq_ct_barrier_u32(0u - (bit & 1u));
}

#endif /* MINIPQ_INTERNAL_CT_H */
