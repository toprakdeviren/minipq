/*
 * src/mldsa/mldsa65.c — ML-DSA-65 (FIPS 204, k = 6, l = 5) instantiation.
 * Derived from LC commit 828b09597e099916baefd9f2d6be6a98e0281902.
 * Copyright (c) 2026 Ugur Toprakdeviren
 * SPDX-License-Identifier: MIT
 */

#include "internal/internal.h"

#define DSA_K                   6
#define DSA_L                   5
#define DSA_ETA                 4
#define DSA_TAU                 49
#define DSA_BETA                196
#define DSA_GAMMA1              (1 << 19)
#define DSA_GAMMA2              ((DSA_Q - 1) / 32)
#define DSA_OMEGA               55
#define DSA_C_TILDE_BYTES       48
#define DSA_POLYZ_PACKEDBYTES   640
#define DSA_POLYW1_PACKEDBYTES  128
#define DSA_POLYETA_PACKEDBYTES 128

#define DSA_FN_KEYPAIR_DERAND   mpq_dsa65_keypair_derand
#define DSA_FN_SIGN_DERAND      mpq_dsa65_sign_derand
#define DSA_FN_VERIFY           mpq_dsa65_verify
#define DSA_API_PUBLIC_KEY_SIZE 1952
#define DSA_API_SECRET_KEY_SIZE 4032
#define DSA_API_SIGNATURE_SIZE  3309

#include "mldsa_impl.h"
