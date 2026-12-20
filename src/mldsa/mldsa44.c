/*
 * src/mldsa/mldsa44.c — ML-DSA-44 (FIPS 204, k = 4, l = 4) instantiation.
 * Derived from LC commit 828b09597e099916baefd9f2d6be6a98e0281902.
 * Copyright (c) 2026 Ugur Toprakdeviren
 * SPDX-License-Identifier: MIT
 */

#include "internal/internal.h"

#define DSA_K                   4
#define DSA_L                   4
#define DSA_ETA                 2
#define DSA_TAU                 39
#define DSA_BETA                78
#define DSA_GAMMA1              (1 << 17)
#define DSA_GAMMA2              ((DSA_Q - 1) / 88)
#define DSA_OMEGA               80
#define DSA_C_TILDE_BYTES       32
#define DSA_POLYZ_PACKEDBYTES   576
#define DSA_POLYW1_PACKEDBYTES  192
#define DSA_POLYETA_PACKEDBYTES 96

#define DSA_FN_KEYPAIR_DERAND   mpq_dsa44_keypair_derand
#define DSA_FN_SIGN_DERAND      mpq_dsa44_sign_derand
#define DSA_FN_VERIFY           mpq_dsa44_verify
#define DSA_API_PUBLIC_KEY_SIZE 1312
#define DSA_API_SECRET_KEY_SIZE 2560
#define DSA_API_SIGNATURE_SIZE  2420

#include "mldsa_impl.h"
