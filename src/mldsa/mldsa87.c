/*
 * src/mldsa/mldsa87.c — ML-DSA-87 (FIPS 204, k = 8, l = 7) instantiation.
 * Derived from LC commit 828b09597e099916baefd9f2d6be6a98e0281902.
 * Copyright (c) 2026 Ugur Toprakdeviren
 * SPDX-License-Identifier: MIT
 */

#include "internal/internal.h"

#define DSA_K                   8
#define DSA_L                   7
#define DSA_ETA                 2
#define DSA_TAU                 60
#define DSA_BETA                120
#define DSA_GAMMA1              (1 << 19)
#define DSA_GAMMA2              ((DSA_Q - 1) / 32)
#define DSA_OMEGA               75
#define DSA_C_TILDE_BYTES       64
#define DSA_POLYZ_PACKEDBYTES   640
#define DSA_POLYW1_PACKEDBYTES  128
#define DSA_POLYETA_PACKEDBYTES 96

#define DSA_FN_KEYPAIR_DERAND   mpq_dsa87_keypair_derand
#define DSA_FN_SIGN_DERAND      mpq_dsa87_sign_derand
#define DSA_FN_VERIFY           mpq_dsa87_verify
#define DSA_API_PUBLIC_KEY_SIZE 2592
#define DSA_API_SECRET_KEY_SIZE 4896
#define DSA_API_SIGNATURE_SIZE  4627

#include "mldsa_impl.h"
