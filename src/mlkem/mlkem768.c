/*
 * src/mlkem/mlkem768.c — ML-KEM-768 (FIPS 203, k = 3) instantiation.
 * Derived from LC commit 828b09597e099916baefd9f2d6be6a98e0281902.
 * Copyright (c) 2026 Ugur Toprakdeviren
 * SPDX-License-Identifier: MIT
 */

#include "internal/internal.h"

#define KEM_K    3
#define KEM_ETA1 2
#define KEM_ETA2 2
#define KEM_DU   10
#define KEM_DV   4

#define KEM_FN_KEYPAIR_DERAND      mpq_kem768_keypair_derand
#define KEM_FN_ENCAPS_DERAND       mpq_kem768_encaps_derand
#define KEM_FN_DECAPS              mpq_kem768_decaps
#define KEM_FN_CHECK_EK            mpq_kem768_check_ek
#define KEM_FN_CHECK_DK            mpq_kem768_check_dk
#define KEM_API_PUBLIC_KEY_SIZE    1184
#define KEM_API_SECRET_KEY_SIZE    2400
#define KEM_API_CIPHERTEXT_SIZE    1088
#define KEM_API_SHARED_SECRET_SIZE 32

#include "mlkem_impl.h"
