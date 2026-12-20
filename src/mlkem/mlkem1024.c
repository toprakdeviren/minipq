/*
 * src/mlkem/mlkem1024.c — ML-KEM-1024 (FIPS 203, k = 4) instantiation.
 * Derived from LC commit 828b09597e099916baefd9f2d6be6a98e0281902.
 * Copyright (c) 2026 Ugur Toprakdeviren
 * SPDX-License-Identifier: MIT
 */

#include "internal/internal.h"

#define KEM_K    4
#define KEM_ETA1 2
#define KEM_ETA2 2
#define KEM_DU   11
#define KEM_DV   5

#define KEM_FN_KEYPAIR_DERAND      mpq_kem1024_keypair_derand
#define KEM_FN_ENCAPS_DERAND       mpq_kem1024_encaps_derand
#define KEM_FN_DECAPS              mpq_kem1024_decaps
#define KEM_FN_CHECK_EK            mpq_kem1024_check_ek
#define KEM_FN_CHECK_DK            mpq_kem1024_check_dk
#define KEM_API_PUBLIC_KEY_SIZE    1568
#define KEM_API_SECRET_KEY_SIZE    3168
#define KEM_API_CIPHERTEXT_SIZE    1568
#define KEM_API_SHARED_SECRET_SIZE 32

#include "mlkem_impl.h"
