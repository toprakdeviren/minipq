/*
 * src/mlkem/mlkem512.c — ML-KEM-512 (FIPS 203, k = 2) instantiation.
 * Derived from LC commit 828b09597e099916baefd9f2d6be6a98e0281902.
 * Copyright (c) 2026 Ugur Toprakdeviren
 * SPDX-License-Identifier: MIT
 */

#include "internal/internal.h"

#define KEM_K    2
#define KEM_ETA1 3
#define KEM_ETA2 2
#define KEM_DU   10
#define KEM_DV   4

#define KEM_FN_KEYPAIR_DERAND      mpq_kem512_keypair_derand
#define KEM_FN_ENCAPS_DERAND       mpq_kem512_encaps_derand
#define KEM_FN_DECAPS              mpq_kem512_decaps
#define KEM_FN_CHECK_EK            mpq_kem512_check_ek
#define KEM_FN_CHECK_DK            mpq_kem512_check_dk
#define KEM_API_PUBLIC_KEY_SIZE    800
#define KEM_API_SECRET_KEY_SIZE    1632
#define KEM_API_CIPHERTEXT_SIZE    768
#define KEM_API_SHARED_SECRET_SIZE 32

#include "mlkem_impl.h"
