# minipq API Contract

This document specifies the runtime contract for all 13 public functions declared
in [`include/minipq.h`](../include/minipq.h) (and identically in `dist/minipq.h`).

## 1. Error Codes

| Code | Value | Meaning |
| --- | ---: | --- |
| `MINIPQ_OK` | `0` | Success (or valid signature) |
| `MINIPQ_ERR_INVALID_ARG` | `-1` | `NULL` required pointer, `NULL` `rng` on randomized API, or unknown/mismatched `minipq_alg` |
| `MINIPQ_ERR_INVALID_LEN` | `-2` | Fixed-size buffer length mismatch or `ctx_len > 255` |
| `MINIPQ_ERR_INVALID_KEY` | `-3` | Mandatory FIPS 203 §7.2 (`ek`) or §7.3 (`dk`) key validation failed |
| `MINIPQ_ERR_VERIFY` | `-4` | ML-DSA signature verification failed |
| `MINIPQ_ERR_RNG` | `-5` | Caller RNG callback returned non-zero |
| `MINIPQ_ERR_INTERNAL` | `-6` | Unexpected internal failure (ML-DSA rejection-sampling retry cap of 1,000 attempts reached) |

## 2. Buffer Lengths, NULL Pointers & Output Behavior on Error

- **Fixed-size cryptographic buffers** (`pk`, `sk`, `ct`, `ss`, `sig`, `d`, `z`,
  `m`, `seed`, `rnd`): paired with an explicit `size_t` length checked at
  runtime against `minipq_get_sizes()` (or `MINIPQ_SEED_BYTES == 32`). Any
  mismatch returns `MINIPQ_ERR_INVALID_LEN`.
- **Variable-length buffers:**
  - `msg`: arbitrary byte length; `msg` may be `NULL` **only** when `msg_len == 0`.
  - `ctx`: `0..255` bytes (`MINIPQ_MLDSA_MAX_CTX_BYTES`); `ctx` may be `NULL`
    **only** when `ctx_len == 0`. `ctx_len > 255` returns `MINIPQ_ERR_INVALID_LEN`.
  - `minipq_zeroize(buf, len)`: arbitrary byte length; no-op when `buf == NULL`
    or `len == 0`.
- **Output buffer behavior on error:**
  - If `alg` is unknown or belongs to the wrong algorithm family (e.g., an
    ML-DSA enum passed to a KEM function), output buffers are **left untouched**
    because no valid expected size exists for that call.
  - If an output buffer is supplied with an incorrect length, that buffer is
    **left untouched** (preventing out-of-bounds writes).
  - Once a valid `alg` and algorithm family are confirmed, any non-`NULL` output
    buffer (`pk`, `sk`, `ct`, `ss`, `sig`) whose supplied length equals the
    expected size is wiped to zero via `minipq_zeroize()` before returning an
    error.

## 3. Aliasing Contract (NOT Checked at Runtime)

- **Output buffers must be disjoint** from each other and from all input buffers.
- **Aliasing is NOT checked at runtime** (no pointer-range overlap checks are
  performed). Passing overlapping output/output or input/output buffers is
  undefined behavior.

## 4. Entropy & Determinism Contract

- Randomized APIs (`minipq_kem_keypair`, `minipq_kem_encaps`,
  `minipq_dsa_keypair`, `minipq_dsa_sign`) require a non-`NULL` `minipq_rng_fn`.
  Passing `rng == NULL` returns `MINIPQ_ERR_INVALID_ARG` — `minipq` **never**
  silently falls back to deterministic mode.
- Input validation (algorithm family, lengths, `ctx_len <= 255`, FIPS 203 §7.2
  `ek` check) runs **before** calling `rng`.
- **Caller RNG callback obligations:**
  - When returning `0` (success), the callback **must** fill all `len` bytes of
    `out[0..len-1]` with cryptographically secure random bytes (CSPRNG).
  - The callback must **not** modify any caller input or output buffers passed
    to `minipq`, and must **not** retain the temporary `out` pointer after
    returning.
  - If the callback returns non-zero (even after partially writing to `out`),
    `minipq` wipes its temporary seed buffers and all correctly sized output
    buffers and returns `MINIPQ_ERR_RNG`.
- Deterministic and explicit-randomness operations (`*_derand`,
  `minipq_dsa_sign_deterministic`) are separately named and require explicit
  caller selection.

## 5. FIPS 203 Mandatory Key Validation, Implicit Rejection & Scope

- `minipq_kem_encaps` and `minipq_kem_encaps_derand` **always** enforce the
  FIPS 203 §7.2 encapsulation key modulus check (every 12-bit coefficient
  `< 3329`). Invalid keys return `MINIPQ_ERR_INVALID_KEY`.
- `minipq_kem_decaps` **always** enforces the FIPS 203 §7.3 decapsulation key
  hash check (`H(ek) == dk[768k+32 .. 768k+63]`). Invalid decapsulation keys
  return `MINIPQ_ERR_INVALID_KEY`.
- **Implicit rejection:** For a valid `dk` and a ciphertext of exact `ct`
  length, `minipq_kem_decaps` always returns `MINIPQ_OK`. Whenever the internal
  re-encryption comparison (`c' == ct`) fails, it outputs the deterministic
  fallback shared secret `J(z || ct)` per FIPS 203 §7.3 instead of an error
  code.
- **No authentication guarantee:** A `MINIPQ_OK` return from `minipq_kem_encaps`
  or `minipq_kem_decaps` does **not** authenticate the peer and does **not**
  guarantee that both parties derived the same shared secret (for example,
  under a tampered ciphertext or unauthenticated public key).
- Separate public `check_ek`/`check_dk` functions are intentionally omitted
  because validation is mandatory inside `encaps` and `decaps`.

## 6. Memory Hygiene & Side-Channel Boundaries

- Zero heap allocations (`malloc`/`calloc`/`realloc`/`free` are never called).
- Secret key generation, encapsulation, decapsulation, and signing wipe
  stack-resident secret workspaces (`minipq_zeroize`) before returning.
- Compiler spill slots and CPU registers are outside portable ISO C11 guarantees.
- ML-DSA rejection-sampling attempt count (`kappa`) is algorithmically
  variable-time per FIPS 204; within each attempt, norm/weight checks avoid
  secret-dependent early exits.
- Passing known-answer tests or `pq-testkit` verifies functional conformance to
  test vectors; it is **not** an independent security audit or FIPS certification.
