# minipq

**Minimal Post-Quantum Cryptography for C**
ML-KEM · ML-DSA · ISO C11

Two files (`dist/minipq.h` + `dist/minipq.c`). Zero dependencies. Six parameter sets.
Built to be embedded into existing applications without replacing your cryptographic stack.

*An open-source engineering project from SML ([sml.chat](https://sml.chat)).*

> **Scope & Disclaimer:** `minipq` is an independent, scope-frozen C11
> implementation of FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) derived from LC
> (LibCrypto) commit `828b09597e099916baefd9f2d6be6a98e0281902`. It is **not**
> third-party audited and **not** FIPS 140-3 / CAVP / CMVP certified.

## Drop-In Integration

Copy **`dist/minipq.h`** and **`dist/minipq.c`** into your project and compile as C11:

```sh
cc -std=c11 -O2 your_app.c minipq.c -o your_app
```

On Windows (Visual Studio Developer Command Prompt):

```bat
cl /std:c11 /O2 your_app.c minipq.c bcrypt.lib
```

No CMake, no package manager, no OpenSSL/liboqs dependency. All internal SHA-3,
SHAKE, NTT, and constant-time helpers are `static`; only **13 `minipq_*` symbols**
are exported.

### ML-KEM-768 Example

```c
#include "minipq.h"

int my_os_rng(uint8_t *out, size_t len, void *ctx);

uint8_t pk[MINIPQ_MLKEM768_PK_BYTES], sk[MINIPQ_MLKEM768_SK_BYTES];
uint8_t ct[MINIPQ_MLKEM768_CT_BYTES], ss_bob[32], ss_alice[32];

if (minipq_kem_keypair(MINIPQ_MLKEM768, pk, sizeof(pk), sk, sizeof(sk), my_os_rng, NULL) != MINIPQ_OK ||
    minipq_kem_encaps(MINIPQ_MLKEM768, ct, sizeof(ct), ss_bob, sizeof(ss_bob), pk, sizeof(pk), my_os_rng, NULL) != MINIPQ_OK ||
    minipq_kem_decaps(MINIPQ_MLKEM768, ss_alice, sizeof(ss_alice), ct, sizeof(ct), sk, sizeof(sk)) != MINIPQ_OK) {
    minipq_zeroize(sk, sizeof(sk));
    minipq_zeroize(ss_bob, sizeof(ss_bob));
    minipq_zeroize(ss_alice, sizeof(ss_alice));
    return 1;
}
/* Note: MINIPQ_OK from KEM does not authenticate the peer or prove ss_bob == ss_alice
 * under a tampered ciphertext (implicit rejection); authenticate keys and derive
 * session keys via a KDF/AEAD layer. */
minipq_zeroize(sk, sizeof(sk));
minipq_zeroize(ss_bob, sizeof(ss_bob));
minipq_zeroize(ss_alice, sizeof(ss_alice));
```

### ML-DSA-65 Example

```c
uint8_t pk[MINIPQ_MLDSA65_PK_BYTES], sk[MINIPQ_MLDSA65_SK_BYTES];
uint8_t sig[MINIPQ_MLDSA65_SIG_BYTES];
const uint8_t msg[] = "Hello post-quantum world";

if (minipq_dsa_keypair(MINIPQ_MLDSA65, pk, sizeof(pk), sk, sizeof(sk), my_os_rng, NULL) != MINIPQ_OK ||
    minipq_dsa_sign(MINIPQ_MLDSA65, sig, sizeof(sig), msg, sizeof(msg) - 1, NULL, 0, sk, sizeof(sk), my_os_rng, NULL) != MINIPQ_OK) {
    minipq_zeroize(sk, sizeof(sk));
    return 1;
}
int rc = minipq_dsa_verify(MINIPQ_MLDSA65, sig, sizeof(sig), msg, sizeof(msg) - 1, NULL, 0, pk, sizeof(pk));
minipq_zeroize(sk, sizeof(sk));
if (rc != MINIPQ_OK) return 1;
```

Complete runnable OS-CSPRNG examples: [`examples/kem_example.c`](examples/kem_example.c), [`examples/sig_example.c`](examples/sig_example.c), and native Windows `BCryptGenRandom` in [`verification/harnesses/campaign_win_bcrypt.c`](verification/harnesses/campaign_win_bcrypt.c).
Full runtime contract (entropy, lengths, mandatory §7.2/§7.3 key checks, aliasing): [`docs/API.md`](docs/API.md).

## Parameter Sizes (Bytes)

Query at runtime via `minipq_get_sizes(alg, &sizes)` or at compile time via `MINIPQ_*_BYTES`:

| `minipq_alg` | Standard | `pk` | `sk` | `ct` / `sig` | `ss` |
| --- | --- | ---: | ---: | ---: | ---: |
| `MINIPQ_MLKEM512` | FIPS 203 | 800 | 1,632 | 768 | 32 |
| `MINIPQ_MLKEM768` | FIPS 203 | 1,184 | 2,400 | 1,088 | 32 |
| `MINIPQ_MLKEM1024` | FIPS 203 | 1,568 | 3,168 | 1,568 | 32 |
| `MINIPQ_MLDSA44` | FIPS 204 | 1,312 | 2,560 | 2,420 | — |
| `MINIPQ_MLDSA65` | FIPS 204 | 1,952 | 4,032 | 3,309 | — |
| `MINIPQ_MLDSA87` | FIPS 204 | 2,592 | 4,896 | 4,627 | — |

## Stack Usage (Zero Heap Allocations)

`minipq` performs **0 heap allocations**. The table below distinguishes
**measured single-frame stack usage** (`-fstack-usage` on `dist/minipq.c`,
Apple Clang 21.0.0, `arm64-apple-darwin27.3.0`, `-std=c11 -O2`) from
**estimated call-chain peak stack** (including nested helpers such as
`indcpa_enc`, Keccak, and NTT):

| Parameter Set | KeyGen (measured frame) | Encaps / Sign (measured frame) | Decaps / Verify (measured frame) | Est. Call-Chain Peak |
| --- | ---: | ---: | ---: | ---: |
| ML-KEM-512 | 5,840 B | 7,984 B (`indcpa_enc`) | 4,016 B (+`indcpa_enc`) | ~13 KiB |
| ML-KEM-768 | 9,408 B | 12,512 B (`indcpa_enc`) | 4,736 B (+`indcpa_enc`) | ~18 KiB |
| ML-KEM-1024 | 14,544 B | 18,096 B (`indcpa_enc`) | 5,712 B (+`indcpa_enc`) | ~25 KiB |
| ML-DSA-44 | 43,264 B | 66,928 B | 40,608 B | ~68 KiB |
| ML-DSA-65 | 67,840 B | 100,000 B | 64,160 B | ~101 KiB |
| ML-DSA-87 | 106,768 B | 149,472 B | 101,312 B | ~150 KiB |

**Windows / WASM notes:** On Windows x64 (`/O2`), `dumpbin /DISASM` measures `ML-DSA-87` peak signing stack at **144.4 KiB** (MSVC 19.51) and **145.4 KiB** (`clang-cl` 23.1.7), well within the default 1 MiB Windows thread stack. For Emscripten/WASM targets, link with at least `-sSTACK_SIZE=262144` for ML-DSA-44/65/87.

## Source Architecture & Build

Development happens in modular sources under `include/` and `src/`; `dist/minipq.h` and `dist/minipq.c` are generated deterministically via `make dist` (`scripts/amalgamate.py`, zero dependency on LC).

```sh
make dist        # Regenerate dist/minipq.h + dist/minipq.c from include/ & src/
make test        # Run API contract & round-trip suite on BOTH modular src/ and dist/
make sanitizers  # Run ASan + UBSan on BOTH modular src/ and dist/
make wasm        # Build & run dist/ under Emscripten + Node.js (-sSTACK_SIZE=262144)
make examples    # Build & run OS-CSPRNG examples against dist/
```

## Verification Results

All results below are from actual executions (unexecuted platforms are not claimed). Full breakdown, reproduction commands, vector SHA-256 manifest, and raw logs live in [`verification/VERIFICATION_REPORT.md`](verification/VERIFICATION_REPORT.md), [`verification/COMMANDS.md`](verification/COMMANDS.md), and [`verification/VECTOR_MANIFEST.sha256`](verification/VECTOR_MANIFEST.sha256).

### Platform & Compiler Matrix

| Platform | Arch | Compiler / Runtime | 270 API Checks | 3,463 External KAT (`dist/`) | Extra Verification |
| --- | --- | --- | --- | --- | --- |
| **macOS** | ARM64 | Apple Clang 21.0.0 | PASS (modular + `dist`, ASan/UBSan) | **3,463/3,463** (`-O2`, ASan/UBSan) | OpenSSL 4.1.1 diff (`12,600` ops) |
| **Linux** (Ubuntu 24.04) | x86_64 | GCC 13.3.0 | PASS (modular + `dist`, ASan/UBSan/LSan) | **3,463/3,463** (`-O0/-O1/-O2/-O3/-Os/-O3 -flto=2`, ASan/UBSan/LSan) | LC+PQClean diff (`37,800`), OpenSSL 3.5.10 diff (`25,200`), stress+fuzz (`245,400`), `dudect` (`180,000` samples) |
| **Linux** | i386 (ELF32) | Zig cc 0.17.1 (Clang, musl static) | — | **3,463/3,463** (`-O2`, native `IA32_EMULATION`) | 32-bit `size_t`/alignment/widening |
| **WebAssembly** | wasm32 | Emscripten 7.0.1 + Node v26.13.1 | PASS (`dist`) | **3,463/3,463** (`-O2`, `STACK_SIZE=262144`) | Zero heap allocation |
| **Windows 11 Pro** (`10.0.26200`) | x64 | Native MSVC `19.51.36248` (VS 2026) | PASS (modular `/O2`, `dist` `/O2`, `/Od`, ASan) | **3,463/3,463** (`/O2`, `/Od`) | `BCryptGenRandom` (`840`), stress+fuzz (`69,800`), `dumpbin` |
| **Windows 11 Pro** (`10.0.26200`) | x86 | Native MSVC `19.51.36248` (VS 2026) | PASS (modular `/O2`)* | **3,463/3,463** (`/O2`) | Native 32-bit Windows PE |
| **Windows 11 Pro** (`10.0.26200`) | x64 | Native LLVM `clang-cl 23.1.7` + MS `link.exe` | PASS (modular + `dist` `/O2 /W4`, 0 warnings) | **3,463/3,463** (`/O2`) | `BCryptGenRandom` (`840`), stress+fuzz (`69,800`), `dumpbin` |

*\*On the Windows 11 test host with unmodified default Defender Smart App Control policies, 3 freshly linked unsigned executables in `%TEMP%` were heuristically blocked (`test_dist_x86_O2.exe`, `bcrypt_x86.exe`, `kat_x64_asan.exe`); `kat_x86_O2.exe` (`3,463/3,463`), `test_modular_x86.exe` (`270/270`), and `test_dist_x64_asan.exe` (`270/270`) executed natively and passed. MSVC `/W4` emits one benign `C4310` warning on `(int16_t)KEM_QINV` (`mlkem_core.h:68`); `clang-cl /W4`, Apple Clang, and GCC build with 0 warnings.*

### Campaign Totals & Audits

- **Independent external test vectors:** **`3,463 / 3,463 PASS`** (`657` NIST ACVP FIPS 202 + `240` NIST ACVP ML-KEM + `1,725` C2SP Wycheproof ML-KEM + `210` NIST ACVP ML-DSA + `631` C2SP Wycheproof ML-DSA; `0 FAIL, 0 SKIP, 0 ERROR`).
- **Executed cryptographic operations:** **`525,719`** total across all suites (`4,006` single-pass KAT + `75,600` cross-implementation differential against LC/PQClean/OpenSSL 3.5.10/OpenSSL 4.1.1 + `385,000` randomized stress & mutation fuzzing [not coverage-guided `libFuzzer`] + `1,680` native Windows `BCryptGenRandom` + `59,433` cross-platform/optimization-level KAT repetitions; `0 FAIL, 0 leaks`).
- **`dudect` Welch t-test (separate):** `180,000` timing samples scoped to the 3 ML-KEM decapsulation targets (`|t| = 2.06, 1.58, 0.50 < 4.5`; positive leaky control `|t| = 291.69`). This checks those 3 targets only and is not a proof of full-library constant-time execution.
- **Code coverage (`llvm-cov`, Apple Clang):** `100.00%` functions (`325/325`), `98.31%` lines (`3,494/3,554`), `92.98%` branches (`1,125/1,210`) on `dist/minipq.c` (`test_minipq.c` + `3,463` KAT combined).
- **Machine code & symbol audit:** Exact **13** exported `minipq_*` symbols and **0** heap imports verified on macOS, Linux GCC, Windows MSVC x64, and Windows `clang-cl` x64. Zero secret-dependent `div`/`idiv` instructions across GCC `-O2/-O3/-Os` (12 `-Os` `idiv $5` are public Keccak loop indices only), MSVC x64 `/O2` (`0` total), and `clang-cl` x64 `/O2` (`0` total). `minipq_zeroize` volatile byte-store loop preserved on all inspected compilers.
- **Note:** Functional test-vector conformance, differential testing, and local timing checks do not constitute a third-party security audit or NIST/FIPS certification.

## Related Projects from SML

- **Understand:** [Post-Quantum Cryptography — Interactive Engineering Notebook](https://sml.chat/post-quantum/)
- **Verify:** [`pq-testkit`](https://github.com/toprakdeviren/pq-testkit)
- **Integrate:** `minipq` (this repository)

## License

MIT License (see [`LICENSE`](LICENSE)). Derived from LC commit `828b09597e099916baefd9f2d6be6a98e0281902`; contains zero third-party source code.
