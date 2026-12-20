# minipq v0.1 — Cryptographic Verification Campaign Report

**Date:** 2026-12-20  
**Target:** `minipq` v0.1 (`include/minipq.h`, modular `src/`, amalgamated `dist/minipq.{h,c}`)  
**Source Core Provenance:** LC commit `828b09597e099916baefd9f2d6be6a98e0281902` (unmodified cryptographic core; MIT license)

---

## 1. Distribution Digests (SHA-256)

| File | SHA-256 | Notes |
| :--- | :--- | :--- |
| `dist/minipq.h` | `6395b6f7b31050057bac666b883687b6e76698efcd5e5e4e4be3061701fe60d9` | Unchanged across all campaigns |
| `dist/minipq.c` (pre-comment cleanup) | `0caea17ec140701d4caf76e9fed3b83c5537f179fe5e078f37b8341149cf838f` | Tested on macOS, Linux x86_64, Linux i386, WASM32 |
| `dist/minipq.c` (English comments only) | `64d20967e4bbd64b956d2720faace4317f2f519e390a48d86041080cac2a454e` | Zero code changes; tested on macOS, Windows MSVC x64/x86, Windows `clang-cl` x64 |

External KAT vector file integrity is recorded in [`VECTOR_MANIFEST.sha256`](VECTOR_MANIFEST.sha256) (37 `.kat` files).

---

## 2. Independent External Test Vectors (3,463 total)

| Source / Suite | Parameter Sets | Independent Vectors | Executed Crypto Ops (1 pass) | Result |
| :--- | :--- | ---: | ---: | :--- |
| NIST ACVP FIPS 202 (SHA3-256/512, SHAKE128/256) | 4 primitives | 657 | 657 | **657/657 PASS** |
| NIST ACVP FIPS 203 ML-KEM (KeyGen, EncapDecap, KeyCheck) | 512 / 768 / 1024 | 240 | 480 | **240/240 PASS** |
| C2SP Wycheproof ML-KEM (KeyGen, Encaps, Decaps, Combined) | 512 / 768 / 1024 | 1,725 | 2,028 | **1,725/1,725 PASS** |
| NIST ACVP FIPS 204 ML-DSA (KeyGen, SigGen, SigVer) | 44 / 65 / 87 | 210 | 210 | **210/210 PASS** |
| C2SP Wycheproof ML-DSA (Verify) | 44 / 65 / 87 | 631 | 631 | **631/631 PASS** |
| **Total (single pass)** | **6 PQ + 4 FIPS 202** | **3,463** | **4,006** | **3,463/3,463 PASS (0 FAIL, 0 SKIP, 0 ERROR)** |

---

## 3. Platform & Compiler Matrix

| Platform | Arch | Compiler / Runtime | Modular (`270` API) | Dist (`270` API) | 3,463 KAT (`dist`) | Extra Verification |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **macOS** | ARM64 | Apple Clang 21.0.0 | PASS | PASS (`-O2`, ASan/UBSan) | **3,463/3,463** (`-O2`, ASan/UBSan) | OpenSSL 4.1.1 diff (`12,600` ops) |
| **Linux** (Delibalta) | x86_64 | GCC 13.3.0 | PASS | PASS (`-O2`, ASan/UBSan/LSan) | **3,463/3,463** (`-O0/-O1/-O2/-O3/-Os/-O3 -flto=2`, ASan/UBSan/LSan) | LC+PQClean diff (`37,800`), OpenSSL 3.5.10 diff (`25,200`), stress+fuzz (`245,400`), `dudect` (`180,000` samples) |
| **Linux** (Delibalta) | i386 (32-bit ELF32) | Zig cc 0.17.1 (Clang, musl static) | — | — | **3,463/3,463** (`-O2`, native `IA32_EMULATION`) | Verified 32-bit `size_t`/alignment/widening |
| **WebAssembly** | wasm32 | Emscripten 7.0.1 + Node v26.13.1 | — | PASS | **3,463/3,463** (`-O2`, `STACK_SIZE=262144`) | Zero heap allocation |
| **Windows 11 Pro** (`10.0.26200`) | x64 | Native MSVC `19.51.36248` (VS 2026) | PASS (`/O2 /W4`) | PASS (`/O2`, `/Od`, `/fsanitize=address`) | **3,463/3,463** (`/O2` 0.60s, `/Od` 4.77s) | `BCryptGenRandom` (`840` ops), stress+fuzz (`69,800` ops), `dumpbin` audit |
| **Windows 11 Pro** (`10.0.26200`) | x86 | Native MSVC `19.51.36248` (VS 2026) | PASS (`/O2 /W4`) | Blocked by Smart App Control* | **3,463/3,463** (`/O2` 1.95s) | 32-bit native Windows PE execution |
| **Windows 11 Pro** (`10.0.26200`) | x64 | Native LLVM `clang-cl 23.1.7` + MS `link.exe` | PASS (`/O2 /W4`, 0 warnings) | PASS (`/O2 /W4`, 0 warnings) | **3,463/3,463** (`/O2` 0.42s) | `BCryptGenRandom` (`840` ops), stress+fuzz (`69,800` ops), `dumpbin` audit |
| **Linux** | x86_64 | Clang | NOT EXECUTED | NOT EXECUTED | NOT EXECUTED | Configured in `.github/workflows/ci.yml` (`workflow_dispatch`) |

*\*Note on Windows Defender Smart App Control:* On the personal Windows 11 host (with unmodified default security policies), Smart App Control heuristically blocked 3 freshly linked unsigned executables in `%TEMP%` (`kat_x64_asan.exe`, `test_dist_x86_O2.exe`, `bcrypt_x86.exe`) and `lld-link.exe`. Security settings were not altered; `clang-cl` linked cleanly with Microsoft-signed `link.exe` (`-fuse-ld=link`), and `test_dist_x64_asan.exe` (`270/270`), `test_modular_x86.exe` (`270/270`), and `kat_x86_O2.exe` (`3,463/3,463`) all executed and passed natively.

*\*Note on MSVC `/W4` warning:* MSVC emitted one benign warning (`warning C4310: cast truncates constant value`) at `src/mlkem/mlkem_core.h:68` (`dist/minipq.c:621`) on `(int16_t)KEM_QINV` (`62209` → `-3327`). Zero other warnings under MSVC `/W4`; zero warnings under `clang-cl /W4`, Apple Clang `-Wall -Wextra -Werror`, and GCC `-Wall -Wextra -Werror`.

---

## 4. Executed Cryptographic Operations Summary

Numbers are reported strictly as **executed cryptographic operations** (never inflated as independent vectors), separating single-pass suites from cross-build repetitions:

| Category | Executed Cryptographic Operations | Notes |
| :--- | ---: | :--- |
| Full 3,463-vector KAT (1 pass) | 4,006 | 657 FIPS 202 + 2,508 ML-KEM + 841 ML-DSA |
| Cross-implementation differential (LC + PQClean + OpenSSL 3.5.10 + OpenSSL 4.1.1) | 75,600 | 37,800 (LC+PQClean) + 25,200 (OSSL 3.5.10 Rel+ASan) + 12,600 (OSSL 4.1.1) |
| Randomized stress + mutation fuzzing (Linux GCC Rel+ASan) | 245,400 | 11,400 randomized iters + 180,000 mutation fuzz iters (not `libFuzzer`) |
| Native Windows MSVC x64 (`BCryptGenRandom` + stress/fuzz) | 70,640 | 840 `BCryptGenRandom` + 69,800 stress/mutation (3,450 rand + 50,000 fuzz) |
| Native Windows `clang-cl` x64 (`BCryptGenRandom` + stress/fuzz) | 70,640 | 840 `BCryptGenRandom` + 69,800 stress/mutation (3,450 rand + 50,000 fuzz) |
| Additional cross-platform / opt-level KAT repetitions (14 extra full KAT passes + 1 modular pass) | 59,433 | Linux (`-O0/-O1/-O3/-Os/-O3 -flto=2`/ASan/mod), i386, macOS (Rel+ASan), WASM32, Win MSVC x64 (`/O2`, `/Od`), Win MSVC x86 (`/O2`), Win `clang-cl` x64 (`/O2`) |
| **Grand Total Executed Cryptographic Operations** | **525,719** | **0 FAIL, 0 leaks, 0 crashes** |
| `dudect` Welch t-test timing samples (separate) | 180,000 | Scope: 3 ML-KEM decaps targets only (`|t| = 2.06, 1.58, 0.50 < 4.5`; leaky control `|t| = 291.69`) |

---

## 5. Machine Code, Zeroization, Symbol, and Stack Audit

| Audit Check | Linux GCC 13.3.0 (`-O2/-O3/-Os`) | Windows MSVC `19.51` x64 (`/O2`) | Windows `clang-cl 23.1.7` x64 (`/O2`) |
| :--- | :--- | :--- | :--- |
| Public exported symbols | **Exact 13** `minipq_*` | **Exact 13** `minipq_*` | **Exact 13** `minipq_*` |
| Heap imports (`malloc`/`calloc`/`realloc`/`free`) | **0** | **0** | **0** |
| Hardware `div`/`idiv` in ML-KEM / ML-DSA | **0** | **0** | **0** |
| Secret-dependent `div`/`idiv` anywhere | **0** (`-Os` had 12 `idiv $5` on public Keccak loop indices only) | **0** (0 total `div`/`idiv`) | **0** (0 total `div`/`idiv`) |
| `minipq_zeroize` volatile store loop preserved | **Yes** (`minipq_zeroize.part.0` under `-Os`) | **Yes** (`mov byte ptr [rcx],0` loop) | **Yes** (unrolled `mov byte ptr [rcx+rax+k],0`) |
| Peak stack frame (`ML-DSA-87` sign) | ~150 KiB | **144.4 KiB** (`88.0 + 56.4 KiB`) | **145.4 KiB** (`148,888 B`, inlined) |

---

## 6. Code Coverage (`llvm-cov`, Apple Clang 21.0.0)

Measured with `clang -std=c11 -O0 -fprofile-instr-generate -fcoverage-mapping` and `xcrun llvm-cov report`:

| Target / Suite | Functions | Lines | Regions | Branches |
| :--- | ---: | ---: | ---: | ---: |
| Modular `src/` (`tests/test_minipq.c` only, 270 checks) | **100.00%** (186/186) | **95.58%** (2,012/2,105) | **96.30%** (1,642/1,705) | **87.95%** (686/780) |
| `dist/minipq.c` (`tests/test_minipq.c` only, 270 checks) | **100.00%** (325/325) | **98.14%** (3,488/3,554) | **97.47%** (3,042/3,121) | **90.58%** (1,096/1,210) |
| `dist/minipq.c` (combined: 270 API + 3,463 KAT) | **100.00%** (325/325) | **98.31%** (3,494/3,554) | **98.17%** (3,064/3,121) | **92.98%** (1,125/1,210) |

---

## 7. `pq-testkit` Harness Cross-Check (`tests/pqtk_adapter.c`)

Tested against the companion SML verification tool [`pq-testkit`](https://github.com/toprakdeviren/pq-testkit) (not a third-party audit):

- **Result (modular `src/` and `dist/minipq.c`):** `44 PASS, 0 FAIL, 11 SKIP, 0 XFAIL, 0 ERROR`
- **Negative checks:** `18/18 PASS` (including all FIPS 203 §7.2/§7.3 key-validation checks)
- **Skipped (`11`):** `5` private FIPS 202 functions (not exposed in `minipq.h`) and `6` omitted FIPS 204 internal Alg. 7/8 APIs.

---

## 8. Saved Raw Logs

- [`logs/win_msvc_x64_kat.log`](logs/win_msvc_x64_kat.log)
- [`logs/win_msvc_x64_bcrypt_stress_asan.log`](logs/win_msvc_x64_bcrypt_stress_asan.log)
- [`logs/win_msvc_x86_kat.log`](logs/win_msvc_x86_kat.log)
- [`logs/win_clangcl_x64.log`](logs/win_clangcl_x64.log)
