# minipq v0.1 — Verification Reproduction Commands

All commands below assume the repository root (`minipq/`). External KAT vector files (37 `.kat` files) are verified against [`VECTOR_MANIFEST.sha256`](VECTOR_MANIFEST.sha256) and placed in a directory passed via `-DKAT_VECTOR_DIR=\"<dir>\"`.

---

## 1. Built-in API Contract & Round-Trip Suite (270 checks)

### macOS (Apple Clang) / Linux (GCC)
```sh
make test
make sanitizers
```

### WebAssembly (Emscripten + Node.js)
```sh
emcc -std=c11 -O2 -Wall -Wextra -Werror \
  -sSTACK_SIZE=262144 -sALLOW_MEMORY_GROWTH=1 -sNODERAWFS=1 \
  -Idist tests/test_minipq.c dist/minipq.c -o build/test_dist_wasm.js
node build/test_dist_wasm.js
```

### Native Windows (MSVC x64 / x86)
Run from Visual Studio Developer Command Prompt (`vcvarsall.bat x64` or `vcvarsall.bat x86`):
```bat
REM Modular build
cl /nologo /std:c11 /O2 /W4 /D_CRT_SECURE_NO_WARNINGS /Iinclude /Isrc ^
  tests\test_minipq.c src\api.c src\internal\util.c src\internal\sha3.c ^
  src\mlkem\mlkem512.c src\mlkem\mlkem768.c src\mlkem\mlkem1024.c ^
  src\mldsa\mldsa44.c src\mldsa\mldsa65.c src\mldsa\mldsa87.c ^
  /Fe:test_modular.exe
test_modular.exe

REM Amalgamated dist build (/O2 and /Od)
cl /nologo /std:c11 /O2 /W4 /D_CRT_SECURE_NO_WARNINGS /Idist ^
  tests\test_minipq.c dist\minipq.c /Fe:test_dist_O2.exe
test_dist_O2.exe

REM Native MSVC AddressSanitizer (x64)
cl /nologo /std:c11 /O2 /fsanitize=address /Zi /D_CRT_SECURE_NO_WARNINGS /Idist ^
  tests\test_minipq.c dist\minipq.c /Fe:test_dist_asan.exe
test_dist_asan.exe
```

---

## 2. Full 3,463-Vector NIST ACVP + C2SP Wycheproof + FIPS 202 KAT Campaign

### Linux x86_64 (GCC) / macOS ARM64 (Apple Clang)
```sh
cc -std=c11 -O2 -DCAMPAIGN_INCLUDE_DIST -DKAT_VECTOR_DIR=\"/path/to/vectors\" \
  -I. -Idist -I/path/to/kat_reader_dir verification/harnesses/campaign_kat.c -o build/campaign_kat
./build/campaign_kat
```

### Real 32-bit Linux i386 (static musl ELF32)
```sh
zig cc -target x86-linux-musl -static -std=c11 -O2 \
  -DCAMPAIGN_INCLUDE_DIST -DKAT_VECTOR_DIR=\"/path/to/vectors\" \
  -I. -Idist -I/path/to/kat_reader_dir verification/harnesses/campaign_kat.c -o build/campaign_kat_i386
./build/campaign_kat_i386
```

### Native Windows (MSVC x64 / x86)
```bat
cl /nologo /std:c11 /O2 /W3 /D_CRT_SECURE_NO_WARNINGS /DCAMPAIGN_INCLUDE_DIST ^
  /DKAT_VECTOR_DIR=\"vectors\" /I. /Idist verification\harnesses\campaign_kat.c /Fe:kat_O2.exe
kat_O2.exe
```

---

## 3. Native Windows `BCryptGenRandom` Verification

```bat
cl /nologo /std:c11 /O2 /W4 /D_CRT_SECURE_NO_WARNINGS /Idist ^
  verification\harnesses\campaign_win_bcrypt.c dist\minipq.c bcrypt.lib /Fe:bcrypt_test.exe
bcrypt_test.exe
```

---

## 4. OpenSSL 3.5+ / 4.x Bidirectional Differential Interoperability

```sh
cc -std=c11 -O2 -Idist -I$OPENSSL_PREFIX/include \
  verification/harnesses/campaign_diff_openssl.c dist/minipq.c \
  -L$OPENSSL_PREFIX/lib -lcrypto -Wl,-rpath,$OPENSSL_PREFIX/lib -o build/campaign_ossl
./build/campaign_ossl
```

---

## 5. Randomized Stress & Mutation Fuzzing

```sh
# Linux / macOS
cc -std=c11 -O2 -Idist verification/harnesses/campaign_stress_fuzz.c dist/minipq.c -o build/campaign_stress
./build/campaign_stress 3000 400 150000

# Windows MSVC x64
cl /nologo /std:c11 /O2 /W3 /D_CRT_SECURE_NO_WARNINGS /Idist ^
  verification\harnesses\campaign_stress_fuzz.c dist\minipq.c /Fe:stress_x64.exe
stress_x64.exe 1000 150 50000
```

---

## 6. `dudect` Welch t-test (ML-KEM Decapsulation Timing)

```sh
cc -std=c11 -O3 -Idist verification/harnesses/campaign_dudect.c dist/minipq.c -lm -o build/campaign_dudect
./build/campaign_dudect
```

---

## 7. Symbol, Heap, Zeroization, and Disassembly Audit

### Linux / macOS
```sh
cc -std=c11 -O2 -Idist -c dist/minipq.c -o build/dist.o
nm -gU build/dist.o          # Expect exactly 13 minipq_* symbols
nm -u build/dist.o           # Expect zero malloc/calloc/realloc/free
objdump -d build/dist.o      # Verify minipq_zeroize loop & 0 secret-dependent div/idiv
```

### Windows MSVC x64
```bat
cl /nologo /std:c11 /O2 /W4 /D_CRT_SECURE_NO_WARNINGS /Idist /c dist\minipq.c /Fo:dist_msvc_x64.obj
dumpbin /SYMBOLS dist_msvc_x64.obj
dumpbin /DISASM dist_msvc_x64.obj
```
