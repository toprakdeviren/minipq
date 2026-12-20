#!/usr/bin/env python3
"""
scripts/amalgamate.py — Deterministically generates the 2-file drop-in
distribution (dist/minipq.h and dist/minipq.c) from minipq's own modular
include/ and src/ tree. No external repositories or dependencies required.
"""

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
INC = ROOT / "include"
SRC = ROOT / "src"
DIST = ROOT / "dist"


def strip_includes(text: str) -> str:
    return re.sub(r'^\s*#\s*include\s+[^\n]+\n', '', text, flags=re.M)


def strip_guard(text: str, guard: str) -> str:
    text = re.sub(rf'^\s*#\s*ifndef\s+{guard}\s*\n\s*#\s*define\s+{guard}\s*\n', '', text, flags=re.M)
    text = re.sub(rf'\n\s*#\s*endif\s*/\*\s*{guard}\s*\*/\s*$', '\n', text)
    return text


def replace_ident(text: str, mapping: dict) -> str:
    keys = sorted(mapping.keys(), key=len, reverse=True)
    pat = re.compile(r'\b(' + '|'.join(re.escape(k) for k in keys) + r')\b')
    return pat.sub(lambda m: mapping[m.group(1)], text)


def collect_local_syms(text: str) -> list:
    fns = set(re.findall(r'^static\s+(?:inline\s+)?[a-zA-Z0-9_ *]+\b([a-zA-Z_][a-zA-Z0-9_]*)\s*\(', text, re.M))
    tds = set(re.findall(r'\}\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*;', text))
    arrs = set(re.findall(r'^static\s+const\s+[a-zA-Z0-9_ ]+\b([a-zA-Z_][a-zA-Z0-9_]*)\s*\[', text, re.M))
    return sorted(fns | tds | arrs)


def build_dist() -> None:
    DIST.mkdir(parents=True, exist_ok=True)

    # 1. dist/minipq.h is an exact copy of include/minipq.h
    hdr = (INC / "minipq.h").read_text(encoding="utf-8")
    (DIST / "minipq.h").write_text(hdr, encoding="utf-8")

    # 2. Read canonical modular sources
    internal_h = strip_includes(strip_guard((SRC / "internal/internal.h").read_text(encoding="utf-8"), "MINIPQ_INTERNAL_H"))
    ct_h       = strip_includes(strip_guard((SRC / "internal/ct.h").read_text(encoding="utf-8"), "MINIPQ_INTERNAL_CT_H"))
    keccak_h   = strip_includes(strip_guard((SRC / "internal/keccak.h").read_text(encoding="utf-8"), "MINIPQ_INTERNAL_KECCAK_H"))
    util_c     = strip_includes((SRC / "internal/util.c").read_text(encoding="utf-8"))
    sha3_c     = strip_includes((SRC / "internal/sha3.c").read_text(encoding="utf-8"))

    kem_core_h = strip_includes(strip_guard((SRC / "mlkem/mlkem_core.h").read_text(encoding="utf-8"), "MINIPQ_MLKEM_CORE_H"))
    kem_impl_h = strip_includes(strip_guard((SRC / "mlkem/mlkem_impl.h").read_text(encoding="utf-8"), "MINIPQ_MLKEM_IMPL_H"))

    dsa_core_h = strip_includes(strip_guard((SRC / "mldsa/mldsa_core.h").read_text(encoding="utf-8"), "MINIPQ_MLDSA_CORE_H"))
    dsa_impl_h = strip_includes(strip_guard((SRC / "mldsa/mldsa_impl.h").read_text(encoding="utf-8"), "MINIPQ_MLDSA_IMPL_H"))

    api_c      = strip_includes((SRC / "api.c").read_text(encoding="utf-8"))

    # Namespace ML-KEM core vs ML-DSA core so both live cleanly in one TU
    kem_core_map = {s: f"mpq_kem_{s}" for s in collect_local_syms(kem_core_h)}
    kem_core_clean = replace_ident(kem_core_h, kem_core_map)

    kem_impl_syms = collect_local_syms(kem_impl_h)

    def expand_kem_tu(name: str, tag: str) -> str:
        tu = strip_includes((SRC / f"mlkem/{name}").read_text(encoding="utf-8"))
        m = dict(kem_core_map)
        for s in kem_impl_syms:
            m[s] = f"mpq_kem{tag}_{s}"
        body = replace_ident(kem_impl_h, m)
        undefs = (
            "#undef KEM_K\n#undef KEM_ETA1\n#undef KEM_ETA2\n#undef KEM_DU\n#undef KEM_DV\n"
            "#undef KEM_FN_KEYPAIR_DERAND\n#undef KEM_FN_ENCAPS_DERAND\n#undef KEM_FN_DECAPS\n"
            "#undef KEM_FN_CHECK_EK\n#undef KEM_FN_CHECK_DK\n"
            "#undef KEM_API_PUBLIC_KEY_SIZE\n#undef KEM_API_SECRET_KEY_SIZE\n"
            "#undef KEM_API_CIPHERTEXT_SIZE\n#undef KEM_API_SHARED_SECRET_SIZE\n"
            "#undef KEM_POLYVECBYTES\n#undef KEM_POLYCOMPRESSEDBYTES\n#undef KEM_POLYVECCOMPRESSEDBYTES\n"
            "#undef KEM_INDCPA_PUBLICKEYBYTES\n#undef KEM_INDCPA_SECRETKEYBYTES\n#undef KEM_INDCPA_CIPHERTEXTBYTES\n"
            "#undef KEM_PUBLICKEYBYTES\n#undef KEM_SECRETKEYBYTES\n#undef KEM_CIPHERTEXTBYTES\n"
        )
        return tu + "\n" + body + "\n" + undefs

    dsa_core_map = {s: f"mpq_dsa_{s}" for s in collect_local_syms(dsa_core_h)}
    dsa_core_clean = replace_ident(dsa_core_h, dsa_core_map)

    dsa_impl_syms = collect_local_syms(dsa_impl_h)

    def expand_dsa_tu(name: str, tag: str) -> str:
        tu = strip_includes((SRC / f"mldsa/{name}").read_text(encoding="utf-8"))
        m = dict(dsa_core_map)
        for s in dsa_impl_syms:
            m[s] = f"mpq_dsa{tag}_{s}"
        body = replace_ident(dsa_impl_h, m)
        undefs = (
            "#undef DSA_K\n#undef DSA_L\n#undef DSA_ETA\n#undef DSA_TAU\n#undef DSA_BETA\n"
            "#undef DSA_GAMMA1\n#undef DSA_GAMMA2\n#undef DSA_OMEGA\n#undef DSA_C_TILDE_BYTES\n"
            "#undef DSA_POLYZ_PACKEDBYTES\n#undef DSA_POLYW1_PACKEDBYTES\n#undef DSA_POLYETA_PACKEDBYTES\n"
            "#undef DSA_FN_KEYPAIR_DERAND\n#undef DSA_FN_SIGN_DERAND\n#undef DSA_FN_VERIFY\n"
            "#undef DSA_API_PUBLIC_KEY_SIZE\n#undef DSA_API_SECRET_KEY_SIZE\n#undef DSA_API_SIGNATURE_SIZE\n"
            "#undef DSA_POLYVECH_PACKEDBYTES\n#undef DSA_PUBLICKEYBYTES\n"
            "#undef DSA_SECRETKEYBYTES\n#undef DSA_SIGNATUREBYTES\n"
        )
        return tu + "\n" + body + "\n" + undefs

    banner = (
        "/*\n"
        " * dist/minipq.c — Amalgamated 2-file distribution of minipq v0.1.\n"
        " * GENERATED FILE — DO NOT EDIT DIRECTLY. Edit include/ and src/ and run `make dist`.\n"
        " *\n"
        " * FIPS 203 (ML-KEM-512/768/1024) · FIPS 204 (ML-DSA-44/65/87)\n"
        " * An open-source engineering project from SML (https://sml.chat).\n"
        " * Derived from LC (LibCrypto) commit 828b09597e099916baefd9f2d6be6a98e0281902.\n"
        " * Copyright (c) 2026 Ugur Toprakdeviren\n"
        " * SPDX-License-Identifier: MIT\n"
        " */\n\n"
        "#define MINIPQ_AMALGAMATED 1\n"
        "#include \"minipq.h\"\n"
        "#include <string.h>\n"
    )

    out = "\n".join([
        banner,
        internal_h,
        ct_h,
        keccak_h,
        util_c,
        sha3_c,
        kem_core_clean,
        expand_kem_tu("mlkem512.c", "512"),
        expand_kem_tu("mlkem768.c", "768"),
        expand_kem_tu("mlkem1024.c", "1024"),
        dsa_core_clean,
        expand_dsa_tu("mldsa44.c", "44"),
        expand_dsa_tu("mldsa65.c", "65"),
        expand_dsa_tu("mldsa87.c", "87"),
        api_c,
    ])

    (DIST / "minipq.c").write_text(out, encoding="utf-8")
    print(f"dist/minipq.h: {hdr.count(chr(10))} lines, {len(hdr.encode('utf-8'))} B")
    print(f"dist/minipq.c: {out.count(chr(10))} lines, {len(out.encode('utf-8'))} B")


if __name__ == "__main__":
    build_dist()
