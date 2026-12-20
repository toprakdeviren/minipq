# minipq — Minimal Post-Quantum Cryptography for C (v0.1)
# Modular canonical source (include/ + src/) with generated 2-file dist/.

CC        ?= cc
PYTHON    ?= python3
EMCC      ?= emcc
NODE      ?= node
CSTD      := -std=c11
WARN      := -Wall -Wextra -Werror
OPT       ?= -O2
DEPFLAGS  := -MMD -MP
SAN_FLAGS := -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all
BUILD_DIR := build

MODULAR_SRCS := \
	src/api.c \
	src/internal/util.c \
	src/internal/sha3.c \
	src/mlkem/mlkem512.c \
	src/mlkem/mlkem768.c \
	src/mlkem/mlkem1024.c \
	src/mldsa/mldsa44.c \
	src/mldsa/mldsa65.c \
	src/mldsa/mldsa87.c

MODULAR_HDRS := \
	include/minipq.h \
	src/internal/ct.h \
	src/internal/internal.h \
	src/internal/keccak.h \
	src/mlkem/mlkem_core.h \
	src/mlkem/mlkem_impl.h \
	src/mldsa/mldsa_core.h \
	src/mldsa/mldsa_impl.h

MODULAR_OBJS     := $(patsubst src/%.c,$(BUILD_DIR)/obj/%.o,$(MODULAR_SRCS))
MODULAR_DEPS     := $(MODULAR_OBJS:.o=.d)
SAN_MODULAR_OBJS := $(patsubst src/%.c,$(BUILD_DIR)/san/obj/%.o,$(MODULAR_SRCS))
SAN_MODULAR_DEPS := $(SAN_MODULAR_OBJS:.o=.d)

.PHONY: all dist test test-modular test-dist sanitizers examples wasm clean

all: test

# dist/ is regenerated automatically whenever any canonical source or header changes
dist/minipq.h dist/minipq.c: scripts/amalgamate.py $(MODULAR_HDRS) $(MODULAR_SRCS)
	$(PYTHON) scripts/amalgamate.py

dist:
	$(PYTHON) scripts/amalgamate.py

$(BUILD_DIR)/obj/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(OPT) $(WARN) $(DEPFLAGS) -Iinclude -Isrc -c $< -o $@

$(BUILD_DIR)/test_modular: tests/test_minipq.c $(MODULAR_OBJS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CSTD) $(OPT) $(WARN) -Iinclude tests/test_minipq.c $(MODULAR_OBJS) -o $@

$(BUILD_DIR)/test_dist: tests/test_minipq.c dist/minipq.c dist/minipq.h
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CSTD) $(OPT) $(WARN) -Idist tests/test_minipq.c dist/minipq.c -o $@

test-modular: $(BUILD_DIR)/test_modular
	./$(BUILD_DIR)/test_modular

test-dist: $(BUILD_DIR)/test_dist
	./$(BUILD_DIR)/test_dist

test: test-modular test-dist

$(BUILD_DIR)/kem_example: examples/kem_example.c dist/minipq.c dist/minipq.h
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CSTD) $(OPT) $(WARN) -Idist examples/kem_example.c dist/minipq.c -o $@

$(BUILD_DIR)/sig_example: examples/sig_example.c dist/minipq.c dist/minipq.h
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CSTD) $(OPT) $(WARN) -Idist examples/sig_example.c dist/minipq.c -o $@

examples: $(BUILD_DIR)/kem_example $(BUILD_DIR)/sig_example
	./$(BUILD_DIR)/kem_example
	./$(BUILD_DIR)/sig_example

$(BUILD_DIR)/san/obj/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(SAN_FLAGS) $(WARN) $(DEPFLAGS) -Iinclude -Isrc -c $< -o $@

$(BUILD_DIR)/san/test_modular: tests/test_minipq.c $(SAN_MODULAR_OBJS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CSTD) $(SAN_FLAGS) $(WARN) -Iinclude tests/test_minipq.c $(SAN_MODULAR_OBJS) -o $@

$(BUILD_DIR)/san/test_dist: tests/test_minipq.c dist/minipq.c dist/minipq.h
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CSTD) $(SAN_FLAGS) $(WARN) -Idist tests/test_minipq.c dist/minipq.c -o $@

sanitizers: $(BUILD_DIR)/san/test_modular $(BUILD_DIR)/san/test_dist
	./$(BUILD_DIR)/san/test_modular
	./$(BUILD_DIR)/san/test_dist

wasm: tests/test_minipq.c dist/minipq.c dist/minipq.h
	@mkdir -p $(BUILD_DIR)/wasm
	$(EMCC) $(CSTD) $(OPT) $(WARN) -Idist -sSTACK_SIZE=262144 tests/test_minipq.c dist/minipq.c -o $(BUILD_DIR)/wasm/test_dist.js
	$(NODE) $(BUILD_DIR)/wasm/test_dist.js

clean:
	rm -rf $(BUILD_DIR)

-include $(MODULAR_DEPS) $(SAN_MODULAR_DEPS)
