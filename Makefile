# pq-mesh — post-quantum encrypted messaging for LoRa mesh radios
CC      ?= cc
CFLAGS  ?= -O2
PQM_FLAGS = -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Isrc -Ithird_party/mlkem-native/examples/monolithic_build/mlkem_native -Ithird_party/Monocypher/src -Ithird_party/tiny_sha3
BUILD   ?= build/native
RUN     ?=
LIBSRC  = src/xwing.c src/pqm.c src/pqm_link.c src/pqm_random_posix.c third_party/mlkem-native/mlkem/mlkem_native.c \
          third_party/Monocypher/src/monocypher.c third_party/tiny_sha3/sha3.c
TESTS   = test_xwing test_pqm test_link

all: third_party/.ok $(addprefix $(BUILD)/,$(TESTS)) $(BUILD)/pqm_bench

$(BUILD)/%: tests/%.c $(LIBSRC) src/*.h
	@mkdir -p $(BUILD)
	$(CC) $(PQM_FLAGS) $(CFLAGS) -o $@ $< $(LIBSRC)

$(BUILD)/pqm_bench: tools/pqm_bench.c $(LIBSRC) src/*.h
	@mkdir -p $(BUILD)
	$(CC) $(PQM_FLAGS) $(CFLAGS) -o $@ $< $(LIBSRC)

third_party/.ok:
	sh scripts/fetch-deps.sh && touch $@

test: all
	@for t in $(TESTS); do $(RUN) ./$(BUILD)/$$t || exit 1; done

# Cross-build for 64-bit RISC-V Linux (same ISA family as the Librem 5 v2) and run under QEMU.
riscv64:
	$(MAKE) CC=riscv64-linux-gnu-gcc CFLAGS="-O2 -static" BUILD=build/riscv64 RUN=qemu-riscv64-static test

clean:
	rm -rf build

distclean: clean
	rm -rf third_party tests/xwing_vectors.h
# Shared library for scripting (the Meshtastic bridge uses it through ctypes).
CORESRC = src/xwing.c src/pqm.c src/pqm_link.c src/pqm_ffi.c third_party/mlkem-native/mlkem/mlkem_native.c \
          third_party/Monocypher/src/monocypher.c third_party/tiny_sha3/sha3.c
lib: third_party/.ok
	@mkdir -p build/lib
	$(CC) $(PQM_FLAGS) -O2 -fPIC -shared -o build/lib/libpqm.so $(CORESRC) src/pqm_random_posix.c

# Windows DLL, cross-compiled with MinGW-w64.
dll: third_party/.ok
	@mkdir -p build/lib
	x86_64-w64-mingw32-gcc $(PQM_FLAGS) -O2 -shared -static-libgcc -Wl,--export-all-symbols -o build/lib/pqm.dll $(CORESRC) src/pqm_random_win.c -lbcrypt

# Coverage-guided fuzzing of the frame parsers (needs clang). FUZZ_TIME is in seconds.
FUZZ_TIME ?= 60
fuzz: third_party/.ok
	@mkdir -p build/fuzz
	clang $(PQM_FLAGS) -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -o build/fuzz/fuzz_frames tests/fuzz_frames.c $(LIBSRC)
	build/fuzz/fuzz_frames -max_len=8000 -max_total_time=$(FUZZ_TIME)

.PHONY: fuzz all test riscv64 clean distclean lib dll
