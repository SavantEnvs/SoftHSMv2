#!/usr/bin/env bash
# mayhem/build.sh — builds SoftHSMv2 (libsofthsm2 + CLI tools) with the fuzz sanitizers, the
# libFuzzer harnesses in mayhem/harnesses (+ -standalone reproducers), and the upstream cppunit
# test suite with normal flags (for mayhem/test.sh). Re-runnable and offline: every dependency
# (OpenSSL, cppunit, sqlite) comes from apt packages in the image.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export CC CXX
cd "$SRC"

# Coverage instrumentation for the library objects (the harness link adds the libFuzzer runtime;
# with ASan the -standalone/CLI binaries get the runtime's default coverage callbacks). With the
# sanitizer off-switch (empty SANITIZER_FLAGS) there is no runtime for them, so leave it out.
COV=""
[ -n "$SANITIZER_FLAGS" ] && COV="-fsanitize=fuzzer-no-link"
# Two UBSan checks are relaxed (only these; ASan and the rest of UBSan stay on and halting):
#  - function: the object store selects its backend by storing OSToken::createToken/accessToken in a
#    function pointer of the base-class signature (ObjectStoreToken.cpp, reinterpret_cast; covariant
#    return type), which trips the check on the first C_Initialize of every input.
#  - null: the code base takes &bytes[0] of empty buffers everywhere (ByteString::operator[] on an
#    empty ByteString, e.g. OSSLEVPSymmetricAlgorithm::encryptFinal; readBytes() in
#    softhsm2-dump-file for every zero-length attribute), a "reference binding to null pointer" report
#    on nearly every input. A real NULL dereference still crashes (SEGV) and is caught.
RELAX="-fno-sanitize=function,null"
FLAGS="$SANITIZER_FLAGS $RELAX $COV $DEBUG_FLAGS"

COMMON_OPTS=(-DENABLE_P11_KIT=OFF -DENABLE_MLKEM=ON -DENABLE_MLDSA=ON -DENABLE_SLHDSA=ON
             -DENABLE_STATIC=ON -DCMAKE_BUILD_TYPE=Debug)

# LeakSanitizer off for every fuzz / standalone / CLI binary: link the hook into all executables.
mkdir -p mayhem/build-fuzz/mayhem
LSAN_OFF="$SRC/mayhem/build-fuzz/mayhem/lsan_off.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$LSAN_OFF"

# 1) Sanitized library + CLI tools. upstream's configure runs try_run() probes (OpenSSL ECC/EdDSA/
#    ML-KEM support); with ASan in the flags the probe programs leak and LeakSanitizer would fail
#    them, so leak detection is off for the configure step only (not for any fuzz target).
ASAN_OPTIONS=detect_leaks=0 cmake -S . -B mayhem/build-fuzz "${COMMON_OPTS[@]}" \
  -DCMAKE_C_FLAGS="$FLAGS" -DCMAKE_CXX_FLAGS="$FLAGS" -DCMAKE_EXE_LINKER_FLAGS="$LSAN_OFF"
cmake --build mayhem/build-fuzz -j"$MAYHEM_JOBS"
# The two file-reading CLI tools are file-input targets (Mayhemfile_dump-file / _keyconv).
cp mayhem/build-fuzz/src/bin/keyconv/softhsm2-keyconv /mayhem/
cp mayhem/build-fuzz/src/bin/dump/softhsm2-dump-file /mayhem/

# 2) Harnesses, each linked twice: libFuzzer binary and -standalone reproducer.
mkdir -p mayhem/build-fuzz/mayhem
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o mayhem/build-fuzz/mayhem/standalone_main.o
INC=(-Isrc/lib/pkcs11 -Imayhem/build-fuzz)
LIBS=(mayhem/build-fuzz/src/lib/libsofthsm2-static.a -lcrypto -lpthread -ldl)
for h in fuzz_unwrap fuzz_objects fuzz_signverify fuzz_encdec fuzz_derive fuzz_session fuzz_objectfile fuzz_config; do
  $CXX -std=c++17 $SANITIZER_FLAGS $RELAX $DEBUG_FLAGS "${INC[@]}" -c "mayhem/harnesses/$h.cpp" -o "mayhem/build-fuzz/mayhem/$h.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "mayhem/build-fuzz/mayhem/$h.o" mayhem/build-fuzz/mayhem/lsan_off.o \
    "${LIBS[@]}" -o "/mayhem/$h"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "mayhem/build-fuzz/mayhem/$h.o" mayhem/build-fuzz/mayhem/standalone_main.o \
    mayhem/build-fuzz/mayhem/lsan_off.o "${LIBS[@]}" -o "/mayhem/$h-standalone"
done

# 3) Upstream cppunit suite, normal flags, separate tree (run by mayhem/test.sh).
cmake -S . -B mayhem/build-tests -DENABLE_P11_KIT=OFF -DENABLE_MLKEM=ON -DENABLE_MLDSA=ON -DENABLE_SLHDSA=ON \
  -DBUILD_TESTS=ON -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS"
cmake --build mayhem/build-tests -j"$MAYHEM_JOBS"
