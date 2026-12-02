#!/usr/bin/env bash
#
# mayhem/build.sh — build darknet's fuzz harnesses and its own gtest suite.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem; the base image exports
# CC/CXX/SANITIZER_FLAGS/LIB_FUZZING_ENGINE/STANDALONE_FUZZ_MAIN. Re-runnable and offline: every
# dependency (OpenCV, googletest) comes from apt in the image.
#
#   1) libdarknet's objects (upstream CMake, CPU-only, Debug config — the Release config forces
#      -flto/-Ofast/-mtune=native) with $SANITIZER_FLAGS + SanCov + DWARF 3 -> build/fuzz
#   2) every mayhem/fuzz_*.cpp linked twice: libFuzzer binary + -standalone reproducer -> /mayhem
#   3) the upstream gtest suite (src-test/darknet_tests) with the project's normal flags -> build/tests
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# Upstream's CM_version.cmake derives the version from `git describe --tags --long` and fails to
# configure without a tag. The savantenvs fork carries no tags (GitHub forks don't copy them and the
# fork rejects tag pushes), so when no tag is reachable add a local placeholder tag on the root commit;
# only the version string printed by darknet changes ("v0.0-<n>-g<sha>").
if ! git describe --tags --long >/dev/null 2>&1; then
  git tag mayhem-notag-v0.0 "$(git rev-list --max-parents=0 HEAD | tail -1)"
fi

# Options shared by both builds: CPU only, no AVX (portable binaries), no OpenBLAS / ONNX / OpenMP
# threads in the fuzzed process.
COMMON=(-DCMAKE_BUILD_TYPE=Debug -DDARKNET_TRY_CUDA=OFF -DDARKNET_TRY_ROCM=OFF -DENABLE_SSE_AND_AVX=OFF
        -DDARKNET_TRY_OPENBLAS=OFF -DDARKNET_TRY_ONNX=OFF -DCMAKE_DISABLE_FIND_PACKAGE_OpenMP=ON)

# 1) sanitized + coverage-instrumented library objects. DEBUG_FLAGS goes last so -gdwarf-3 wins.
#    The Debug config keeps assert() on and LTO off, but CM_source.cmake adds -O0 with
#    ADD_COMPILE_OPTIONS, i.e. AFTER CMAKE_<LANG>_FLAGS, so it can't be overridden by flags: at -O0
#    under ASan a single forward pass ran at <1 exec/s. Append $FUZZ_OPT after <FLAGS> in CMake's own
#    compile rule instead (the default clang rule plus one word), so the fuzzed library is optimised.
: "${FUZZ_OPT:=-O1}"
FUZZ_FLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS"
cmake -S . -B build/fuzz "${COMMON[@]}" \
      -DCMAKE_C_FLAGS="$FUZZ_FLAGS" -DCMAKE_CXX_FLAGS="$FUZZ_FLAGS" \
      -DCMAKE_C_COMPILE_OBJECT="<CMAKE_C_COMPILER> <DEFINES> <INCLUDES> <FLAGS> $FUZZ_OPT -o <OBJECT> -c <SOURCE>" \
      -DCMAKE_CXX_COMPILE_OBJECT="<CMAKE_CXX_COMPILER> <DEFINES> <INCLUDES> <FLAGS> $FUZZ_OPT -o <OBJECT> -c <SOURCE>"
cmake --build build/fuzz --target darknetobjlib -j"$MAYHEM_JOBS"
rm -f build/fuzz/libdarknet_fuzz.a
ar rcs build/fuzz/libdarknet_fuzz.a build/fuzz/src-lib/CMakeFiles/darknetobjlib.dir/*.o

# 2) harnesses
OPENCV_CFLAGS=$(pkg-config --cflags opencv4)
# --as-needed: pkg-config lists every OpenCV module (dnn, gapi, videoio, ... ~390 shared libraries in
# all); darknet uses core/imgproc/imgcodecs/highgui, and loading the rest cost ~0.36 s per process
# start, which Mayhem pays again after every crash/abort.
OPENCV_LIBS="-Wl,--as-needed $(pkg-config --libs opencv4) -Wl,--no-as-needed"
HFLAGS=(-std=c++17 -Isrc-lib -Isrc-cli -Isrc-other $OPENCV_CFLAGS)
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o build/fuzz/standalone_main.o
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o build/fuzz/lsan_off.o
for src in mayhem/fuzz_*.cpp; do
  name=$(basename "$src" .cpp)
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $FUZZ_OPT "${HFLAGS[@]}" -c "$src" -o "build/fuzz/$name.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "build/fuzz/$name.o" build/fuzz/lsan_off.o \
       build/fuzz/libdarknet_fuzz.a $OPENCV_LIBS -lpthread -o "/mayhem/$name"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "build/fuzz/$name.o" build/fuzz/standalone_main.o build/fuzz/lsan_off.o \
       build/fuzz/libdarknet_fuzz.a $OPENCV_LIBS -lpthread -o "/mayhem/$name-standalone"
done

# 3) upstream's unit tests, normal (unsanitized) flags. Upstream adds src-test when it finds libgtest.
cmake -S . -B build/tests "${COMMON[@]}" \
      -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS"
cmake --build build/tests --target darknet_tests -j"$MAYHEM_JOBS"
