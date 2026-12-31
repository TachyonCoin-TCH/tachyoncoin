cmake_minimum_required(VERSION 3.20)

# Portable Mac binaries: Both Apple Silicon and Intel target macOS 11; current Xcode libc++ rejects older targets.
# CMAKE_OSX_ARCHITECTURES wins over the host CPU so an Apple Silicon machine
# can produce an Intel miner.
if(CMAKE_HOST_SYSTEM_NAME STREQUAL "Darwin" AND NOT CMAKE_OSX_DEPLOYMENT_TARGET)
    set(_tachyon_target_arch "")
    if(CMAKE_OSX_ARCHITECTURES)
        list(LENGTH CMAKE_OSX_ARCHITECTURES _tachyon_osx_arch_count)
        if(_tachyon_osx_arch_count EQUAL 1)
            set(_tachyon_target_arch "${CMAKE_OSX_ARCHITECTURES}")
        endif()
    endif()
    if(_tachyon_target_arch STREQUAL "")
        execute_process(COMMAND uname -m OUTPUT_VARIABLE _tachyon_target_arch OUTPUT_STRIP_TRAILING_WHITESPACE)
    endif()
    if(_tachyon_target_arch STREQUAL "arm64" OR _tachyon_target_arch STREQUAL "aarch64")
        set(CMAKE_OSX_DEPLOYMENT_TARGET "11.0" CACHE STRING "Minimum macOS version" FORCE)
    else()
        set(CMAKE_OSX_DEPLOYMENT_TARGET "11.0" CACHE STRING "Minimum macOS version" FORCE)
    endif()
endif()

project(tachyoncoin LANGUAGES C CXX ASM)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Homebrew kegs are not on the default compiler search path. Intel Macs use
# /usr/local; Apple Silicon uses /opt/homebrew. Linux is unchanged.
if(APPLE)
    set(_tachyon_brew_prefixes "")
    if(DEFINED ENV{HOMEBREW_PREFIX} AND EXISTS "$ENV{HOMEBREW_PREFIX}")
        list(APPEND _tachyon_brew_prefixes "$ENV{HOMEBREW_PREFIX}")
    endif()
    foreach(_p /opt/homebrew /usr/local)
        if(EXISTS "${_p}")
            list(APPEND _tachyon_brew_prefixes "${_p}")
        endif()
    endforeach()
    list(REMOVE_DUPLICATES _tachyon_brew_prefixes)
    foreach(_p ${_tachyon_brew_prefixes})
        list(APPEND CMAKE_PREFIX_PATH "${_p}")
        # curl is intentionally omitted. macOS must link the system libcurl,
        # not a Homebrew static or dylib build from the CI runner.
        foreach(_keg openssl@3 openssl libsodium secp256k1 nlohmann-json leveldb googletest)
            if(EXISTS "${_p}/opt/${_keg}")
                list(APPEND CMAKE_PREFIX_PATH "${_p}/opt/${_keg}")
            endif()
        endforeach()
        if(EXISTS "${_p}/opt/openssl@3")
            set(OPENSSL_ROOT_DIR "${_p}/opt/openssl@3" CACHE PATH "Homebrew OpenSSL" FORCE)
        elseif(EXISTS "${_p}/opt/openssl")
            set(OPENSSL_ROOT_DIR "${_p}/opt/openssl" CACHE PATH "Homebrew OpenSSL" FORCE)
        endif()
    endforeach()
    set(_tachyon_pkg "")
    foreach(_p ${CMAKE_PREFIX_PATH})
        if(EXISTS "${_p}/lib/pkgconfig")
            set(_tachyon_pkg "${_tachyon_pkg}:${_p}/lib/pkgconfig")
        endif()
    endforeach()
    if(NOT _tachyon_pkg STREQUAL "")
        if(DEFINED ENV{PKG_CONFIG_PATH} AND NOT "$ENV{PKG_CONFIG_PATH}" STREQUAL "")
            set(ENV{PKG_CONFIG_PATH} "$ENV{PKG_CONFIG_PATH}${_tachyon_pkg}")
        else()
            set(ENV{PKG_CONFIG_PATH} "${_tachyon_pkg}")
        endif()
    endif()
endif()

option(TACHYON_FUZZ "Build libFuzzer harnesses. Requires Clang." OFF)
if(TACHYON_FUZZ)
    if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        message(FATAL_ERROR "TACHYON_FUZZ=ON requires Clang. Reconfigure with -DCMAKE_CXX_COMPILER=clang++")
    endif()
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1)
    add_link_options(-fsanitize=address,undefined)
endif()

option(TACHYON_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer." OFF)
if(TACHYON_SANITIZE)
    # -fno-sanitize=function: UBSan's function-type check reads a signature stored
    # before the callee, which RandomX JIT-generated code does not have.
    add_compile_options(-fsanitize=address,undefined -fno-sanitize=function -fno-omit-frame-pointer -g -O1)
    add_link_options(-fsanitize=address,undefined)
endif()

if(APPLE)
    set(_tachyon_macos_deps "")
    if(DEFINED ENV{TACHYON_MACOS_DEPS} AND EXISTS "$ENV{TACHYON_MACOS_DEPS}")
        set(_tachyon_macos_deps "$ENV{TACHYON_MACOS_DEPS}")
    elseif(EXISTS "${CMAKE_SOURCE_DIR}/.macos-deps/lib/libcrypto.a")
        set(_tachyon_macos_deps "${CMAKE_SOURCE_DIR}/.macos-deps")
    endif()
    if(NOT _tachyon_macos_deps STREQUAL "")
        list(PREPEND CMAKE_PREFIX_PATH "${_tachyon_macos_deps}")
        set(OPENSSL_ROOT_DIR "${_tachyon_macos_deps}" CACHE PATH "Portable static OpenSSL" FORCE)
        set(OPENSSL_USE_STATIC_LIBS TRUE)
        # Prefer static archives for the private prefix, but curl is resolved
        # separately against the system library.
        list(PREPEND CMAKE_FIND_LIBRARY_SUFFIXES ".a")
        if(EXISTS "${_tachyon_macos_deps}/lib/pkgconfig")
            set(ENV{PKG_CONFIG_PATH} "${_tachyon_macos_deps}/lib/pkgconfig:$ENV{PKG_CONFIG_PATH}")
        endif()
    endif()
endif()

find_package(OpenSSL REQUIRED)
find_package(PkgConfig REQUIRED)
# IMPORTED_TARGET keeps the full library path. Bare pkg-config names such as
# "sodium" become -lsodium, which the macOS linker will not find in a private prefix.
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
pkg_check_modules(SECP256K1 REQUIRED IMPORTED_TARGET libsecp256k1)
find_package(nlohmann_json 3.11 QUIET)
if(NOT nlohmann_json_FOUND)
    include(FetchContent)
    FetchContent_Declare(nlohmann_json
        URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz
        URL_HASH SHA256=d6c65aca6b1ed68e7a182f4757257b107ae403032760ed6ef121c9d55e81757d
    )
    FetchContent_MakeAvailable(nlohmann_json)
endif()
if(APPLE)
    # System libcurl ships with macOS. Do not search Homebrew, and do not pick
    # libcurl.a: that archive pulls Brotli, zstd, nghttp2 and other kegs.
    set(CURL_USE_STATIC_LIBS OFF)
    set(_tachyon_saved_prefix "${CMAKE_PREFIX_PATH}")
    set(_tachyon_saved_pkg "$ENV{PKG_CONFIG_PATH}")
    set(_tachyon_curl_prefix "")
    foreach(_p ${_tachyon_saved_prefix})
        if(NOT _p MATCHES "^/opt/homebrew" AND NOT _p MATCHES "^/usr/local")
            list(APPEND _tachyon_curl_prefix "${_p}")
        endif()
    endforeach()
    set(CMAKE_PREFIX_PATH "${_tachyon_curl_prefix}")
    if(DEFINED _tachyon_macos_deps AND NOT _tachyon_macos_deps STREQUAL "")
        set(ENV{PKG_CONFIG_PATH} "${_tachyon_macos_deps}/lib/pkgconfig")
    else()
        set(ENV{PKG_CONFIG_PATH} "")
    endif()
    set(_tachyon_saved_suffixes "${CMAKE_FIND_LIBRARY_SUFFIXES}")
    set(CMAKE_FIND_LIBRARY_SUFFIXES ".tbd" ".dylib")
    # CMAKE_OSX_SYSROOT is often the SDK name "macosx", not a directory.
    # Resolve the real SDK so find_library can see libcurl.tbd.
    set(_tachyon_sdk "")
    if(CMAKE_OSX_SYSROOT AND IS_ABSOLUTE "${CMAKE_OSX_SYSROOT}" AND EXISTS "${CMAKE_OSX_SYSROOT}/usr/lib")
        set(_tachyon_sdk "${CMAKE_OSX_SYSROOT}")
    else()
        execute_process(
            COMMAND xcrun --sdk macosx --show-sdk-path
            OUTPUT_VARIABLE _tachyon_sdk
            OUTPUT_STRIP_TRAILING_WHITESPACE
            ERROR_QUIET
        )
    endif()
    set(_tachyon_curl_hints "")
    if(_tachyon_sdk AND EXISTS "${_tachyon_sdk}/usr/lib")
        list(APPEND _tachyon_curl_hints "${_tachyon_sdk}/usr/lib")
    endif()
    list(APPEND _tachyon_curl_hints /usr/lib)
    find_library(TACHYON_SYSTEM_CURL NAMES curl PATHS ${_tachyon_curl_hints} NO_DEFAULT_PATH NO_CMAKE_PATH)
    set(CMAKE_FIND_LIBRARY_SUFFIXES "${_tachyon_saved_suffixes}")
    if(NOT TACHYON_SYSTEM_CURL)
        message(FATAL_ERROR "System libcurl was not found in the macOS SDK (searched: ${_tachyon_curl_hints})")
    endif()
    set(CURL_LIBRARY "${TACHYON_SYSTEM_CURL}" CACHE FILEPATH "System libcurl" FORCE)
    if(_tachyon_sdk AND EXISTS "${_tachyon_sdk}/usr/include/curl/curl.h")
        set(CURL_INCLUDE_DIR "${_tachyon_sdk}/usr/include" CACHE PATH "System curl headers" FORCE)
    elseif(CMAKE_OSX_SYSROOT AND EXISTS "${CMAKE_OSX_SYSROOT}/usr/include/curl/curl.h")
        set(CURL_INCLUDE_DIR "${CMAKE_OSX_SYSROOT}/usr/include" CACHE PATH "System curl headers" FORCE)
    endif()
    message(STATUS "macOS SDK for libcurl: ${_tachyon_sdk}")
endif()
find_package(CURL REQUIRED)
if(APPLE)
    set(CMAKE_PREFIX_PATH "${_tachyon_saved_prefix}")
    set(ENV{PKG_CONFIG_PATH} "${_tachyon_saved_pkg}")
    if(TARGET CURL::libcurl)
        set_property(TARGET CURL::libcurl PROPERTY IMPORTED_LOCATION "${TACHYON_SYSTEM_CURL}")
        set_property(TARGET CURL::libcurl PROPERTY INTERFACE_LINK_LIBRARIES "")
    endif()
    message(STATUS "System libcurl: ${TACHYON_SYSTEM_CURL}")
endif()
find_library(LEVELDB_LIB leveldb REQUIRED)
find_path(LEVELDB_INCLUDE leveldb/db.h REQUIRED)
if(NOT EXISTS "${LEVELDB_LIB}")
    message(FATAL_ERROR "LevelDB must resolve to a library file, got '${LEVELDB_LIB}'")
endif()
if(APPLE)
    foreach(_tachyon_lib IN ITEMS ${OPENSSL_CRYPTO_LIBRARY} ${OPENSSL_SSL_LIBRARY} ${LEVELDB_LIB})
        if(_tachyon_lib AND NOT EXISTS "${_tachyon_lib}")
            message(FATAL_ERROR "macOS link library must be a full path, got '${_tachyon_lib}'")
        endif()
    endforeach()
    message(STATUS "OpenSSL crypto: ${OPENSSL_CRYPTO_LIBRARY}")
    message(STATUS "LevelDB: ${LEVELDB_LIB}")
    message(STATUS "libsodium: ${SODIUM_LINK_LIBRARIES}")
    message(STATUS "libsecp256k1: ${SECP256K1_LINK_LIBRARIES}")
endif()
find_package(GTest QUIET)
if(NOT GTest_FOUND)
    include(FetchContent)
    set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
    set(BUILD_GMOCK OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(googletest
        URL https://github.com/google/googletest/archive/refs/tags/v1.14.0.tar.gz
        URL_HASH SHA256=8ad598c73ad796e0d8280b082cebd82a630d73e73cd3c70057938a6501bba5d7
    )
    FetchContent_MakeAvailable(googletest)
    if(NOT TARGET GTest::gtest AND TARGET gtest)
        add_library(GTest::gtest ALIAS gtest)
    endif()
    if(NOT TARGET GTest::gtest_main AND TARGET gtest_main)
        add_library(GTest::gtest_main ALIAS gtest_main)
    endif()
endif()

add_library(tachyoncoin_mldsa44 STATIC
    third_party/mldsa44/fips202.c
    third_party/mldsa44/ntt.c
    third_party/mldsa44/packing.c
    third_party/mldsa44/poly.c
    third_party/mldsa44/polyvec.c
    third_party/mldsa44/randombytes.c
    third_party/mldsa44/reduce.c
    third_party/mldsa44/rounding.c
    third_party/mldsa44/sign.c
    third_party/mldsa44/symmetric-shake.c
)
target_compile_definitions(tachyoncoin_mldsa44 PRIVATE DILITHIUM_MODE=2)
target_include_directories(tachyoncoin_mldsa44 PUBLIC third_party/mldsa44)
target_link_libraries(tachyoncoin_mldsa44 PUBLIC PkgConfig::SODIUM)
set_property(TARGET tachyoncoin_mldsa44 PROPERTY POSITION_INDEPENDENT_CODE ON)

# ML-KEM-768 (FIPS 203), PQClean clean C, vendored like third_party/mldsa44.
add_library(tachyoncoin_mlkem768 STATIC
    third_party/mlkem768/cbd.c
    third_party/mlkem768/fips202.c
    third_party/mlkem768/indcpa.c
    third_party/mlkem768/kem.c
    third_party/mlkem768/ntt.c
    third_party/mlkem768/poly.c
    third_party/mlkem768/polyvec.c
    third_party/mlkem768/randombytes.c
    third_party/mlkem768/reduce.c
    third_party/mlkem768/symmetric-shake.c
    third_party/mlkem768/verify.c
)
target_include_directories(tachyoncoin_mlkem768 PUBLIC third_party/mlkem768)
target_link_libraries(tachyoncoin_mlkem768 PUBLIC PkgConfig::SODIUM)
set_property(TARGET tachyoncoin_mlkem768 PROPERTY POSITION_INDEPENDENT_CODE ON)

# RandomX v1.2.1, vendored like third_party/mldsa44. Portable interpreter plus
# x86-64 JIT when the host is amd64. Light mode uses the 256 MB cache; fast mode
# builds the ~2 GB dataset.
set(TACHYON_RANDOMX_DIR ${CMAKE_SOURCE_DIR}/third_party/randomx)
set(TACHYON_RANDOMX_SOURCES
    ${TACHYON_RANDOMX_DIR}/src/aes_hash.cpp
    ${TACHYON_RANDOMX_DIR}/src/argon2_ref.c
    ${TACHYON_RANDOMX_DIR}/src/argon2_ssse3.c
    ${TACHYON_RANDOMX_DIR}/src/argon2_avx2.c
    ${TACHYON_RANDOMX_DIR}/src/bytecode_machine.cpp
    ${TACHYON_RANDOMX_DIR}/src/cpu.cpp
    ${TACHYON_RANDOMX_DIR}/src/dataset.cpp
    ${TACHYON_RANDOMX_DIR}/src/soft_aes.cpp
    ${TACHYON_RANDOMX_DIR}/src/virtual_memory.c
    ${TACHYON_RANDOMX_DIR}/src/vm_interpreted.cpp
    ${TACHYON_RANDOMX_DIR}/src/allocator.cpp
    ${TACHYON_RANDOMX_DIR}/src/assembly_generator_x86.cpp
    ${TACHYON_RANDOMX_DIR}/src/instruction.cpp
    ${TACHYON_RANDOMX_DIR}/src/randomx.cpp
    ${TACHYON_RANDOMX_DIR}/src/superscalar.cpp
    ${TACHYON_RANDOMX_DIR}/src/vm_compiled.cpp
    ${TACHYON_RANDOMX_DIR}/src/vm_interpreted_light.cpp
    ${TACHYON_RANDOMX_DIR}/src/argon2_core.c
    ${TACHYON_RANDOMX_DIR}/src/blake2_generator.cpp
    ${TACHYON_RANDOMX_DIR}/src/instructions_portable.cpp
    ${TACHYON_RANDOMX_DIR}/src/reciprocal.c
    ${TACHYON_RANDOMX_DIR}/src/virtual_machine.cpp
    ${TACHYON_RANDOMX_DIR}/src/vm_compiled_light.cpp
    ${TACHYON_RANDOMX_DIR}/src/blake2/blake2b.c
)
string(TOLOWER "${CMAKE_SYSTEM_PROCESSOR}" TACHYON_ARCH)
# Cross-compiling an Intel miner on Apple Silicon leaves CMAKE_SYSTEM_PROCESSOR
# as arm64. RandomX JIT selection must follow the -arch / CMAKE_OSX_ARCHITECTURES
# target, not the machine that is compiling.
if(APPLE AND CMAKE_OSX_ARCHITECTURES)
    list(LENGTH CMAKE_OSX_ARCHITECTURES _tachyon_osx_arch_count)
    if(_tachyon_osx_arch_count EQUAL 1)
        string(TOLOWER "${CMAKE_OSX_ARCHITECTURES}" TACHYON_ARCH)
    endif()
endif()
# GNU as accepts --noexecstack. Apple's assembler does not.
if(APPLE)
    set(TACHYON_RANDOMX_ASM_FLAGS "-I${TACHYON_RANDOMX_DIR}/src")
else()
    set(TACHYON_RANDOMX_ASM_FLAGS "-I${TACHYON_RANDOMX_DIR}/src -Wa,--noexecstack")
endif()
if(TACHYON_ARCH STREQUAL "x86_64" OR TACHYON_ARCH STREQUAL "amd64")
    list(APPEND TACHYON_RANDOMX_SOURCES
        ${TACHYON_RANDOMX_DIR}/src/jit_compiler_x86.cpp
        ${TACHYON_RANDOMX_DIR}/src/jit_compiler_x86_static.S
    )
    set_property(SOURCE ${TACHYON_RANDOMX_DIR}/src/jit_compiler_x86_static.S PROPERTY LANGUAGE ASM)
    set_property(SOURCE ${TACHYON_RANDOMX_DIR}/src/jit_compiler_x86_static.S PROPERTY COMPILE_FLAGS "${TACHYON_RANDOMX_ASM_FLAGS}")
    set_source_files_properties(${TACHYON_RANDOMX_DIR}/src/argon2_ssse3.c PROPERTIES COMPILE_FLAGS -mssse3)
    set_source_files_properties(${TACHYON_RANDOMX_DIR}/src/argon2_avx2.c PROPERTIES COMPILE_FLAGS -mavx2)
elseif(TACHYON_ARCH STREQUAL "aarch64" OR TACHYON_ARCH STREQUAL "arm64")
    # Apple Silicon and other ARM64 hosts. RandomX enables MAP_JIT and
    # pthread_jit_write_protect_np on Apple; W^X uses RANDOMX_FLAG_SECURE.
    list(APPEND TACHYON_RANDOMX_SOURCES
        ${TACHYON_RANDOMX_DIR}/src/jit_compiler_a64.cpp
        ${TACHYON_RANDOMX_DIR}/src/jit_compiler_a64_static.S
    )
    set_property(SOURCE ${TACHYON_RANDOMX_DIR}/src/jit_compiler_a64_static.S PROPERTY LANGUAGE ASM)
    set_property(SOURCE ${TACHYON_RANDOMX_DIR}/src/jit_compiler_a64_static.S PROPERTY COMPILE_FLAGS "${TACHYON_RANDOMX_ASM_FLAGS}")
endif()
add_library(tachyoncoin_randomx STATIC ${TACHYON_RANDOMX_SOURCES})
target_include_directories(tachyoncoin_randomx PUBLIC ${TACHYON_RANDOMX_DIR}/src)
set_property(TARGET tachyoncoin_randomx PROPERTY POSITION_INDEPENDENT_CODE ON)
set_property(TARGET tachyoncoin_randomx PROPERTY CXX_STANDARD 11)
target_compile_options(tachyoncoin_randomx PRIVATE -O2)
if(TACHYON_ARCH STREQUAL "x86_64" OR TACHYON_ARCH STREQUAL "amd64")
    target_compile_options(tachyoncoin_randomx PRIVATE -maes)
endif()
include(CheckCXXSourceCompiles)
check_cxx_source_compiles("
#include <stdlib.h>
int main() {
    void* p;
    return posix_memalign(&p, 64, 64);
}" TACHYON_HAVE_POSIX_MEMALIGN)
if(TACHYON_HAVE_POSIX_MEMALIGN)
    target_compile_definitions(tachyoncoin_randomx PRIVATE HAVE_POSIX_MEMALIGN)
endif()

add_library(tachyoncoin
    src/crypto.cpp
    src/sha256_ni.cpp
    src/network.cpp
    src/p2p.cpp
    src/p2p_crypto.cpp
    src/pow.cpp
    src/randomx.cpp
    src/fees.cpp
    src/stark.cpp
    src/dag.cpp
    src/undo.cpp
    src/snapshot.cpp
    src/snapshot_sync.cpp
    src/types.cpp
    src/state.cpp
    src/anchor.cpp
    src/btc.cpp
    src/store.cpp
    src/node.cpp
    src/demo.cpp
)
target_include_directories(tachyoncoin PUBLIC include ${LEVELDB_INCLUDE})
target_link_libraries(tachyoncoin PUBLIC tachyoncoin_mldsa44 tachyoncoin_mlkem768 tachyoncoin_randomx OpenSSL::Crypto PkgConfig::SODIUM PkgConfig::SECP256K1
    nlohmann_json::nlohmann_json CURL::libcurl ${LEVELDB_LIB} pthread)

add_executable(tachyoncoin-node src/main_node.cpp)
target_link_libraries(tachyoncoin-node PRIVATE tachyoncoin)

add_executable(tachyoncoin-wallet src/main_wallet.cpp)
target_link_libraries(tachyoncoin-wallet PRIVATE tachyoncoin)

set_property(TARGET tachyoncoin PROPERTY POSITION_INDEPENDENT_CODE ON)

add_library(tachyon_pow SHARED src/pow_c_api.cpp)
target_link_libraries(tachyon_pow PRIVATE tachyoncoin)

add_executable(tachyon-miner src/main_miner.cpp)
target_link_libraries(tachyon-miner PRIVATE tachyoncoin)

add_executable(tachyoncoin-pool-miner src/main_pool_miner.cpp)
target_link_libraries(tachyoncoin-pool-miner PRIVATE tachyoncoin)
if(APPLE)
    add_custom_command(TARGET tachyoncoin-pool-miner POST_BUILD
        COMMAND otool -L $<TARGET_FILE:tachyoncoin-pool-miner>
        COMMAND vtool -show-build $<TARGET_FILE:tachyoncoin-pool-miner>
        COMMENT "Print pool miner linkage and minimum macOS version"
        VERBATIM)
endif()

add_executable(tachyoncoin-demo src/main_demo.cpp)
target_link_libraries(tachyoncoin-demo PRIVATE tachyoncoin)

enable_testing()
add_executable(tachyoncoin_tests tests/tachyoncoin_tests.cpp tests/p2p_crypto_tests.cpp)
target_compile_definitions(tachyoncoin_tests PRIVATE TACHYONCOIN_SOURCE_DIR="${CMAKE_SOURCE_DIR}")
target_link_libraries(tachyoncoin_tests PRIVATE tachyoncoin GTest::gtest GTest::gtest_main)
include(GoogleTest)
gtest_discover_tests(tachyoncoin_tests DISCOVERY_TIMEOUT 60)

add_executable(tachyoncoin-gen-corpus fuzz/gen_corpus.cpp)
target_link_libraries(tachyoncoin-gen-corpus PRIVATE tachyoncoin)

add_executable(tachyoncoin-bench bench/state_transition_bench.cpp)
target_link_libraries(tachyoncoin-bench PRIVATE tachyoncoin)

add_executable(tachyoncoin-p2p-bench bench/p2p_crypto_bench.cpp)
target_link_libraries(tachyoncoin-p2p-bench PRIVATE tachyoncoin)

if(TACHYON_FUZZ)
    foreach(fuzz_target
            fuzz_tx_deserialize
            fuzz_block_deserialize
            fuzz_rpc_json
            fuzz_merkle_proof
            fuzz_tach_opreturn
            fuzz_state_transition
            fuzz_p2p_frame
            fuzz_snapshot)
        add_executable(${fuzz_target} fuzz/${fuzz_target}.cpp)
        target_compile_options(${fuzz_target} PRIVATE -fsanitize=fuzzer)
        target_link_options(${fuzz_target} PRIVATE -fsanitize=fuzzer)
        target_link_libraries(${fuzz_target} PRIVATE tachyoncoin)
    endforeach()
endif()

# CRT wallet. Serves ui/ on 127.0.0.1 and does not build the node.
add_custom_target(tachyoncoin-ui
    COMMAND "${CMAKE_SOURCE_DIR}/ui/run.sh"
    WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    USES_TERMINAL
    COMMENT "TachyonCoin miner and wallet UI on 127.0.0.1:8080"
)
