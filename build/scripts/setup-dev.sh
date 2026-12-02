#!/usr/bin/env bash
set -euo pipefail

usage() {
    printf '%s\n' 'Usage: setup-dev.sh [--install | --build [--build-dir PATH]]'
}

fail() {
    printf 'setup-dev: %s\n' "$*" >&2
    exit 1
}

mode=check
case "${1:-}" in
    '') ;;
    --install) mode=install; shift ;;
    --build) mode=build; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
esac

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
build_dir=$repo/build/out/linux
if [[ $mode == build && ${1:-} == --build-dir && $# == 2 && -n $2 ]]; then
    build_dir=$(realpath -m -- "$2")
    shift 2
fi
if (( $# )); then
    usage >&2
    exit 2
fi
[[ $(uname -s) == Linux ]] || fail 'Run this script on Linux.'

have_cmake() {
    local version
    version=$(cmake --version 2>/dev/null) || return 1
    [[ $version =~ ^cmake\ version\ ([0-9]+)\.([0-9]+) ]] || return 1
    (( BASH_REMATCH[1] > 3 || (BASH_REMATCH[1] == 3 && BASH_REMATCH[2] >= 22) ))
}

have_certificates() {
    if [[ -n ${SSL_CERT_FILE:-} ]]; then
        [[ -s $SSL_CERT_FILE ]]
    else
        [[ -s /etc/ssl/certs/ca-certificates.crt || -s /etc/pki/tls/certs/ca-bundle.crt ]]
    fi
}

packages=()
if ! have_cmake; then
    packages+=(cmake)
fi
if ! command -v make >/dev/null ||
    { [[ -z ${CC:-} ]] && ! command -v cc >/dev/null; } ||
    { [[ -z ${CXX:-} ]] && ! command -v c++ >/dev/null; }; then
    packages+=(build-essential)
fi
if ! have_certificates; then
    packages+=(ca-certificates)
fi

if (( ${#packages[@]} )); then
    if [[ $mode != install ]]; then
        fail "Missing prerequisites (CMake 3.22 or newer required): ${packages[*]}. On Ubuntu 24.04, use --install."
    fi
    ID='' VERSION_ID=''
    if [[ -r /etc/os-release ]]; then
        # shellcheck source=/dev/null
        . /etc/os-release
    fi
    [[ $ID == ubuntu && $VERSION_ID == 24.04 ]] ||
        fail "Automatic installation requires Ubuntu 24.04. Install these prerequisites for your distribution: ${packages[*]}."
    apt=(apt-get)
    if (( EUID != 0 )); then
        command -v sudo >/dev/null || fail 'Install sudo or run the installation as root.'
        apt=(sudo apt-get)
    fi
    "${apt[@]}" update
    "${apt[@]}" install -y "${packages[@]}"
fi

have_cmake || fail 'CMake 3.22 or newer must be available on PATH.'
have_certificates || fail 'A readable system CA bundle is required for HTTPS downloads.'
command -v make >/dev/null || fail 'Make must be available on PATH.'

# Let CMake interpret CC and CXX the same way it will for the actual project.
probe=$(mktemp -d)
trap 'rm -r -- "$probe"' EXIT
cat > "$probe/CMakeLists.txt" <<'EOF'
cmake_minimum_required(VERSION 3.22)
project(zeitgeist_toolchain_check LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
add_executable(toolchain main.cpp check.c)
EOF
cat > "$probe/main.cpp" <<'EOF'
#include <string_view>
extern "C" int check(void);
int main() { return std::string_view{"ok"}.size() == 2 ? check() : 1; }
EOF
printf '%s\n' 'int check(void) { return 0; }' > "$probe/check.c"
if ! { cmake -S "$probe" -B "$probe/out" -G 'Unix Makefiles' &&
       cmake --build "$probe/out"; } > "$probe/probe.log" 2>&1; then
    cat "$probe/probe.log" >&2
    fail 'The C/C++17 toolchain could not compile and link. Check the compiler paths and CC/CXX.'
fi

cache_value() {
    sed -n "s/^$1:[^=]*=//p" "$2"
}

cmake_version=$(cmake --version)
printf 'Toolchain ready. %s\n' "${cmake_version%%$'\n'*}"
printf 'C compiler   %s\n' "$(cache_value CMAKE_C_COMPILER "$probe/out/CMakeCache.txt")"
printf 'C++ compiler %s\n' "$(cache_value CMAKE_CXX_COMPILER "$probe/out/CMakeCache.txt")"
[[ $mode == build ]] || exit 0

cache=$build_dir/CMakeCache.txt
require_cache_value() {
    local key=$1 expected=$2 value
    value=$(cache_value "$key" "$cache")
    [[ $value == "$expected" ]] ||
        fail "incompatible CMake cache in $build_dir ($key is '$value'). Choose a fresh --build-dir."
}
if [[ -f $cache ]]; then
    require_cache_value CMAKE_HOME_DIRECTORY "$repo/build"
    require_cache_value CMAKE_GENERATOR 'Unix Makefiles'
    require_cache_value CMAKE_BUILD_TYPE Release
    if [[ -n ${CC:-} ]]; then
        require_cache_value CMAKE_C_COMPILER "$(cache_value CMAKE_C_COMPILER "$probe/out/CMakeCache.txt")"
        require_cache_value CMAKE_C_COMPILER_ARG1 "$(cache_value CMAKE_C_COMPILER_ARG1 "$probe/out/CMakeCache.txt")"
    fi
    if [[ -n ${CXX:-} ]]; then
        require_cache_value CMAKE_CXX_COMPILER "$(cache_value CMAKE_CXX_COMPILER "$probe/out/CMakeCache.txt")"
        require_cache_value CMAKE_CXX_COMPILER_ARG1 "$(cache_value CMAKE_CXX_COMPILER_ARG1 "$probe/out/CMakeCache.txt")"
    fi
fi

cmake -S "$repo/build" -B "$build_dir" -G 'Unix Makefiles' -DCMAKE_BUILD_TYPE=Release
cmake --build "$build_dir" --parallel "${CMAKE_BUILD_PARALLEL_LEVEL:-4}"
"$build_dir/zeitgeist-knock" --help
printf 'Release helper: %s\n' "$build_dir/zeitgeist-knock"
