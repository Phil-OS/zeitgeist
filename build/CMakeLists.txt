cmake_minimum_required(VERSION 3.22)
project(zeitgeist LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
include(FetchContent)
if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()

set(source "${CMAKE_CURRENT_SOURCE_DIR}/../source")
set(helper "${CMAKE_CURRENT_SOURCE_DIR}/../helper")

if(WIN32)
    if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "MSVC" OR NOT CMAKE_GENERATOR MATCHES "^Visual Studio "
        OR NOT CMAKE_VS_PLATFORM_NAME STREQUAL "x64")
        message(FATAL_ERROR "The mixed-mode Windows receiver requires MSVC and an x64 Visual Studio generator.")
    endif()

    set(windows_powershell "$ENV{SystemRoot}/System32/WindowsPowerShell/v1.0/powershell.exe")
    execute_process(
        COMMAND "${windows_powershell}" -NoProfile -NonInteractive
            -Command "[System.Management.Automation.PowerShell].Assembly.Location"
        RESULT_VARIABLE powershell_result
        OUTPUT_VARIABLE powershell_assembly
        OUTPUT_STRIP_TRAILING_WHITESPACE)
    if(NOT powershell_result STREQUAL "0" OR NOT EXISTS "${powershell_assembly}")
        message(FATAL_ERROR "Could not locate System.Management.Automation.dll from Windows PowerShell 5.1.")
    endif()
endif()

# Apply the native C++ warning policy for the selected compiler.
function(zeitgeist_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /WX /EHsc)
    elseif(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
endfunction()

FetchContent_Declare(boringssl
    URL https://codeload.github.com/google/boringssl/tar.gz/refs/tags/0.20261105.0
    URL_HASH SHA256=2df2b287f3406a3d2f7f51dccb82cffbddf6cf981811e8edcfffe8fbf02c3ac4
    TLS_VERIFY TRUE
    SOURCE_SUBDIR zeitgeist-manual-build)
FetchContent_MakeAvailable(boringssl)

function(zeitgeist_add_boringssl)
    # Only BoringSSL's static crypto library is needed by Zeitgeist.
    set(BUILD_TESTING OFF)
    set(BUILD_SHARED_LIBS OFF)
    if(WIN32)
        set(OPENSSL_NO_ASM ON)
    endif()
    add_subdirectory("${boringssl_SOURCE_DIR}" "${boringssl_BINARY_DIR}" EXCLUDE_FROM_ALL)
endfunction()
zeitgeist_add_boringssl()

add_library(spa_auth STATIC "${source}/auth.cpp")
target_include_directories(spa_auth PUBLIC "${source}")
target_link_libraries(spa_auth PRIVATE crypto)
zeitgeist_warnings(spa_auth)

if(NOT WIN32)
    add_executable(zeitgeist-knock "${helper}/knock.cpp")
    target_link_libraries(zeitgeist-knock PRIVATE spa_auth crypto)
    zeitgeist_warnings(zeitgeist-knock)
endif()

if(WIN32)
    add_library(spa_protocol STATIC "${source}/protocol.cpp" "${source}/crypto_cng.cpp")
    target_include_directories(spa_protocol PUBLIC "${source}")
    target_link_libraries(spa_protocol PRIVATE bcrypt)
    zeitgeist_warnings(spa_protocol)

    FetchContent_Declare(sqlite
        URL https://www.sqlite.org/2026/sqlite-amalgamation-3540100.zip
        URL_HASH SHA256=0a9c8e34352dad46006aa82836d5383bff9dc6bc9ce5a60553c05aa30e6ad1f9
        TLS_VERIFY TRUE)
    FetchContent_MakeAvailable(sqlite)

    add_library(spa_sqlite STATIC "${sqlite_SOURCE_DIR}/sqlite3.c")
    target_include_directories(spa_sqlite PUBLIC "${sqlite_SOURCE_DIR}")
    target_compile_definitions(spa_sqlite PRIVATE SQLITE_OMIT_LOAD_EXTENSION SQLITE_DQS=0)

    add_library(spa_state STATIC "${source}/state.cpp")
    target_link_libraries(spa_state PUBLIC spa_protocol PRIVATE spa_sqlite)
    zeitgeist_warnings(spa_state)
    add_library(spa_grant STATIC "${source}/grant.cpp")
    target_link_libraries(spa_grant PUBLIC spa_state)
    zeitgeist_warnings(spa_grant)

    FetchContent_Declare(windivert
        URL https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip
        URL_HASH SHA256=63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15
        TLS_VERIFY TRUE)
    FetchContent_MakeAvailable(windivert)

    add_library(WinDivert::WinDivert SHARED IMPORTED)
    set_target_properties(WinDivert::WinDivert PROPERTIES
        IMPORTED_IMPLIB "${windivert_SOURCE_DIR}/x64/WinDivert.lib"
        IMPORTED_LOCATION "${windivert_SOURCE_DIR}/x64/WinDivert.dll"
        INTERFACE_INCLUDE_DIRECTORIES "${windivert_SOURCE_DIR}/include")

    add_library(spa_windows_backend STATIC
        "${source}/cleanup_win.cpp"
        "${source}/dynamic_firewall_win.cpp"
        "${source}/enrollment_win.cpp"
        "${source}/firewall_win.cpp"
        "${source}/service_win.cpp"
        "${source}/tcp_retention_win.cpp")
    target_link_libraries(spa_windows_backend PUBLIC spa_grant PRIVATE spa_auth ole32 oleaut32 advapi32 fwpuclnt iphlpapi ws2_32)
    target_compile_definitions(spa_windows_backend PRIVATE _WIN32_WINNT=0x0A00)
    zeitgeist_warnings(spa_windows_backend)

    add_library(spa_receiver_native OBJECT "${source}/main.cpp")
    target_link_libraries(spa_receiver_native PUBLIC spa_auth spa_windows_backend WinDivert::WinDivert iphlpapi ws2_32)
    target_compile_definitions(spa_receiver_native PRIVATE _WIN32_WINNT=0x0A00 NOMINMAX)
    zeitgeist_warnings(spa_receiver_native)

    # Configure the mixed-mode runner and reference the installed Windows PowerShell assembly.
    function(zeitgeist_powershell_runner target)
        target_sources(${target} PRIVATE "${source}/PowerShellBridge.cpp" "${source}/PowerShellBridge.h")
        set_target_properties(${target} PROPERTIES
            COMMON_LANGUAGE_RUNTIME ""
            DOTNET_TARGET_FRAMEWORK_VERSION "v4.7.2"
            VS_DOTNET_REFERENCES "System;System.Core"
            VS_DOTNET_REFERENCE_System.Management.Automation "${powershell_assembly}"
            VS_DOTNET_REFERENCES_COPY_LOCAL OFF)
        target_compile_options(${target} PRIVATE /W4 /WX)
    endfunction()

    add_executable(zeitgeist-spa)
    set_target_properties(zeitgeist-spa PROPERTIES OUTPUT_NAME Zeitgeist)
    target_link_options(zeitgeist-spa PRIVATE "/MANIFESTUAC:level='requireAdministrator' uiAccess='false'")
    zeitgeist_powershell_runner(zeitgeist-spa)
    target_link_libraries(zeitgeist-spa PRIVATE spa_receiver_native)
    add_custom_command(TARGET zeitgeist-spa POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${windivert_SOURCE_DIR}/x64/WinDivert.dll"
            "${windivert_SOURCE_DIR}/x64/WinDivert64.sys"
            "$<TARGET_FILE_DIR:zeitgeist-spa>"
        VERBATIM)
endif()
