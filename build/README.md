# Build Zeitgeist

Run the commands from the repository root. The CMake source directory is `build/`. Each platform builds its own executable.

| Build host | Release output | Required toolchain |
| --- | --- | --- |
| Windows x64 | `build/out/windows/Release/Zeitgeist.exe`, `WinDivert.dll`, `WinDivert64.sys` | Visual Studio 2022, MSVC v143 with C++/CLI, CMake 3.22+ |
| Linux | `build/out/linux/zeitgeist-knock` | C and C++17 compilers, CMake 3.22+, and a build tool such as Make |

## Windows receiver

Install Visual Studio 2022 or its Build Tools with the following components.

- Desktop development with C++, including the MSVC v143 x64/x86 build tools, a Windows SDK, and C++ CMake tools for Windows
- C++/CLI support for v143 build tools
- .NET Framework 4.7.2 targeting pack, also available through the Developer Pack

Configure and build from Developer PowerShell for VS 2022, or from PowerShell with CMake on your path. The mixed-mode executable requires the x64 Visual Studio generator. Use a fresh build directory when changing generators. [Build Tools components](https://learn.microsoft.com/en-us/visualstudio/install/workload-component-id-vs-build-tools?view=visualstudio) · [.NET Framework Developer Pack](https://learn.microsoft.com/en-us/dotnet/framework/install/guide-for-developers)

```powershell
cmake -S build -B build/out/windows -G "Visual Studio 17 2022" -A x64
cmake --build build/out/windows --config Release
```

CMake verifies the pinned BoringSSL, SQLite, and WinDivert downloads and locates `System.Management.Automation.dll` through the build host’s Windows PowerShell 5.1 installation. After linking, CMake copies the x64 WinDivert DLL and driver beside the executable. [Listener package and runtime requirements](../docs/windows-service.md)

## Linux helper

Configure a Release build and compile it. CMake downloads BoringSSL, verifies its archive, and links its crypto library statically.

```sh
cmake -S build -B build/out/linux -DCMAKE_BUILD_TYPE=Release
cmake --build build/out/linux --parallel 4
build/out/linux/zeitgeist-knock --help
```

The helper prints its command reference and exits. The executable can then be installed under the account that will own its credentials. [Install the Linux helper](../docs/linux-helper.md)

## Offline builds

Verify the dependency archives against the SHA-256 values in the project’s CMake file, then extract each into its own directory. A source override points CMake at an already extracted tree and skips the download and its hash check. Supply absolute paths on the configure command line. [Pinned archive URLs and hashes](CMakeLists.txt) · [Third-party notices](THIRD-PARTY-NOTICES.md)

| CMake configure option | Source directory to use | Platform |
| --- | --- | --- |
| `-DFETCHCONTENT_SOURCE_DIR_BORINGSSL=...` | BoringSSL 0.20261105.0 root containing `CMakeLists.txt` | Both |
| `-DFETCHCONTENT_SOURCE_DIR_SQLITE=...` | SQLite 3.54.1 amalgamation directory containing `sqlite3.c` | Windows |
| `-DFETCHCONTENT_SOURCE_DIR_WINDIVERT=...` | WinDivert 2.2.2-A directory containing `include/` and `x64/` | Windows |

## HTML documentation

Install Pandoc and make it available on your path, then run the renderer from the repository root. [Pandoc installation](https://pandoc.org/installing.html)

```sh
cmake -P build/render-docs.cmake
```

Open `build/out/docs/README.html` for the documentation index. The HTML tree includes the usage guide, both platform guides, build instructions, and dependency notices.
