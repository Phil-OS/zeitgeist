# Build Zeitgeist

Run the commands from the repository root. The CMake source directory is `build/`. Each platform builds its own executable.

| Build host | Release output | Required toolchain |
| --- | --- | --- |
| Windows container builder | `build/out/windows-container/Release/Zeitgeist.exe`, `WinDivert.dll`, `WinDivert64.sys` | Docker in Windows container mode |
| Windows x64 | `build/out/windows/Release/Zeitgeist.exe`, `WinDivert.dll`, `WinDivert64.sys` | Visual Studio 2022, MSVC v143 with C++/CLI, .NET Framework 4.7.2 targeting pack, CMake 3.22+ |
| Linux | `build/out/linux/zeitgeist-knock` | C and C++17 compilers, CMake 3.22+, and a build tool such as Make |

## Windows receiver with Docker

```powershell
docker build -t zeitgeist-windows-build:ltsc2019 build
.\build\scripts\build-windows.ps1
```

## Native Windows receiver

Use a build directory outside `%TEMP%` to avoid MSBuild warning `MSB8029`. If the checkout is under `%TEMP%`, replace `build/out/windows` in both commands with an absolute path outside it.

```powershell
cmake -S build -B build/out/windows -G 'Visual Studio 17 2022' -A x64
cmake --build build/out/windows --config Release
```

## Linux helper

Run the setup script without arguments to check the local toolchain. On Ubuntu 24.04 LTS, `--install` installs missing packages from the configured APT repositories. Run `--build` as your regular user to compile the Release helper and verify its help command. The optional `--build-dir PATH` uses a separate build directory.

```sh
./build/scripts/setup-dev.sh
./build/scripts/setup-dev.sh --install
./build/scripts/setup-dev.sh --build
```

```sh
cmake -S build -B build/out/linux 
cmake --build build/out/linux
```
