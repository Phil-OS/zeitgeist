# Third-party notices

The Windows build uses the unmodified DLL and signed driver from the [WinDivert 2.2.2-A release](https://github.com/basil00/WinDivert/releases/tag/v2.2.2). Zeitgeist links to the DLL dynamically.

WinDivert is dual-licensed under LGPL version 3 or GPL version 2. Zeitgeist uses the LGPLv3 option. The full upstream license and notices are in [WinDivert.LICENSE](WinDivert.LICENSE). The source and build scripts are available at the [upstream v2.2.2 tag](https://github.com/basil00/WinDivert/tree/v2.2.2).

WinDivert's supplied driver is loaded with system privileges when the receiver opens its passive capture handle. Consult the upstream license for its full terms.

The Windows receiver uses `System.Management.Automation` from the host's Windows PowerShell 5.1 installation.

The receiver links SQLite 3.54.1 statically from its public-domain amalgamation. CMake verifies the pinned archive by hash. [SQLite terms](https://www.sqlite.org/copyright.html)

The Linux helper and Windows receiver statically link BoringSSL for SPAKE2, Ed25519, and cryptographic primitives. CMake verifies the pinned archive by hash. [BoringSSL license and notices](BoringSSL.LICENSE)
