# Windows listener

## Prepare the host and release files

The listener targets Windows Server 2019 x64. The destination needs Windows PowerShell 5.1, .NET Framework 4.7.2 or later, and the x64 Visual C++ Redistributable. The service depends on the Base Filtering Engine (`BFE`) and Windows Defender Firewall (`MpsSvc`). Active firewall profiles must be enabled and permit inbound exceptions for grants to succeed. [Build requirements](../build/README.md#windows-receiver) · [Visual C++ Redistributable](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist/)

Keep the three files from the same `build/out/windows/Release/` build together in an administrator-controlled directory such as `C:\Program Files\Zeitgeist`.

| File | Role |
| --- | --- |
| `Zeitgeist.exe` | Windows listener and local management commands |
| `WinDivert.dll` | x64 packet capture library |
| `WinDivert64.sys` | Signed x64 kernel driver |

Check the package from its directory in PowerShell. Compare the hashes with those of the files from the build host. The service installer checks the ownership and access permissions of the files, their directory, and its ancestors. Ordinary users must be unable to replace the binaries.

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath '.\Zeitgeist.exe', '.\WinDivert.dll', '.\WinDivert64.sys'
Get-Service -Name BFE,MpsSvc
```

## Console and service operation

Only one listener can run on a machine. In the foreground it runs under an elevated account and prints `READY listening on UDP 41001` when ready. It uses the host’s active IPv4 adapters by default. The `--local-ip` setting restricts it to one IPv4 address assigned to an active adapter.


Both modes use the machine identity and enrolled client keys under `HKLM\SOFTWARE\ZeitgeistSPA`. An enrolled client can cause PowerShell to execute with the listener’s privileges, including LocalSystem in service mode. The receipt covers the firewall grant only. Service startup errors appear through the Service Control Manager or Windows debug output.



