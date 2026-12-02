# Windows listener

## Prepare the host and release files


Keep the three files from one Release build together in an administrator-controlled directory such as `C:\Program Files\Zeitgeist`. The native build writes to `build/out/windows/Release/`, and the container build writes to `build/out/windows-container/Release/`. [Build the listener with Docker](../build/README.md#windows-receiver-with-docker)

| File | Role |
| --- | --- |
| `Zeitgeist.exe` | Windows listener and local management commands |
| `WinDivert.dll` | x64 packet capture library |
| `WinDivert64.sys` | Signed x64 kernel driver |


## Console and service operation

Only one listener can run on a machine. In the foreground it runs under an elevated account and prints `READY listening on UDP 41001` when ready. It uses the host’s active IPv4 adapters by default. The `--local-ip` setting restricts it to one IPv4 address assigned to an active adapter.

(TODO- Document cli arguments when installing listener. There are quite a few)

Both modes use the machine identity and enrolled client keys under `HKLM\SOFTWARE\ZeitgeistSPA`. An enrolled client can cause PowerShell to execute with the listener’s privileges, including LocalSystem in service mode. The receipt covers the firewall grant only. Service startup errors appear through the Service Control Manager or Windows debug output.



