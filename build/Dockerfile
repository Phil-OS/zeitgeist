# escape=`
FROM mcr.microsoft.com/dotnet/framework/runtime:4.8-windowsservercore-ltsc2019@sha256:a11ec578bf8a4f7f9e8cc583e33cd4f93aa4642cb8495c4b801ba784e2854057

SHELL ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command"]
COPY install-build-tools.ps1 C:/install-build-tools.ps1
RUN $ErrorActionPreference = 'Stop'; & 'C:/install-build-tools.ps1'; Remove-Item -LiteralPath 'C:/install-build-tools.ps1'

WORKDIR C:/zeitgeist
COPY build-release.ps1 C:/zeitgeist/build-release.ps1
ENTRYPOINT ["cmd.exe", "/D", "/S", "/C", "C:\\BuildTools\\Common7\\Tools\\VsDevCmd.bat -arch=amd64 -host_arch=amd64 && powershell.exe -NoLogo -NoProfile -NonInteractive -File C:\\zeitgeist\\build-release.ps1"]
