$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$installer = Join-Path $env:TEMP 'vs_buildtools.exe'
$installerOutput = Join-Path $env:TEMP 'zeitgeist-vs-install.stdout.log'
$installerErrors = Join-Path $env:TEMP 'zeitgeist-vs-install.stderr.log'
# Visual Studio 2022 Build Tools 17.14.45 from Microsoft's release history.
$installerHash = '310C13B8238876AFB4E823A91112230EE2D2C5A45C431D4062AF7AADEDFF9C4C'
$installerUrl = 'https://download.visualstudio.microsoft.com/download/pr/95995f57-8355-4ff5-8d90-a7e1669fb3b3/310c13b8238876afb4e823a91112230ee2d2c5a45c431d4062af7aadedff9c4c/vs_BuildTools.exe'
try {
    $ProgressPreference = 'SilentlyContinue'
    Invoke-WebRequest -UseBasicParsing $installerUrl -OutFile $installer -TimeoutSec 120
    if ((Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash -ne $installerHash) {
        throw 'Visual Studio Build Tools bootstrapper SHA-256 mismatch.'
    }
    Write-Host 'Verified the Visual Studio 2022 Build Tools bootstrapper. Installing components.'

    $components = @(
        'Microsoft.VisualStudio.Workload.VCTools'
        'Microsoft.VisualStudio.Component.VC.Tools.x86.x64'
        'Microsoft.VisualStudio.Component.VC.CLI.Support'
        'Microsoft.VisualStudio.Component.VC.CMake.Project'
        'Microsoft.VisualStudio.Component.Windows11SDK.26100'
        'Microsoft.Net.Component.4.7.2.TargetingPack'
    )
    $options = @('--quiet', '--wait', '--norestart', '--nocache', '--installPath', 'C:\BuildTools')
    foreach ($component in $components) {
        $options += '--add', $component
    }
    # Use direct process creation and avoid blocking on the container's console buffer.
    $installerProcess = Start-Process -FilePath $installer -ArgumentList $options -NoNewWindow -Wait -PassThru `
        -RedirectStandardOutput $installerOutput -RedirectStandardError $installerErrors
    # Microsoft's container instructions accept the installer's reboot-required result.
    if ($installerProcess.ExitCode -notin 0, 3010) {
        Get-Content -LiteralPath $installerOutput, $installerErrors -Tail 20
        Get-ChildItem -LiteralPath $env:TEMP -Filter 'dd_setup_*_errors.log' |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1 |
            Get-Content -Tail 40
        throw "Visual Studio 2022 Build Tools installation failed with exit code $($installerProcess.ExitCode)."
    }

    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    $vsVersion = & $vswhere -products Microsoft.VisualStudio.Product.BuildTools -version '[17.0,18.0)' -property installationVersion
    if ($LASTEXITCODE -ne 0 -or -not $vsVersion) {
        throw 'Visual Studio 2022 Build Tools were not detected after installation.'
    }
    $msvcVersion = (Get-Content 'C:\BuildTools\VC\Auxiliary\Build\Microsoft.VCToolsVersion.default.txt' -Raw).Trim()
    $sdkInclude = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\Include\10.0.26100.0'
    if (-not (Test-Path -LiteralPath $sdkInclude -PathType Container)) {
        throw 'Windows SDK 10.0.26100.0 was not detected after installation.'
    }
    Write-Host "Visual Studio Build Tools $vsVersion, MSVC $msvcVersion, Windows SDK 10.0.26100.0"
} finally {
    foreach ($file in $installer, $installerOutput, $installerErrors) {
        if (Test-Path -LiteralPath $file) {
            Remove-Item -LiteralPath $file
        }
    }
}
