[CmdletBinding()]
param(
    [string] $Image = 'zeitgeist-windows-build:ltsc2019',
    [string] $Context,
    [ValidateSet('default', 'process', 'hyperv')]
    [string] $Isolation = 'default',
    [switch] $Check
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$dockerOptions = @()
if ($Context) { $dockerOptions = @('--context', $Context) }

function Invoke-Docker {
    param([string[]] $Arguments)
    & $docker @dockerOptions @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "docker $($Arguments[0]) failed with exit code $LASTEXITCODE."
    }
}

function Copy-BuildInput {
    param([string] $Source, [string] $Destination)
    $file = Get-Item -LiteralPath $Source
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Expected a regular build input file at $Source."
    }
    Copy-Item -LiteralPath $Source -Destination $Destination
}

$container = $null
$staging = $null
$lock = $null
$previousRelease = $null
try {
    $docker = (Get-Command docker -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1).Source
    if (-not $docker) {
        throw 'Install the Docker CLI and select a context that points to a Windows Docker engine.'
    }
    $platform = Invoke-Docker @('info', '--format', '{{.OSType}}/{{.Architecture}}')
    if ($platform -notmatch '^windows/(amd64|x86_64)$') {
        throw "Select a Windows Docker engine on x64. The selected engine reports '$platform'."
    }

    $metadata = & $docker @dockerOptions image inspect --format '{{json .}}' $Image
    if ($LASTEXITCODE -ne 0) {
        throw "Image '$Image' is unavailable on the selected engine. Build the image or pull an approved copy. See build/README.md."
    }
    $imageInfo = $metadata | ConvertFrom-Json
    if ($imageInfo.Os -ne 'windows' -or $imageInfo.Architecture -ne 'amd64' -or
        $imageInfo.OsVersion -notmatch '^10\.0\.17763\.' -or -not $imageInfo.Id) {
        throw "Image '$Image' must be a Windows Server Core LTSC 2019 (amd64) build image."
    }
    Write-Host "Windows build image $Image ($($imageInfo.Id))"
    if ($Check) { return }

    $repo = (Get-Item -LiteralPath $PSScriptRoot).Parent.Parent.FullName
    $output = Join-Path $repo 'build/out/windows-container'
    [void][IO.Directory]::CreateDirectory($output)
    $staging = Join-Path $output ([Guid]::NewGuid().ToString('N'))
    $source = Join-Path $staging 'input'
    $sourceDir = Join-Path $repo 'source'
    if ((Get-Item -LiteralPath $sourceDir).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Expected a regular source directory at $sourceDir."
    }
    [void][IO.Directory]::CreateDirectory((Join-Path $source 'build'))
    [void][IO.Directory]::CreateDirectory((Join-Path $source 'source'))
    Copy-BuildInput (Join-Path $repo 'build/CMakeLists.txt') (Join-Path $source 'build')
    Get-ChildItem -LiteralPath $sourceDir -File |
        Where-Object { $_.Extension -in '.cpp', '.h', '.hpp' } |
        ForEach-Object { Copy-BuildInput $_.FullName (Join-Path $source 'source') }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = Join-Path $staging 'input.zip'
    [IO.Compression.ZipFile]::CreateFromDirectory($source, $archive)

    $container = Invoke-Docker @('create', "--isolation=$Isolation", $imageInfo.Id)
    Invoke-Docker @('cp', $archive, "${container}:/zeitgeist/input.zip")
    Invoke-Docker @('start', '--attach', $container)
    $buildExit = Invoke-Docker @('wait', $container)
    if ($buildExit -ne '0') {
        throw "The Windows build exited with exit code $buildExit."
    }

    $package = Join-Path $staging 'Release'
    [void][IO.Directory]::CreateDirectory($package)
    foreach ($name in 'Zeitgeist.exe', 'WinDivert.dll', 'WinDivert64.sys') {
        $localPath = Join-Path $package $name
        Invoke-Docker @('cp', "${container}:/zeitgeist/obj/Release/$name", $localPath)
        if ((Get-Item -LiteralPath $localPath).Length -le 0) {
            throw "The Windows build returned an empty release file ($name)."
        }
    }

    $releaseDir = Join-Path $output 'Release'
    $lock = [IO.File]::Open((Join-Path $output '.publish.lock'), 'OpenOrCreate', 'Write', 'None')
    if (Test-Path -LiteralPath $releaseDir) {
        $previousRelease = Join-Path $staging 'previous-release'
        [IO.Directory]::Move($releaseDir, $previousRelease)
    }
    try {
        [IO.Directory]::Move($package, $releaseDir)
    } catch {
        if ($previousRelease) {
            [IO.Directory]::Move($previousRelease, $releaseDir)
            $previousRelease = $null
        }
        throw
    }
    $previousRelease = $null
    Write-Host "Release package: $releaseDir"
} catch {
    Write-Error -Message $_.Exception.Message -ErrorAction Continue
    exit 1
} finally {
    if ($lock) { $lock.Dispose() }
    if ($container) {
        $null = & $docker @dockerOptions rm --force $container
        if ($LASTEXITCODE -ne 0) { Write-Warning "Unable to remove build container $container." }
    }
    if ($staging -and (Test-Path -LiteralPath $staging)) {
        if ($previousRelease -and (Test-Path -LiteralPath $previousRelease)) {
            Write-Warning "The previous release is preserved at $previousRelease."
        } else {
            Remove-Item -LiteralPath $staging -Recurse -ErrorAction Continue
        }
    }
}
