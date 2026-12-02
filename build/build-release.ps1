$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath 'C:\zeitgeist'

$automation = [System.Management.Automation.PowerShell].Assembly.Location
if (-not $automation -or -not (Test-Path -LiteralPath $automation -PathType Leaf)) {
    throw 'Windows PowerShell automation assembly was not found.'
}
$framework = Join-Path ${env:ProgramFiles(x86)} 'Reference Assemblies\Microsoft\Framework\.NETFramework\v4.7.2\mscorlib.dll'
if (-not (Test-Path -LiteralPath $framework -PathType Leaf)) {
    throw '.NET Framework 4.7.2 reference assemblies were not found.'
}

$cmake = 'C:\BuildTools\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe'
& $cmake --version
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $cmake -E tar xf input.zip
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $cmake -S build -B obj -G 'Visual Studio 17 2022' -A x64 '-DCMAKE_GENERATOR_INSTANCE=C:/BuildTools'
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $cmake --build obj --config Release
exit $LASTEXITCODE
