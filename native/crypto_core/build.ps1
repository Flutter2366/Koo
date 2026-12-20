$src = $PSScriptRoot
$out = Join-Path $src "build"
New-Item -ItemType Directory -Force -Path $out | Out-Null
cmake -S $src -B $out -G "Visual Studio 17 2022" -A x64
cmake --build $out --config Release
Copy-Item (Join-Path $out "Release\crypto_core.dll") (Join-Path $src "..\..\build\windows\x64\runner\Release\crypto_core.dll") -ErrorAction SilentlyContinue
Write-Output "built: $out\Release\crypto_core.dll"
