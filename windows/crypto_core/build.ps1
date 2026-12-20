# 构建 crypto_core.dll（供 flutter test 的原生对拍测试加载；
# release 无需部署——同一份源码已编进 Koo.exe）。
# 用法: powershell -ExecutionPolicy Bypass -File windows\crypto_core\build.ps1
$src = $PSScriptRoot
$out = Join-Path $src "build"
New-Item -ItemType Directory -Force -Path $out | Out-Null
cmake -S $src -B $out -G "Visual Studio 17 2022" -A x64
cmake --build $out --config Release
# 顺手拷到 release 输出目录，便于本地开发直接跑 exe 体验原生路径（可选失败）
Copy-Item (Join-Path $out "Release\crypto_core.dll") (Join-Path $src "..\..\build\windows\x64\runner\Release\crypto_core.dll") -ErrorAction SilentlyContinue
Write-Output "built: $out\Release\crypto_core.dll"
