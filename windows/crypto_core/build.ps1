# 构建 crypto_core.dll（供 flutter test 的原生对拍测试加载；
# release 无需部署——同一份源码已编进 Koo.exe，Release 目录不应出现该 DLL，
# 以免本地手打 zip 时把陈旧 DLL 打进发布包）。
# 用法: powershell -ExecutionPolicy Bypass -File windows\crypto_core\build.ps1
$src = $PSScriptRoot
$out = Join-Path $src "build"
New-Item -ItemType Directory -Force -Path $out | Out-Null
cmake -S $src -B $out -G "Visual Studio 17 2022" -A x64
cmake --build $out --config Release
Write-Output "built: $out\Release\crypto_core.dll"
