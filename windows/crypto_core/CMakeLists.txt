cmake_minimum_required(VERSION 3.14)
project(crypto_core LANGUAGES C)

# crypto_core.dll —— 仅用于 flutter test（tester 进程不含 exe 内嵌符号）。
# release 构建无需此 DLL：windows/runner/CMakeLists.txt 已把同一份源码
# 连同 monocypher.c 一起编进 Koo.exe。
add_library(crypto_core SHARED crypto_core.c monocypher.c)
target_compile_options(crypto_core PRIVATE /utf-8 /O2)
target_compile_definitions(crypto_core PRIVATE NOMINMAX)
