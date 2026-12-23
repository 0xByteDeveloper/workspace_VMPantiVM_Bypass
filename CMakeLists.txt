cmake_minimum_required(VERSION 3.20)
project(KozVMStandalone VERSION 1.0.0 LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "KozVM Standalone yalnizca x64 hedefler")
endif()

add_executable(KozVM-Standalone
    src/main.cpp
    src/debugger.cpp
    src/kozvm.cpp
    src/discovery.cpp
    src/remote.cpp
    src/config.cpp
    src/util.cpp
    src/lde.cpp
)
target_include_directories(KozVM-Standalone SYSTEM PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party/unicorn/include"
)
target_compile_definitions(KozVM-Standalone PRIVATE
    UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS
)
if(MSVC)
    target_compile_options(KozVM-Standalone PRIVATE /W4 /EHsc /utf-8)
    target_link_options(KozVM-Standalone PRIVATE /SUBSYSTEM:CONSOLE)
else()
    # MinGW / Zig / clang-cl
    target_compile_options(KozVM-Standalone PRIVATE -Wall -Wextra -O2)
    target_link_options(KozVM-Standalone PRIVATE -static -static-libgcc -static-libstdc++)
endif()

# Unicorn calisma zamani yanina kopyala (keşif motoru dinamik yukler)
add_custom_command(TARGET KozVM-Standalone POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_CURRENT_SOURCE_DIR}/runtime/unicorn.dll"
        "$<TARGET_FILE_DIR:KozVM-Standalone>/unicorn.dll"
    COMMENT "unicorn.dll cikisa kopyalaniyor")
