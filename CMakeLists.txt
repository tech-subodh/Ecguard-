cmake_minimum_required(VERSION 3.18.1)
project(ecguard LANGUAGES CXX)

add_library(ecguard SHARED
    ecguard.cpp
)

target_compile_features(ecguard PRIVATE cxx_std_17)

target_compile_options(ecguard PRIVATE
    -O2
    -fvisibility=hidden
    -ffunction-sections
    -fdata-sections
    -fno-exceptions
    -fno-rtti
    -Wall
    -Wextra
)

target_link_options(ecguard PRIVATE
    -Wl,--gc-sections
    -Wl,--exclude-libs,ALL
    -Wl,-z,max-page-size=16384
)

# Link standard Android NDK zlib (no external third-party libraries)
target_link_libraries(ecguard PRIVATE
    z
)
