
cmake_minimum_required(VERSION 3.16)

project(NetScope
    VERSION 0.1.0
    LANGUAGES C
)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(PCAP REQUIRED IMPORTED_TARGET libpcap)

enable_testing()

# Main application
add_executable(netscope
    src/main.c
    src/parser.c
    src/capture.c
)

target_include_directories(netscope PRIVATE include)

target_link_libraries(netscope
    PRIVATE PkgConfig::PCAP
)

# Parser unit tests
add_executable(test_parser
    tests/test_parser.c
    src/parser.c
)

target_include_directories(test_parser PRIVATE include)

# Compiler warnings
foreach(target netscope test_parser)
    target_compile_options(${target} PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Werror
    )
endforeach()

add_test(
    NAME ParserTests
    COMMAND test_parser
)
