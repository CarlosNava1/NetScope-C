cmake_minimum_required(VERSION 3.16)

project(NetScope
    VERSION 0.1.0
    LANGUAGES C
)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)

find_package(PkgConfig REQUIRED)
find_package(Threads REQUIRED)

pkg_check_modules(PCAP REQUIRED IMPORTED_TARGET libpcap)

enable_testing()

# Main application
add_executable(netscope
    src/main.c
    src/parser.c
    src/capture.c
    src/statistics.c
    src/flow.c
    src/ring_buffer.c
    src/anomaly.c
)

target_include_directories(netscope PRIVATE include)

target_link_libraries(netscope
    PRIVATE
        PkgConfig::PCAP
        Threads::Threads
)

# Parser tests
add_executable(test_parser
    tests/test_parser.c
    src/parser.c
)
target_include_directories(test_parser PRIVATE include)

# Flow tracking tests
add_executable(test_flow
    tests/test_flow.c
    src/flow.c
)
target_include_directories(test_flow PRIVATE include)

# Ring buffer tests
add_executable(test_ring_buffer
    tests/test_ring_buffer.c
    src/ring_buffer.c
)
target_include_directories(test_ring_buffer PRIVATE include)
target_link_libraries(test_ring_buffer PRIVATE Threads::Threads)

# Anomaly detection tests
add_executable(test_anomaly
    tests/test_anomaly.c
    src/anomaly.c
)
target_include_directories(test_anomaly PRIVATE include)

# End-to-end integration tests
add_executable(test_integration
    tests/test_integration.c
    src/parser.c
    src/anomaly.c
)
target_include_directories(test_integration PRIVATE include)

# Compiler warnings
foreach(target
    netscope
    test_parser
    test_flow
    test_ring_buffer
    test_anomaly
    test_integration
)
    target_compile_options(${target} PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Werror
    )
endforeach()

# Register tests
add_test(NAME ParserTests COMMAND test_parser)
add_test(NAME FlowTests COMMAND test_flow)
add_test(NAME RingBufferTests COMMAND test_ring_buffer)
add_test(NAME AnomalyTests COMMAND test_anomaly)
add_test(NAME IntegrationTests COMMAND test_integration)
