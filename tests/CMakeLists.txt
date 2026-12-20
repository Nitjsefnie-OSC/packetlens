add_executable(packetlens_tests
    cli/cli_tests.cpp
    decode/decoder_tests.cpp
    detail/byte_utils_tests.cpp
    capture/pcap_source_tests.cpp
    capture/pcap_writer_tests.cpp
    flow_table_tests.cpp
    output/summary_formatter_tests.cpp
    output/text_formatter_tests.cpp
    process_tests.cpp
    statistics_tests.cpp
    stop_signal_tests.cpp
)
target_link_libraries(packetlens_tests PRIVATE packetlens_core Catch2::Catch2WithMain)
target_compile_options(packetlens_tests PRIVATE ${PACKETLENS_WARNINGS})

include(${PROJECT_SOURCE_DIR}/external/Catch2/extras/Catch.cmake)
catch_discover_tests(packetlens_tests)

# Replace only this executable's socket calls, so lifecycle tests need no privileges.
# --wrap also applies to the calls made from packetlens_core.
add_executable(socket_source_tests capture/socket_source_tests.cpp)
target_link_libraries(socket_source_tests PRIVATE packetlens_core Catch2::Catch2WithMain)
target_compile_options(socket_source_tests PRIVATE ${PACKETLENS_WARNINGS})
target_link_options(socket_source_tests PRIVATE
    -Wl,--wrap=socket -Wl,--wrap=if_nametoindex -Wl,--wrap=bind
    -Wl,--wrap=setsockopt -Wl,--wrap=recvmsg -Wl,--wrap=close
    -Wl,--wrap=poll
)
catch_discover_tests(socket_source_tests)

# End-to-end checks of the packetlens program itself.
add_test(NAME cli.read_pcap
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.pcap
        -DEXPECTED_EXIT=0
        -DEXPECTED_STDOUT_FILE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.expected.txt
        -DEXPECTED_STDERR=^$
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
add_test(NAME cli.read_pcap_ethernet
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.pcap
        -DEXTRA_ARGUMENTS=--ethernet
        -DEXPECTED_EXIT=0
        -DEXPECTED_STDOUT_FILE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp_ethernet.expected.txt
        -DEXPECTED_STDERR=^$
    -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
add_test(NAME cli.read_pcap_summary
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.pcap
        -DEXTRA_ARGUMENTS=--summary
        -DEXPECTED_EXIT=0
        -DEXPECTED_STDOUT_FILE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp_summary.expected.txt
        -DEXPECTED_STDERR=^$
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
# Both packets are cut to 96 bytes, like a capture made with "tcpdump -s 96".
add_test(NAME cli.read_shortened_pcap
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/shortened.pcap
        -DEXPECTED_EXIT=0
        -DEXPECTED_STDOUT_FILE=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/shortened.expected.txt
        -DEXPECTED_STDERR=^$
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
add_test(NAME cli.read_missing_file
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_BINARY_DIR}/missing.pcap
        -DEXPECTED_EXIT=1
        "-DEXPECTED_STDERR=^error: .*missing\\.pcap"
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
# getopt must not print its own message before ours.
add_test(NAME cli.unknown_option
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DARGUMENTS=--unknown
        -DEXPECTED_EXIT=1
        "-DEXPECTED_STDERR=^error: unknown option: --unknown"
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
# /dev/full accepts no data, like a full disk.
add_test(NAME cli.full_disk
    COMMAND ${CMAKE_COMMAND}
        -DPROGRAM=$<TARGET_FILE:packetlens>
        -DINPUT=${CMAKE_CURRENT_SOURCE_DIR}/fixtures/sample_udp.pcap
        -DWRITE_STDOUT_TO=/dev/full
        -DEXPECTED_EXIT=1
        "-DEXPECTED_STDERR=^error: failed to write output"
        -P ${CMAKE_CURRENT_SOURCE_DIR}/cli/check_cli.cmake
)
