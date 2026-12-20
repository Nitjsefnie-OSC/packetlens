# The compile flags are set in the main CMakeLists.txt. Only the link adds the libFuzzer main().
add_executable(decoder_fuzz decoder_fuzz.cpp)
target_link_libraries(decoder_fuzz PRIVATE packetlens_core)
target_compile_options(decoder_fuzz PRIVATE ${PACKETLENS_WARNINGS})
target_link_options(decoder_fuzz PRIVATE -fsanitize=fuzzer)

add_executable(pcap_source_fuzz pcap_source_fuzz.cpp)
target_link_libraries(pcap_source_fuzz PRIVATE packetlens_core)
target_compile_options(pcap_source_fuzz PRIVATE ${PACKETLENS_WARNINGS})
target_link_options(pcap_source_fuzz PRIVATE -fsanitize=fuzzer)

# libFuzzer writes new inputs to these directories, so they stay in the build tree.
set(DECODER_CORPUS ${CMAKE_CURRENT_BINARY_DIR}/decoder_corpus)
file(MAKE_DIRECTORY ${DECODER_CORPUS} ${CMAKE_CURRENT_BINARY_DIR}/pcap_source_corpus)

# The decoder reads single packets, so its starting inputs are the packets inside the fixtures.
file(GLOB FIXTURES CONFIGURE_DEPENDS ${PROJECT_SOURCE_DIR}/tests/fixtures/*.pcap)
add_executable(decoder_seeds decoder_seeds.cpp)
target_link_libraries(decoder_seeds PRIVATE packetlens_core)
target_compile_options(decoder_seeds PRIVATE ${PACKETLENS_WARNINGS})
add_custom_command(
    OUTPUT decoder_seeds.stamp
    COMMAND decoder_seeds ${DECODER_CORPUS} ${FIXTURES}
    COMMAND ${CMAKE_COMMAND} -E touch decoder_seeds.stamp
    DEPENDS decoder_seeds ${FIXTURES}
    VERBATIM
)
add_custom_target(decoder_starting_inputs ALL DEPENDS decoder_seeds.stamp)
