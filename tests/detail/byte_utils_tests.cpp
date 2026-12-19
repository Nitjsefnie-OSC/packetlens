#include <packetlens/detail/byte_utils.hpp>

#include <catch2/catch_test_macros.hpp>

#include <cstdint>

namespace {
    constexpr std::uint8_t bytes[] = {0x89, 0xAB, 0xCD, 0xEF, 0x12};
    constexpr std::uint8_t zeros[] = {0, 0, 0, 0};
    constexpr std::uint8_t ones[] = {0xFF, 0xFF, 0xFF, 0xFF};
}

TEST_CASE("read_u16_be reads 16-bit big-endian values") {
    CHECK(packetlens::read_u16_be(bytes, 0) == 0x89ABu);
    CHECK(packetlens::read_u16_be(bytes, 1) == 0xABCDu);
    CHECK(packetlens::read_u16_be(zeros, 0) == 0u);
    CHECK(packetlens::read_u16_be(ones, 0) == 0xFFFFu);
}

TEST_CASE("read_u16_le reads 16-bit little-endian values") {
    CHECK(packetlens::read_u16_le(bytes, 0) == 0xAB89u);
    CHECK(packetlens::read_u16_le(bytes, 1) == 0xCDABu);
    CHECK(packetlens::read_u16_le(zeros, 0) == 0u);
    CHECK(packetlens::read_u16_le(ones, 0) == 0xFFFFu);
}

TEST_CASE("read_u32_be reads 32-bit big-endian values") {
    CHECK(packetlens::read_u32_be(bytes, 0) == 0x89ABCDEFu);
    CHECK(packetlens::read_u32_be(bytes, 1) == 0xABCDEF12u);
    CHECK(packetlens::read_u32_be(zeros, 0) == 0u);
    CHECK(packetlens::read_u32_be(ones, 0) == 0xFFFFFFFFu);
}

TEST_CASE("read_u32_le reads 32-bit little-endian values") {
    CHECK(packetlens::read_u32_le(bytes, 0) == 0xEFCDAB89u);
    CHECK(packetlens::read_u32_le(bytes, 1) == 0x12EFCDABu);
    CHECK(packetlens::read_u32_le(zeros, 0) == 0u);
    CHECK(packetlens::read_u32_le(ones, 0) == 0xFFFFFFFFu);
}
