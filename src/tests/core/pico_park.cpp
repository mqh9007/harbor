// SPDX-FileCopyrightText: 2026 OpenPak
// SPDX-License-Identifier: GPL-2.0-or-later

#include <array>
#include <cstring>

#include <catch2/catch_test_macros.hpp>

#include "core/loader/pico_park.h"

namespace {
constexpr std::uint64_t PicoPark = 0x01004EA00DF70000ULL;
using Text = std::array<std::uint8_t, 0x400>;

void PlaceSearch(Text& text, std::size_t offset) {
    constexpr std::array<std::uint32_t, 4> start{0xd2c001a8, 0xf9000a68, 0x52800148, 0xb9000268};
    constexpr std::array<std::uint32_t, 5> timer{0xbd400660, 0x1e282800, 0x1e201001,
                                                 0x1e212000, 0xbd000660};
    std::memcpy(text.data() + offset, start.data(), sizeof(start));
    std::memcpy(text.data() + offset + 0x16c, timer.data(), sizeof(timer));
}
} // namespace

TEST_CASE("PICO PARK resets only the private search timer", "[core][pico-park]") {
    Text text{};
    PlaceSearch(text, 0x280);
    auto expected = text;
    constexpr std::uint32_t reset = 0x29007e68;
    std::memcpy(expected.data() + 0x28c, &reset, sizeof(reset));
    REQUIRE(Loader::FixPicoParkSearchTimer(PicoPark, "main", text));
    REQUIRE(text == expected);
    REQUIRE_FALSE(Loader::FixPicoParkSearchTimer(PicoPark, "main", text));
    REQUIRE(text == expected);
}

TEST_CASE("PICO PARK leaves unrelated or uncertain modules intact", "[core][pico-park]") {
    Text text{};
    PlaceSearch(text, 0);
    const auto original = text;
    REQUIRE_FALSE(Loader::FixPicoParkSearchTimer(0, "main", text));
    REQUIRE_FALSE(Loader::FixPicoParkSearchTimer(PicoPark, "sdk", text));
    REQUIRE_FALSE(Loader::FixPicoParkSearchTimer(PicoPark, "main", std::span{text}.first(0x17f)));
    REQUIRE(text == original);

    SECTION("changed timer") {
        text[0x170] ^= 1;
    }
    SECTION("changed state store") {
        text[12] ^= 1;
    }
    SECTION("ambiguous matches") {
        PlaceSearch(text, 0x180);
    }
    const auto modified = text;
    REQUIRE_FALSE(Loader::FixPicoParkSearchTimer(PicoPark, "main", text));
    REQUIRE(text == modified);
}
