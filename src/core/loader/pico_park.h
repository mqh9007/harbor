// SPDX-FileCopyrightText: 2026 OpenPak
// SPDX-License-Identifier: GPL-2.0-or-later

#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <span>
#include <string_view>

namespace Loader {

// PICO PARK's private search reuses the error dialog's elapsed time. After two seconds
// on that dialog, a retry can inspect the filtered list on the frame the async request
// finishes, one frame before the list is populated. Start every search with elapsed=0.
// Only change the in-memory AArch64 text. Match both the state transition and its timer
// consumer, since offsets can move between updates. Leave unknown or ambiguous code alone.
inline bool FixPicoParkSearchTimer(std::uint64_t title_id, std::string_view module,
                                   std::span<std::uint8_t> text) {
    if (title_id != 0x01004EA00DF70000ULL || module != "main") {
        return false;
    }

    // The search dialog sets its next state to 13, then enters state 10 via STR W8,[X19].
    constexpr std::array<std::uint32_t, 4> enter{0xd2c001a8, 0xf9000a68, 0x52800148, 0xb9000268};
    // LDR S0,[X19,#4], add frame delta, compare to 2.0, store elapsed.
    constexpr std::array<std::uint32_t, 5> timer{0xbd400660, 0x1e282800, 0x1e201001,
                                                 0x1e212000, 0xbd000660};
    constexpr std::size_t timer_offset = 0x16c;
    constexpr std::uint32_t enter_and_reset = 0x29007e68; // STP W8,WZR,[X19]
    std::uint8_t* match = nullptr;
    for (std::size_t i = 0; i + timer_offset + sizeof(timer) <= text.size(); i += 4) {
        if (std::memcmp(text.data() + i, enter.data(), sizeof(enter)) != 0 ||
            std::memcmp(text.data() + i + timer_offset, timer.data(), sizeof(timer)) != 0) {
            continue;
        }
        if (match) {
            return false;
        }
        match = text.data() + i + sizeof(enter) - sizeof(enter_and_reset);
    }
    if (!match) {
        return false;
    }
    std::memcpy(match, &enter_and_reset, sizeof(enter_and_reset));
    return true;
}

} // namespace Loader
