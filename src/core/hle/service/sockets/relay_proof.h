// SPDX-License-Identifier: AGPL-3.0-only
#pragma once

#include <algorithm>
#include <array>
#include <optional>
#include <span>
#include <string_view>
#include <openssl/hmac.h>

// One short-lived grant per side, delivered by a trusted control channel.
// Caller must use the gameplay socket and accept challenges only from the
// granted relay endpoint. No guest packet or relay key goes into a log.
namespace Service::Sockets::RelayProof {
using Key = std::array<unsigned char, 32>;
using Frame = std::array<unsigned char, 37>;

inline std::optional<Frame> Make(const Key& key, std::span<const unsigned char> challenge = {}) {
    const bool hello = challenge.empty();
    constexpr std::string_view header{"OPR1\x02"};
    if (!hello && (challenge.size() != 37 ||
                   !std::equal(header.begin(), header.end(), challenge.begin()))) {
        return std::nullopt;
    }
    const std::string_view label = hello ? "hello" : "prove";
    Frame input{};
    std::copy(label.begin(), label.end(), input.begin());
    if (!hello) {
        std::copy(challenge.begin() + 5, challenge.end(), input.begin() + 5);
    }
    Frame out{'O', 'P', 'R', '1', static_cast<unsigned char>(hello ? 1 : 3)};
    unsigned int length{};
    if (!HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), input.data(),
              hello ? 5 : input.size(), out.data() + 5, &length) || length != 32) {
        return std::nullopt;
    }
    return out;
}
} // namespace Service::Sockets::RelayProof
