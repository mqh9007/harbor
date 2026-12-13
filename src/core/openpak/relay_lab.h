// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include <array>
#include <functional>
#include <optional>
#include <string>
namespace OpenPak::RelayLab {
// Disabled unless all lab settings are present. Only relay stations are mapped.
using IP = std::array<unsigned char, 4>;
void Start(std::function<std::string()> token);
void Stop();
std::optional<unsigned short> LocalPort(IP address, unsigned short port);
} // namespace OpenPak::RelayLab
