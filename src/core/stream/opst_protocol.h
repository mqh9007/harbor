// SPDX-FileCopyrightText: 2026 tobagin
// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include <array>
#include <cstddef>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "common/common_types.h"

namespace Core::Stream {

constexpr u32 OPST_MAGIC = 0x5453504Fu; // "OPST" little-endian
constexpr std::size_t OPST_HEADER_SIZE = 20;
constexpr u32 OPST_MAX_PAYLOAD = 262144u; // 256 KiB

constexpr u16 OPST_DISCOVERY_PORT = 24720u;
constexpr u16 OPST_DEFAULT_TCP_PORT = 24721u;
constexpr std::string_view OPST_DISCOVER_PREFIX = "OPST_DISCOVER";

constexpr u32 OPST_VIDEO_WIDTH = 1280u;
constexpr u32 OPST_VIDEO_HEIGHT = 720u;
constexpr u32 OPST_VIDEO_FPS = 30u;
constexpr u32 OPST_AUDIO_RATE = 48000u;
constexpr u32 OPST_AUDIO_CHANNELS = 2u;
constexpr std::size_t OPST_AUDIO_CHUNK_FRAMES = 960u; // 20 ms at 48 kHz = 3840 bytes

constexpr std::size_t OPST_CHALLENGE_SIZE = 16u;
constexpr std::size_t OPST_HMAC_SIZE = 32u;

enum class OpstKind : u8 {
    VideoH264 = 1,
    AudioPcm = 2,
    Keepalive = 3,
    Challenge = 4,
    Auth = 5,
    Welcome = 6,
    Error = 7,
    RequestKeyframe = 8,
};

constexpr u8 OPST_FLAG_KEYFRAME = 0x01u;
constexpr u8 OPST_FLAG_HAS_SPS_PPS = 0x02u;

struct OpstHeader {
    u32 magic = OPST_MAGIC;
    OpstKind kind = OpstKind::Keepalive;
    u8 flags = 0;
    u16 reserved = 0;
    u32 payload_len = 0;
    u64 timestamp_us = 0;
};

struct OpstDiscoveryInfo {
    std::string device_id;
    std::string device_name;
    std::string title_name;
    u16 tcp_port = OPST_DEFAULT_TCP_PORT;
    bool busy = false;
};

struct AnnexBInspection {
    bool is_idr = false;
    bool has_sps = false;
    bool has_pps = false;
};

void EncodeHeader(const OpstHeader& hdr, std::span<u8, OPST_HEADER_SIZE> out) noexcept;
[[nodiscard]] bool DecodeHeader(std::span<const u8, OPST_HEADER_SIZE> in,
                                OpstHeader& out) noexcept;

[[nodiscard]] std::array<u8, 32> Sha256(std::span<const u8> data) noexcept;
[[nodiscard]] std::array<u8, 32> HmacSha256(std::span<const u8> key,
                                            std::span<const u8> msg) noexcept;
[[nodiscard]] bool ConstantTimeEqual(std::span<const u8> a, std::span<const u8> b) noexcept;

void GenerateRandomBytes(std::span<u8> out);
[[nodiscard]] std::string GenerateRandomPin();
[[nodiscard]] std::string GenerateDeviceId();
[[nodiscard]] std::string DefaultDeviceName();

[[nodiscard]] u64 MonotonicTimeUs() noexcept;
[[nodiscard]] std::vector<std::string> EnumerateLocalIPv4Addresses();

[[nodiscard]] std::string BuildDiscoveryBeaconJson(const OpstDiscoveryInfo& info);
[[nodiscard]] std::string BuildWelcomeJson(std::string_view device_name);

/// Scans an Annex-B H.264 access unit, updates cached SPS/PPS NAL units (each stored with a
/// 4-byte 00 00 00 01 start code), and reports whether the access unit contains SPS, PPS, or IDR.
[[nodiscard]] AnnexBInspection InspectAnnexB(std::span<const u8> data,
                                             std::vector<u8>& cached_sps,
                                             std::vector<u8>& cached_pps);

} // namespace Core::Stream
