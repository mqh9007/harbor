// SPDX-FileCopyrightText: 2026 tobagin
// SPDX-License-Identifier: AGPL-3.0-only

#include "core/stream/opst_protocol.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <random>

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#else
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
#endif

namespace Core::Stream {

namespace {

constexpr std::array<u32, 64> SHA256_K = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u,
    0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu,
    0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu,
    0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
    0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
    0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u,
    0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u,
    0xc67178f2u,
};

constexpr u32 Rotr32(u32 x, u32 n) noexcept {
    return (x >> n) | (x << (32u - n));
}

struct Sha256State {
    std::array<u32, 8> h = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
    std::array<u8, 64> block{};
    std::size_t block_len = 0;
    u64 total_bytes = 0;

    void ProcessBlock(const u8* blk) noexcept {
        u32 w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<u32>(blk[i * 4]) << 24) |
                   (static_cast<u32>(blk[i * 4 + 1]) << 16) |
                   (static_cast<u32>(blk[i * 4 + 2]) << 8) |
                   static_cast<u32>(blk[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            const u32 s0 = Rotr32(w[i - 15], 7) ^ Rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const u32 s1 = Rotr32(w[i - 2], 17) ^ Rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        u32 a = h[0];
        u32 b = h[1];
        u32 c = h[2];
        u32 d = h[3];
        u32 e = h[4];
        u32 f = h[5];
        u32 g = h[6];
        u32 hh = h[7];

        for (int i = 0; i < 64; ++i) {
            const u32 S1 = Rotr32(e, 6) ^ Rotr32(e, 11) ^ Rotr32(e, 25);
            const u32 ch = (e & f) ^ ((~e) & g);
            const u32 temp1 = hh + S1 + ch + SHA256_K[static_cast<std::size_t>(i)] + w[i];
            const u32 S0 = Rotr32(a, 2) ^ Rotr32(a, 13) ^ Rotr32(a, 22);
            const u32 maj = (a & b) ^ (a & c) ^ (b & c);
            const u32 temp2 = S0 + maj;

            hh = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += hh;
    }

    void Update(std::span<const u8> data) noexcept {
        total_bytes += data.size();
        const u8* ptr = data.data();
        std::size_t rem = data.size();

        if (block_len > 0) {
            const std::size_t take = std::min(rem, block.size() - block_len);
            std::memcpy(block.data() + block_len, ptr, take);
            block_len += take;
            ptr += take;
            rem -= take;
            if (block_len == block.size()) {
                ProcessBlock(block.data());
                block_len = 0;
            }
        }
        while (rem >= block.size()) {
            ProcessBlock(ptr);
            ptr += block.size();
            rem -= block.size();
        }
        if (rem > 0) {
            std::memcpy(block.data(), ptr, rem);
            block_len = rem;
        }
    }

    [[nodiscard]] std::array<u8, 32> Finalize() noexcept {
        const u64 bit_len = total_bytes * 8ULL;
        block[block_len++] = 0x80u;
        if (block_len > 56) {
            std::memset(block.data() + block_len, 0, block.size() - block_len);
            ProcessBlock(block.data());
            block_len = 0;
        }
        std::memset(block.data() + block_len, 0, 56 - block_len);
        for (int i = 0; i < 8; ++i) {
            block[56 + static_cast<std::size_t>(i)] =
                static_cast<u8>((bit_len >> (56 - i * 8)) & 0xFFu);
        }
        ProcessBlock(block.data());

        std::array<u8, 32> digest{};
        for (std::size_t i = 0; i < 8; ++i) {
            digest[i * 4] = static_cast<u8>((h[i] >> 24) & 0xFFu);
            digest[i * 4 + 1] = static_cast<u8>((h[i] >> 16) & 0xFFu);
            digest[i * 4 + 2] = static_cast<u8>((h[i] >> 8) & 0xFFu);
            digest[i * 4 + 3] = static_cast<u8>(h[i] & 0xFFu);
        }
        return digest;
    }
};

void WriteLE16(u8* p, u16 v) noexcept {
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
}

void WriteLE32(u8* p, u32 v) noexcept {
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24) & 0xFFu);
}

void WriteLE64(u8* p, u64 v) noexcept {
    for (std::size_t i = 0; i < 8; ++i) {
        p[i] = static_cast<u8>((v >> (i * 8)) & 0xFFu);
    }
}

u16 ReadLE16(const u8* p) noexcept {
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8));
}

u32 ReadLE32(const u8* p) noexcept {
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) |
           (static_cast<u32>(p[2]) << 16) | (static_cast<u32>(p[3]) << 24);
}

u64 ReadLE64(const u8* p) noexcept {
    u64 v = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        v |= static_cast<u64>(p[i]) << (i * 8);
    }
    return v;
}

/// Finds the next Annex-B start code at or after `from`. Returns `{pos, sc_len}` where
/// `sc_len` is 3 or 4, or `{data.size(), 0}` if not found.
std::pair<std::size_t, std::size_t> FindStartCode(std::span<const u8> data,
                                                  std::size_t from) noexcept {
    const std::size_t n = data.size();
    for (std::size_t i = from; i + 2 < n; ++i) {
        if (data[i] == 0 && data[i + 1] == 0) {
            if (data[i + 2] == 1) {
                return {i, 3};
            }
            if (i + 3 < n && data[i + 2] == 0 && data[i + 3] == 1) {
                return {i, 4};
            }
        }
    }
    return {n, 0};
}

} // namespace

void EncodeHeader(const OpstHeader& hdr, std::span<u8, OPST_HEADER_SIZE> out) noexcept {
    WriteLE32(out.data() + 0, hdr.magic);
    out[4] = static_cast<u8>(hdr.kind);
    out[5] = hdr.flags;
    WriteLE16(out.data() + 6, hdr.reserved);
    WriteLE32(out.data() + 8, hdr.payload_len);
    WriteLE64(out.data() + 12, hdr.timestamp_us);
}

bool DecodeHeader(std::span<const u8, OPST_HEADER_SIZE> in, OpstHeader& out) noexcept {
    const u32 magic = ReadLE32(in.data() + 0);
    if (magic != OPST_MAGIC) {
        return false;
    }
    const u32 payload_len = ReadLE32(in.data() + 8);
    if (payload_len > OPST_MAX_PAYLOAD) {
        return false;
    }
    out.magic = magic;
    out.kind = static_cast<OpstKind>(in[4]);
    out.flags = in[5];
    out.reserved = ReadLE16(in.data() + 6);
    out.payload_len = payload_len;
    out.timestamp_us = ReadLE64(in.data() + 12);
    return true;
}

std::array<u8, 32> Sha256(std::span<const u8> data) noexcept {
    Sha256State st;
    st.Update(data);
    return st.Finalize();
}

std::array<u8, 32> HmacSha256(std::span<const u8> key, std::span<const u8> msg) noexcept {
    std::array<u8, 64> key_block{};
    if (key.size() > key_block.size()) {
        const auto hashed = Sha256(key);
        std::memcpy(key_block.data(), hashed.data(), hashed.size());
    } else if (!key.empty()) {
        std::memcpy(key_block.data(), key.data(), key.size());
    }

    std::array<u8, 64> o_key_pad{};
    std::array<u8, 64> i_key_pad{};
    for (std::size_t i = 0; i < 64; ++i) {
        o_key_pad[i] = static_cast<u8>(key_block[i] ^ 0x5cu);
        i_key_pad[i] = static_cast<u8>(key_block[i] ^ 0x36u);
    }

    Sha256State inner;
    inner.Update(i_key_pad);
    inner.Update(msg);
    const auto inner_hash = inner.Finalize();

    Sha256State outer;
    outer.Update(o_key_pad);
    outer.Update(inner_hash);
    return outer.Finalize();
}

bool ConstantTimeEqual(std::span<const u8> a, std::span<const u8> b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    u8 diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<u8>(a[i] ^ b[i]);
    }
    return diff == 0;
}

void GenerateRandomBytes(std::span<u8> out) {
    if (out.empty()) {
        return;
    }
#if defined(__linux__)
    std::size_t done = 0;
    while (done < out.size()) {
        const ssize_t r = ::getrandom(out.data() + done, out.size() - done, 0);
        if (r > 0) {
            done += static_cast<std::size_t>(r);
            continue;
        }
        break;
    }
    if (done == out.size()) {
        return;
    }
#endif
    std::random_device rd;
    for (u8& b : out) {
        b = static_cast<u8>(rd() & 0xFFu);
    }
}

std::string GenerateRandomPin() {
    std::array<u8, 4> bytes{};
    GenerateRandomBytes(bytes);
    const u32 raw = ReadLE32(bytes.data());
    return fmt::format("{:06}", raw % 1000000u);
}

std::string GenerateDeviceId() {
    std::array<u8, 6> bytes{};
    GenerateRandomBytes(bytes);
    return fmt::format("{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}", bytes[0], bytes[1], bytes[2],
                       bytes[3], bytes[4], bytes[5]);
}

std::string DefaultDeviceName() {
    char buf[128]{};
    if (::gethostname(buf, sizeof(buf) - 1) == 0 && buf[0] != '\0') {
        buf[sizeof(buf) - 1] = '\0';
        return fmt::format("Harbor ({})", buf);
    }
    return "Harbor";
}

u64 MonotonicTimeUs() noexcept {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<u64>(
        std::chrono::duration_cast<std::chrono::microseconds>(now).count());
}

std::vector<std::string> EnumerateLocalIPv4Addresses() {
    std::vector<std::string> addrs;
#ifdef _WIN32
    ULONG size = 16384;
    std::vector<u8> buffer(size);
    auto* adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
    if (GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, nullptr,
                             adapters, &size) == ERROR_BUFFER_OVERFLOW) {
        buffer.resize(size);
        adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
    }
    if (GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, nullptr,
                             adapters, &size) == NO_ERROR) {
        for (auto* a = adapters; a != nullptr; a = a->Next) {
            if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) {
                continue;
            }
            for (auto* u = a->FirstUnicastAddress; u != nullptr; u = u->Next) {
                if (!u->Address.lpSockaddr || u->Address.lpSockaddr->sa_family != AF_INET) {
                    continue;
                }
                char ip[INET_ADDRSTRLEN]{};
                const auto* sin = reinterpret_cast<const sockaddr_in*>(u->Address.lpSockaddr);
                if (inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip)) != nullptr) {
                    const std::string s{ip};
                    if (s != "127.0.0.1" &&
                        std::find(addrs.begin(), addrs.end(), s) == addrs.end()) {
                        addrs.push_back(s);
                    }
                }
            }
        }
    }
#else
    struct ifaddrs* ifaddr = nullptr;
    if (::getifaddrs(&ifaddr) == 0 && ifaddr != nullptr) {
        for (auto* ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) {
                continue;
            }
            if ((ifa->ifa_flags & IFF_UP) == 0 || (ifa->ifa_flags & IFF_LOOPBACK) != 0) {
                continue;
            }
            char ip[INET_ADDRSTRLEN]{};
            const auto* sin = reinterpret_cast<const sockaddr_in*>(ifa->ifa_addr);
            if (::inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip)) != nullptr) {
                const std::string s{ip};
                if (s != "127.0.0.1" && std::find(addrs.begin(), addrs.end(), s) == addrs.end()) {
                    addrs.push_back(s);
                }
            }
        }
        ::freeifaddrs(ifaddr);
    }
#endif
    return addrs;
}

std::string BuildDiscoveryBeaconJson(const OpstDiscoveryInfo& info) {
    nlohmann::json j = {
        {"magic", "OPST"},
        {"version", 1},
        {"source", "harbor"},
        {"device_id", info.device_id},
        {"device_name", info.device_name},
        {"title_name", info.title_name},
        {"tcp_port", info.tcp_port},
        {"width", OPST_VIDEO_WIDTH},
        {"height", OPST_VIDEO_HEIGHT},
        {"fps", OPST_VIDEO_FPS},
        {"audio_rate", OPST_AUDIO_RATE},
        {"audio_channels", OPST_AUDIO_CHANNELS},
        {"busy", info.busy},
    };
    return j.dump();
}

std::string BuildWelcomeJson(std::string_view device_name) {
    nlohmann::json j = {
        {"source", "harbor"},
        {"device_name", std::string{device_name}},
        {"width", OPST_VIDEO_WIDTH},
        {"height", OPST_VIDEO_HEIGHT},
        {"fps", OPST_VIDEO_FPS},
        {"audio_rate", OPST_AUDIO_RATE},
        {"audio_channels", OPST_AUDIO_CHANNELS},
    };
    return j.dump();
}

AnnexBInspection InspectAnnexB(std::span<const u8> data, std::vector<u8>& cached_sps,
                               std::vector<u8>& cached_pps) {
    AnnexBInspection result{};
    std::size_t pos = 0;
    while (pos < data.size()) {
        const auto [sc_pos, sc_len] = FindStartCode(data, pos);
        if (sc_len == 0) {
            break;
        }
        const std::size_t nal_start = sc_pos + sc_len;
        if (nal_start >= data.size()) {
            break;
        }
        const auto [next_sc_pos, next_sc_len] = FindStartCode(data, nal_start);
        const std::size_t nal_end = next_sc_len > 0 ? next_sc_pos : data.size();
        const u8 nal_type = static_cast<u8>(data[nal_start] & 0x1Fu);

        if (nal_type == 7) {
            result.has_sps = true;
            cached_sps.clear();
            cached_sps.reserve(4 + (nal_end - nal_start));
            cached_sps.insert(cached_sps.end(), {0x00, 0x00, 0x00, 0x01});
            cached_sps.insert(cached_sps.end(), data.begin() + static_cast<std::ptrdiff_t>(nal_start),
                              data.begin() + static_cast<std::ptrdiff_t>(nal_end));
        } else if (nal_type == 8) {
            result.has_pps = true;
            cached_pps.clear();
            cached_pps.reserve(4 + (nal_end - nal_start));
            cached_pps.insert(cached_pps.end(), {0x00, 0x00, 0x00, 0x01});
            cached_pps.insert(cached_pps.end(), data.begin() + static_cast<std::ptrdiff_t>(nal_start),
                              data.begin() + static_cast<std::ptrdiff_t>(nal_end));
        } else if (nal_type == 5) {
            result.is_idr = true;
        }

        pos = nal_end;
    }
    return result;
}

} // namespace Core::Stream
