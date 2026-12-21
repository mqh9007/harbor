// SPDX-FileCopyrightText: 2026 tobagin
// SPDX-License-Identifier: AGPL-3.0-only

#include <array>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include "core/stream/lan_streamer.h"
#include "core/stream/opst_protocol.h"

extern "C" {
#include <libavcodec/avcodec.h>
#include <libavutil/frame.h>
}

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#ifdef HARBOR_STREAM_SELFTEST_MAIN
namespace {
int g_failures = 0;
void FailCheck(const char* expr, const char* file, int line) {
    std::cerr << "FAIL [" << file << ":" << line << "]: " << expr << "\n";
    ++g_failures;
}
} // namespace
#define STREAM_REQUIRE(expr)                                                                       \
    do {                                                                                           \
        if (!(expr)) {                                                                             \
            FailCheck(#expr, __FILE__, __LINE__);                                                  \
            return;                                                                                \
        }                                                                                          \
    } while (0)
#define STREAM_CHECK(expr)                                                                         \
    do {                                                                                           \
        if (!(expr)) {                                                                             \
            FailCheck(#expr, __FILE__, __LINE__);                                                  \
        }                                                                                          \
    } while (0)
#else
#include <catch2/catch_test_macros.hpp>
#define STREAM_REQUIRE(expr) REQUIRE(expr)
#define STREAM_CHECK(expr) CHECK(expr)
#endif

namespace {

using namespace Core::Stream;

#ifdef _WIN32
using TestSock = SOCKET;
constexpr TestSock kInvalidTestSock = INVALID_SOCKET;
void CloseTestSock(TestSock s) {
    if (s != kInvalidTestSock) {
        ::closesocket(s);
    }
}
#else
using TestSock = int;
constexpr TestSock kInvalidTestSock = -1;
void CloseTestSock(TestSock s) {
    if (s != kInvalidTestSock) {
        ::close(s);
    }
}
#endif

std::string HexEncode(std::span<const u8> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (u8 b : bytes) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0F]);
    }
    return out;
}

bool TestRecvExact(TestSock fd, u8* buf, std::size_t len, int timeout_ms) {
    const u64 deadline = MonotonicTimeUs() + static_cast<u64>(timeout_ms) * 1000ULL;
    std::size_t got = 0;
    while (got < len) {
        const u64 now = MonotonicTimeUs();
        if (now >= deadline) {
            return false;
        }
        const int wait_ms = static_cast<int>(std::min<u64>(100ULL, (deadline - now + 999ULL) / 1000ULL));
#ifdef _WIN32
        WSAPOLLFD pfd{};
        pfd.fd = fd;
        pfd.events = POLLRDNORM;
        const int pr = ::WSAPoll(&pfd, 1, wait_ms);
#else
        struct pollfd pfd {};
        pfd.fd = fd;
        pfd.events = POLLIN;
        const int pr = ::poll(&pfd, 1, wait_ms);
#endif
        if (pr == 0) {
            continue;
        }
        if (pr < 0) {
            return false;
        }
        const auto n = ::recv(fd, reinterpret_cast<char*>(buf + got),
                              static_cast<int>(len - got), 0);
        if (n <= 0) {
            return false;
        }
        got += static_cast<std::size_t>(n);
    }
    return true;
}

bool TestSendAll(TestSock fd, const u8* buf, std::size_t len) {
    std::size_t sent = 0;
    while (sent < len) {
        const auto n = ::send(fd, reinterpret_cast<const char*>(buf + sent),
                              static_cast<int>(len - sent), 0);
        if (n <= 0) {
            return false;
        }
        sent += static_cast<std::size_t>(n);
    }
    return true;
}

TestSock ConnectLoopback(u16 port) {
    const TestSock fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd == kInvalidTestSock) {
        return kInvalidTestSock;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        CloseTestSock(fd);
        return kInvalidTestSock;
    }
    return fd;
}

bool RecvPacket(TestSock fd, OpstHeader& hdr, std::vector<u8>& payload, int timeout_ms = 3000) {
    std::array<u8, OPST_HEADER_SIZE> raw{};
    if (!TestRecvExact(fd, raw.data(), raw.size(), timeout_ms)) {
        return false;
    }
    if (!DecodeHeader(raw, hdr)) {
        return false;
    }
    payload.resize(hdr.payload_len);
    if (hdr.payload_len > 0 && !TestRecvExact(fd, payload.data(), payload.size(), timeout_ms)) {
        return false;
    }
    return true;
}

bool SendPacket(TestSock fd, OpstKind kind, u8 flags, std::span<const u8> payload) {
    OpstHeader hdr{};
    hdr.magic = OPST_MAGIC;
    hdr.kind = kind;
    hdr.flags = flags;
    hdr.reserved = 0;
    hdr.payload_len = static_cast<u32>(payload.size());
    hdr.timestamp_us = MonotonicTimeUs();
    std::array<u8, OPST_HEADER_SIZE> raw{};
    EncodeHeader(hdr, raw);
    if (!TestSendAll(fd, raw.data(), raw.size())) {
        return false;
    }
    if (!payload.empty() && !TestSendAll(fd, payload.data(), payload.size())) {
        return false;
    }
    return true;
}

std::vector<u8> MakeTestFrameBGRA(u32 width, u32 height, u8 phase) {
    std::vector<u8> buf(static_cast<std::size_t>(width) * height * 4);
    for (u32 y = 0; y < height; ++y) {
        for (u32 x = 0; x < width; ++x) {
            const std::size_t idx = (static_cast<std::size_t>(y) * width + x) * 4;
            buf[idx + 0] = static_cast<u8>((x + phase * 17) & 0xFFu); // B
            buf[idx + 1] = static_cast<u8>((y + phase * 31) & 0xFFu); // G
            buf[idx + 2] = static_cast<u8>(((x ^ y) + phase * 7) & 0xFFu); // R
            buf[idx + 3] = 0xFFu; // A
        }
    }
    return buf;
}

void RunFramingAndCryptoTests() {
    // 1. Header encode/decode exact wire bytes
    OpstHeader in{};
    in.magic = OPST_MAGIC;
    in.kind = OpstKind::VideoH264;
    in.flags = OPST_FLAG_KEYFRAME | OPST_FLAG_HAS_SPS_PPS;
    in.reserved = 0;
    in.payload_len = 12345;
    in.timestamp_us = 0x0102030405060708ULL;

    std::array<u8, OPST_HEADER_SIZE> bytes{};
    EncodeHeader(in, bytes);
    STREAM_REQUIRE(bytes[0] == 'O');
    STREAM_REQUIRE(bytes[1] == 'P');
    STREAM_REQUIRE(bytes[2] == 'S');
    STREAM_REQUIRE(bytes[3] == 'T');
    STREAM_REQUIRE(bytes[4] == 1);
    STREAM_REQUIRE(bytes[5] == 0x03);
    STREAM_REQUIRE(bytes[6] == 0);
    STREAM_REQUIRE(bytes[7] == 0);

    OpstHeader out{};
    STREAM_REQUIRE(DecodeHeader(bytes, out));
    STREAM_REQUIRE(out.magic == OPST_MAGIC);
    STREAM_REQUIRE(out.kind == OpstKind::VideoH264);
    STREAM_REQUIRE(out.flags == (OPST_FLAG_KEYFRAME | OPST_FLAG_HAS_SPS_PPS));
    STREAM_REQUIRE(out.reserved == 0);
    STREAM_REQUIRE(out.payload_len == 12345);
    STREAM_REQUIRE(out.timestamp_us == 0x0102030405060708ULL);

    // Bad magic rejected
    auto bad_magic = bytes;
    bad_magic[0] = 'X';
    STREAM_REQUIRE(!DecodeHeader(bad_magic, out));

    // Oversized payload (> 262144) rejected
    OpstHeader oversized = in;
    oversized.payload_len = OPST_MAX_PAYLOAD + 1;
    EncodeHeader(oversized, bytes);
    STREAM_REQUIRE(!DecodeHeader(bytes, out));

    // 2. SHA-256 FIPS 180-4 vector ("abc")
    const std::string abc = "abc";
    const auto sha = Sha256(
        std::span<const u8>{reinterpret_cast<const u8*>(abc.data()), abc.size()});
    STREAM_REQUIRE(HexEncode(sha) ==
                   "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    // 3. HMAC-SHA256 RFC 4231 test case 2
    const std::string key = "Jefe";
    const std::string msg = "what do ya want for nothing?";
    const auto mac = HmacSha256(
        std::span<const u8>{reinterpret_cast<const u8*>(key.data()), key.size()},
        std::span<const u8>{reinterpret_cast<const u8*>(msg.data()), msg.size()});
    STREAM_REQUIRE(HexEncode(mac) ==
                   "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

    // 4. Constant-time comparison
    auto mac_copy = mac;
    STREAM_REQUIRE(ConstantTimeEqual(mac, mac_copy));
    mac_copy[31] ^= 0x01;
    STREAM_REQUIRE(!ConstantTimeEqual(mac, mac_copy));

    // 5. Annex-B SPS/PPS/IDR parser
    const std::vector<u8> annexb = {
        0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1E, // SPS (NAL 7)
        0x00, 0x00, 0x01,       0x68, 0xCE, 0x3C,       // PPS (NAL 8, 3-byte start code)
        0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84,       // IDR (NAL 5)
    };
    std::vector<u8> sps;
    std::vector<u8> pps;
    const auto insp = InspectAnnexB(annexb, sps, pps);
    STREAM_REQUIRE(insp.has_sps);
    STREAM_REQUIRE(insp.has_pps);
    STREAM_REQUIRE(insp.is_idr);
    STREAM_REQUIRE(sps.size() == 8);
    STREAM_REQUIRE(pps.size() == 7);
}

void RunDiscoveryAuthAndStreamingTests() {
    LanStreamer streamer;
    streamer.SetTcpPort(0);       // ephemeral port for conflict-free tests
    streamer.SetDiscoveryPort(0); // ephemeral UDP discovery port
    streamer.SetPin("654321");
    streamer.SetDeviceId("aabbccddeeff");
    streamer.SetDeviceName("Harbor Test Rig");
    streamer.SetTitleName("Splatoon 3");

    STREAM_REQUIRE(!streamer.IsEnabled());
    STREAM_REQUIRE(streamer.Status() == StreamStatus::Off);
    STREAM_REQUIRE(!streamer.ShouldCaptureVideo());
    STREAM_REQUIRE(!streamer.ShouldCaptureAudio());

    STREAM_REQUIRE(streamer.Start());
    STREAM_REQUIRE(streamer.IsEnabled());
    STREAM_REQUIRE(streamer.Status() == StreamStatus::Ready);

    const u16 tcp_port = streamer.BoundTcpPort();
    STREAM_REQUIRE(tcp_port != 0);

    // Wait briefly for UDP discovery socket to bind
    u16 udp_port = 0;
    for (int i = 0; i < 40; ++i) {
        udp_port = streamer.BoundDiscoveryPort();
        if (udp_port != 0) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    STREAM_REQUIRE(udp_port != 0);

    // 1. UDP Discovery Probe test
    auto probe_discovery = [&](nlohmann::json& out_json) -> bool {
        const TestSock usock = ::socket(AF_INET, SOCK_DGRAM, 0);
        if (usock == kInvalidTestSock) {
            return false;
        }
        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        dst.sin_port = htons(udp_port);
        const std::string probe = "OPST_DISCOVER\n";
        ::sendto(usock, probe.data(), static_cast<int>(probe.size()), 0,
                 reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));

#ifdef _WIN32
        WSAPOLLFD pfd{};
        pfd.fd = usock;
        pfd.events = POLLRDNORM;
        const int pr = ::WSAPoll(&pfd, 1, 1500);
#else
        struct pollfd pfd {};
        pfd.fd = usock;
        pfd.events = POLLIN;
        const int pr = ::poll(&pfd, 1, 1500);
#endif
        if (pr <= 0) {
            CloseTestSock(usock);
            return false;
        }
        char buf[1024]{};
        const auto n = ::recvfrom(usock, buf, sizeof(buf) - 1, 0, nullptr, nullptr);
        CloseTestSock(usock);
        if (n <= 0) {
            return false;
        }
        out_json = nlohmann::json::parse(std::string(buf, static_cast<std::size_t>(n)));
        return true;
    };

    nlohmann::json beacon;
    STREAM_REQUIRE(probe_discovery(beacon));
    STREAM_REQUIRE(beacon.at("magic") == "OPST");
    STREAM_REQUIRE(beacon.at("version") == 1);
    STREAM_REQUIRE(beacon.at("source") == "harbor");
    STREAM_REQUIRE(beacon.at("device_id") == "aabbccddeeff");
    STREAM_REQUIRE(beacon.at("device_name") == "Harbor Test Rig");
    STREAM_REQUIRE(beacon.at("title_name") == "Splatoon 3");
    STREAM_REQUIRE(beacon.at("tcp_port") == tcp_port);
    STREAM_REQUIRE(beacon.at("width") == 1280);
    STREAM_REQUIRE(beacon.at("height") == 720);
    STREAM_REQUIRE(beacon.at("fps") == 30);
    STREAM_REQUIRE(beacon.at("audio_rate") == 48000);
    STREAM_REQUIRE(beacon.at("audio_channels") == 2);
    STREAM_REQUIRE(beacon.at("busy") == false);

    // 2. Wrong PIN -> ERROR "invalid_pin" & close
    {
        const TestSock c_wrong = ConnectLoopback(tcp_port);
        STREAM_REQUIRE(c_wrong != kInvalidTestSock);
        OpstHeader hdr{};
        std::vector<u8> payload;
        STREAM_REQUIRE(RecvPacket(c_wrong, hdr, payload));
        STREAM_REQUIRE(hdr.kind == OpstKind::Challenge);
        STREAM_REQUIRE(payload.size() == OPST_CHALLENGE_SIZE);

        const std::string wrong_pin = "000000";
        const auto mac = HmacSha256(
            std::span<const u8>{reinterpret_cast<const u8*>(wrong_pin.data()), wrong_pin.size()},
            payload);
        STREAM_REQUIRE(SendPacket(c_wrong, OpstKind::Auth, 0, mac));

        STREAM_REQUIRE(RecvPacket(c_wrong, hdr, payload));
        STREAM_REQUIRE(hdr.kind == OpstKind::Error);
        STREAM_REQUIRE(std::string(payload.begin(), payload.end()) == "invalid_pin");
        CloseTestSock(c_wrong);
    }

    // 3. Valid PIN -> WELCOME JSON
    const TestSock c_main = ConnectLoopback(tcp_port);
    STREAM_REQUIRE(c_main != kInvalidTestSock);
    {
        OpstHeader hdr{};
        std::vector<u8> payload;
        STREAM_REQUIRE(RecvPacket(c_main, hdr, payload));
        STREAM_REQUIRE(hdr.kind == OpstKind::Challenge);
        STREAM_REQUIRE(payload.size() == OPST_CHALLENGE_SIZE);

        const std::string good_pin = "654321";
        const auto mac = HmacSha256(
            std::span<const u8>{reinterpret_cast<const u8*>(good_pin.data()), good_pin.size()},
            payload);
        STREAM_REQUIRE(SendPacket(c_main, OpstKind::Auth, 0, mac));

        STREAM_REQUIRE(RecvPacket(c_main, hdr, payload));
        STREAM_REQUIRE(hdr.kind == OpstKind::Welcome);

        const auto welcome =
            nlohmann::json::parse(std::string(payload.begin(), payload.end()));
        STREAM_REQUIRE(welcome.at("source") == "harbor");
        STREAM_REQUIRE(welcome.at("device_name") == "Harbor Test Rig");
        STREAM_REQUIRE(welcome.at("width") == 1280);
        STREAM_REQUIRE(welcome.at("height") == 720);
        STREAM_REQUIRE(welcome.at("fps") == 30);
        STREAM_REQUIRE(welcome.at("audio_rate") == 48000);
        STREAM_REQUIRE(welcome.at("audio_channels") == 2);
    }

    STREAM_REQUIRE(streamer.HasClient());
    STREAM_REQUIRE(streamer.Status() == StreamStatus::Streaming);
    STREAM_REQUIRE(streamer.ShouldCaptureAudio());

    // Discovery now advertises busy == true
    nlohmann::json busy_beacon;
    STREAM_REQUIRE(probe_discovery(busy_beacon));
    STREAM_REQUIRE(busy_beacon.at("busy") == true);

    // 4. Second client while active -> ERROR "busy"
    {
        const TestSock c_busy = ConnectLoopback(tcp_port);
        STREAM_REQUIRE(c_busy != kInvalidTestSock);
        OpstHeader hdr{};
        std::vector<u8> payload;
        STREAM_REQUIRE(RecvPacket(c_busy, hdr, payload));
        STREAM_REQUIRE(hdr.kind == OpstKind::Challenge);

        const std::string good_pin = "654321";
        const auto mac = HmacSha256(
            std::span<const u8>{reinterpret_cast<const u8*>(good_pin.data()), good_pin.size()},
            payload);
        STREAM_REQUIRE(SendPacket(c_busy, OpstKind::Auth, 0, mac));

        STREAM_REQUIRE(RecvPacket(c_busy, hdr, payload));
        STREAM_REQUIRE(hdr.kind == OpstKind::Error);
        STREAM_REQUIRE(std::string(payload.begin(), payload.end()) == "busy");
        CloseTestSock(c_busy);
    }

    // 5. Submit 720p BGRA frames (including burst to test 30 fps pacing) & 48 kHz PCM audio
    const auto frame0 = MakeTestFrameBGRA(1280, 720, 1);
    const auto frame1 = MakeTestFrameBGRA(1280, 720, 2);
    const auto frame2 = MakeTestFrameBGRA(1280, 720, 3);

    // First frame + immediate burst within 1ms (burst should be dropped by 30 fps pacer)
    streamer.SubmitVideoFrameBGRA(frame0, 1280, 720, false);
    streamer.SubmitVideoFrameBGRA(frame1, 1280, 720, false);
    streamer.SubmitVideoFrameBGRA(frame1, 1280, 720, false);

    // Submit 960 stereo frames (48 kHz 2ch) + 960 6-channel surround frames (downmixed to 2ch)
    std::vector<s16> stereo_pcm(OPST_AUDIO_CHUNK_FRAMES * 2);
    for (std::size_t i = 0; i < OPST_AUDIO_CHUNK_FRAMES; ++i) {
        const s16 v = static_cast<s16>(std::sin(static_cast<double>(i) * 0.1) * 12000.0);
        stereo_pcm[i * 2 + 0] = v;
        stereo_pcm[i * 2 + 1] = static_cast<s16>(-v);
    }
    streamer.SubmitAudioSamples(stereo_pcm, 48000, 2);

    std::vector<s16> surround_pcm(OPST_AUDIO_CHUNK_FRAMES * 6, 0);
    for (std::size_t i = 0; i < OPST_AUDIO_CHUNK_FRAMES; ++i) {
        surround_pcm[i * 6 + 0] = 4000; // FL
        surround_pcm[i * 6 + 1] = 4000; // FR
        surround_pcm[i * 6 + 2] = 2000; // FC
    }
    streamer.SubmitAudioSamples(surround_pcm, 48000, 6);

    // Wait >35ms and submit a second paced frame
    std::this_thread::sleep_for(std::chrono::milliseconds(40));
    streamer.SubmitVideoFrameBGRA(frame1, 1280, 720, true); // also exercises invert_y

    std::vector<std::vector<u8>> video_packets;
    std::vector<u8> video_flags;
    std::vector<std::vector<u8>> audio_packets;

    while (video_packets.size() < 2 || audio_packets.size() < 2) {
        OpstHeader hdr{};
        std::vector<u8> payload;
        STREAM_REQUIRE(RecvPacket(c_main, hdr, payload, 5000));
        if (hdr.kind == OpstKind::VideoH264) {
            video_packets.push_back(std::move(payload));
            video_flags.push_back(hdr.flags);
        } else if (hdr.kind == OpstKind::AudioPcm) {
            audio_packets.push_back(std::move(payload));
        }
    }

    // First video packet must be IDR with SPS+PPS
    STREAM_REQUIRE((video_flags[0] & OPST_FLAG_KEYFRAME) != 0);
    STREAM_REQUIRE((video_flags[0] & OPST_FLAG_HAS_SPS_PPS) != 0);
    {
        std::vector<u8> sps;
        std::vector<u8> pps;
        const auto insp = InspectAnnexB(video_packets[0], sps, pps);
        STREAM_REQUIRE(insp.is_idr);
        STREAM_REQUIRE(insp.has_sps);
        STREAM_REQUIRE(insp.has_pps);
    }

    // Verify FFmpeg decodes the emitted H.264 Annex-B bitstream to 1280x720!
    {
        const AVCodec* dec = avcodec_find_decoder(AV_CODEC_ID_H264);
        STREAM_REQUIRE(dec != nullptr);
        AVCodecContext* dctx = avcodec_alloc_context3(dec);
        STREAM_REQUIRE(dctx != nullptr);
        STREAM_REQUIRE(avcodec_open2(dctx, dec, nullptr) == 0);
        AVPacket* pkt = av_packet_alloc();
        AVFrame* frm = av_frame_alloc();
        pkt->data = video_packets[0].data();
        pkt->size = static_cast<int>(video_packets[0].size());
        STREAM_REQUIRE(avcodec_send_packet(dctx, pkt) == 0);
        const int rx = avcodec_receive_frame(dctx, frm);
        STREAM_REQUIRE(rx == 0);
        STREAM_REQUIRE(frm->width == 1280);
        STREAM_REQUIRE(frm->height == 720);
        av_frame_free(&frm);
        av_packet_free(&pkt);
        avcodec_free_context(&dctx);
    }

    // Verify audio chunks are 3840 bytes (960 frames * 2ch * 2 bytes) and non-silent
    for (const auto& apkt : audio_packets) {
        STREAM_REQUIRE(apkt.size() == OPST_AUDIO_CHUNK_FRAMES * OPST_AUDIO_CHANNELS * sizeof(s16));
        bool non_zero = false;
        for (u8 b : apkt) {
            if (b != 0) {
                non_zero = true;
                break;
            }
        }
        STREAM_REQUIRE(non_zero);
    }

    // 6. Test REQUEST_KEYFRAME (kind 8)
    STREAM_REQUIRE(SendPacket(c_main, OpstKind::RequestKeyframe, 0, {}));
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    streamer.SubmitVideoFrameBGRA(frame2, 1280, 720, false);

    bool got_forced_idr = false;
    for (int i = 0; i < 6 && !got_forced_idr; ++i) {
        OpstHeader hdr{};
        std::vector<u8> payload;
        STREAM_REQUIRE(RecvPacket(c_main, hdr, payload, 5000));
        if (hdr.kind == OpstKind::VideoH264) {
            STREAM_REQUIRE((hdr.flags & OPST_FLAG_KEYFRAME) != 0);
            STREAM_REQUIRE((hdr.flags & OPST_FLAG_HAS_SPS_PPS) != 0);
            got_forced_idr = true;
        }
    }
    STREAM_REQUIRE(got_forced_idr);

    CloseTestSock(c_main);
    streamer.Stop();
    STREAM_REQUIRE(!streamer.IsEnabled());
    STREAM_REQUIRE(streamer.Status() == StreamStatus::Off);
}

} // namespace

#ifdef HARBOR_STREAM_SELFTEST_MAIN
int main() {
    RunFramingAndCryptoTests();
    RunDiscoveryAuthAndStreamingTests();
    if (g_failures == 0) {
        std::cout << "harbor_stream_selftest: ALL TESTS PASSED\n";
        return 0;
    }
    std::cerr << "harbor_stream_selftest: " << g_failures << " failure(s)\n";
    return 1;
}
#else
TEST_CASE("OPST v1 framing, SHA-256, HMAC-SHA256, and Annex-B parser", "[core][stream]") {
    RunFramingAndCryptoTests();
}

TEST_CASE("LanStreamer OPST v1 UDP discovery, HMAC auth, busy reject, and 720p30 H.264+PCM loopback",
          "[core][stream]") {
    RunDiscoveryAuthAndStreamingTests();
}
#endif
