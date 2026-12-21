// SPDX-FileCopyrightText: 2026 tobagin
// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <thread>
#include <vector>

#include "common/common_types.h"
#include "core/stream/opst_protocol.h"

namespace Core::Stream {

enum class StreamStatus {
    Off,
    Ready,
    Streaming,
};

/// 720p30 H.264 + 48 kHz stereo PCM LAN live streamer speaking OPST v1.
/// Zero overhead when disabled or no client is connected.
class LanStreamer final {
public:
    LanStreamer();
    ~LanStreamer();

    LanStreamer(const LanStreamer&) = delete;
    LanStreamer& operator=(const LanStreamer&) = delete;

    /// Starts TCP server, UDP discovery, and background encoder/audio workers.
    /// Returns true if the TCP server is listening (or was already running).
    bool Start();

    /// Stops all networking and encoding cleanly, disconnecting any active client.
    void Stop();

    /// Convenience toggle matching Start()/Stop().
    bool SetEnabled(bool enable);
    [[nodiscard]] bool IsEnabled() const noexcept;

    /// Disconnects the currently streaming client without disabling the server.
    void DisconnectClient();

    [[nodiscard]] StreamStatus Status() const noexcept;
    [[nodiscard]] bool HasClient() const noexcept;
    [[nodiscard]] std::string ConnectedPeerAddress() const;

    // Configuration & metadata
    [[nodiscard]] std::string Pin() const;
    void SetPin(std::string new_pin);
    std::string RegeneratePin();

    [[nodiscard]] std::string DeviceId() const;
    void SetDeviceId(std::string id);

    [[nodiscard]] std::string DeviceName() const;
    void SetDeviceName(std::string name);

    [[nodiscard]] std::string TitleName() const;
    void SetTitleName(std::string title);

    [[nodiscard]] u16 TcpPort() const noexcept;
    void SetTcpPort(u16 port);
    [[nodiscard]] u16 BoundTcpPort() const noexcept;

    [[nodiscard]] u16 DiscoveryPort() const noexcept;
    void SetDiscoveryPort(u16 port);
    [[nodiscard]] u16 BoundDiscoveryPort() const noexcept;

    void SetDiscoveryEnabled(bool enable);
    [[nodiscard]] std::vector<std::string> LocalAddresses() const;

    /// Fast-path atomic checks for renderers and audio sinks.
    [[nodiscard]] bool ShouldCaptureVideo() const noexcept;
    [[nodiscard]] bool ShouldCaptureAudio() const noexcept;

    /// Submits a BGRA8888 frame (typically 1280x720) for asynchronous 720p30 H.264 encoding.
    /// Excess frames arriving faster than 30 fps are dropped without blocking the renderer.
    void SubmitVideoFrameBGRA(std::span<const u8> bgra, u32 width, u32 height,
                              bool invert_y = false);

    /// Submits interleaved S16LE PCM samples from the audio sink; converts/downmixes to
    /// 48 kHz 2-channel S16LE and queues 20 ms chunks for asynchronous TCP delivery.
    void SubmitAudioSamples(std::span<const s16> samples, u32 sample_rate, u32 channels);

private:
#ifdef _WIN32
    using SocketHandle = std::uintptr_t;
    static constexpr SocketHandle InvalidSocket = ~static_cast<SocketHandle>(0);
#else
    using SocketHandle = int;
    static constexpr SocketHandle InvalidSocket = -1;
#endif

    struct VideoFrameSlot {
        std::vector<u8> bgra;
        u32 width = 0;
        u32 height = 0;
        bool invert_y = false;
        u64 timestamp_us = 0;
        bool valid = false;
    };

    void DiscoveryThreadLoop();
    void TcpThreadLoop();
    void VideoThreadLoop();
    void AudioThreadLoop();

    struct HandshakeWorker {
        std::thread thread;
        std::shared_ptr<std::atomic<bool>> done;
    };

    void HandleIncomingClient(SocketHandle fd, std::string peer_addr,
                              std::shared_ptr<std::atomic<bool>> done);
    void CloseActiveClientLocked();
    bool SendPacket(SocketHandle fd, OpstKind kind, u8 flags, std::span<const u8> payload,
                    u64 timestamp_us);
    bool SendToActiveClient(OpstKind kind, u8 flags, std::span<const u8> payload,
                            u64 timestamp_us);

    void ReapHandshakeThreads();

    std::atomic<bool> enabled{false};
    std::atomic<bool> stop_requested{false};
    std::atomic<bool> client_connected{false};
    std::atomic<bool> force_keyframe{false};
    std::atomic<u64> last_video_capture_us{0};
    std::atomic<u64> last_client_send_us{0};

    std::atomic<u16> tcp_port{OPST_DEFAULT_TCP_PORT};
    std::atomic<u16> bound_tcp_port{0};
    std::atomic<u16> discovery_port{OPST_DISCOVERY_PORT};
    std::atomic<u16> bound_discovery_port{0};
    std::atomic<bool> discovery_enabled{true};

    mutable std::mutex meta_mutex;
    std::string pin;
    std::string device_id;
    std::string device_name;
    std::string title_name;
    std::string connected_peer_addr;

    std::mutex lifecycle_mutex;
    std::thread discovery_thread;
    std::thread tcp_thread;
    std::thread video_thread;
    std::thread audio_thread;

    std::atomic<SocketHandle> listen_fd{InvalidSocket};
    std::atomic<SocketHandle> udp_fd{InvalidSocket};

    std::mutex client_mutex;
    std::mutex send_mutex;
    SocketHandle active_client_fd = InvalidSocket;

    std::mutex handshake_mutex;
    std::vector<HandshakeWorker> handshake_threads;

    std::mutex video_mutex;
    std::condition_variable video_cv;
    VideoFrameSlot pending_video;

    std::mutex audio_mutex;
    std::condition_variable audio_cv;
    std::deque<s16> audio_queue;
};

} // namespace Core::Stream
