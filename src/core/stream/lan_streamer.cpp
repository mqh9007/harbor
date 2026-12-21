// SPDX-FileCopyrightText: 2026 tobagin
// SPDX-License-Identifier: AGPL-3.0-only

#include "core/stream/lan_streamer.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstring>
#include <limits>
#include <utility>

#include "common/logging.h"

extern "C" {
#include <libavcodec/avcodec.h>
#include <libavutil/frame.h>
#include <libavutil/imgutils.h>
#include <libavutil/opt.h>
#include <libswscale/swscale.h>
}

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

namespace Core::Stream {

namespace {

constexpr u64 VIDEO_FRAME_INTERVAL_US = 33333ULL; // 30 fps cap
constexpr u64 KEEPALIVE_INTERVAL_US = 5'000'000ULL;
constexpr std::size_t MAX_AUDIO_QUEUE_SAMPLES =
    OPST_AUDIO_RATE * OPST_AUDIO_CHANNELS / 5; // 200 ms cap
constexpr std::size_t AUDIO_CHUNK_SAMPLES = OPST_AUDIO_CHUNK_FRAMES * OPST_AUDIO_CHANNELS;

#ifdef _WIN32
struct WinsockInit {
    WinsockInit() {
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
    }
    ~WinsockInit() {
        WSACleanup();
    }
};

void EnsureSocketsInitialized() {
    static WinsockInit init;
    (void)init;
}

using RawSock = SOCKET;
constexpr RawSock kInvalidRawSock = INVALID_SOCKET;

void CloseRawSocket(RawSock s) noexcept {
    if (s != kInvalidRawSock) {
        ::closesocket(s);
    }
}

void ShutdownRawSocket(RawSock s) noexcept {
    if (s != kInvalidRawSock) {
        ::shutdown(s, SD_BOTH);
    }
}

int PollSockets(WSAPOLLFD* fds, ULONG nfds, int timeout_ms) noexcept {
    return ::WSAPoll(fds, nfds, timeout_ms);
}

void SetSocketTimeoutMs(RawSock s, int optname, int ms) noexcept {
    DWORD val = static_cast<DWORD>(ms);
    ::setsockopt(s, SOL_SOCKET, optname, reinterpret_cast<const char*>(&val), sizeof(val));
}

int SendFlags() noexcept {
    return 0;
}

bool LastErrorWouldBlock() noexcept {
    const int e = ::WSAGetLastError();
    return e == WSAEWOULDBLOCK || e == WSAETIMEDOUT || e == WSAEINTR;
}
#else
void EnsureSocketsInitialized() {}

using RawSock = int;
constexpr RawSock kInvalidRawSock = -1;

void CloseRawSocket(RawSock s) noexcept {
    if (s != kInvalidRawSock) {
        ::close(s);
    }
}

void ShutdownRawSocket(RawSock s) noexcept {
    if (s != kInvalidRawSock) {
        ::shutdown(s, SHUT_RDWR);
    }
}

int PollSockets(struct pollfd* fds, nfds_t nfds, int timeout_ms) noexcept {
    return ::poll(fds, nfds, timeout_ms);
}

void SetSocketTimeoutMs(RawSock s, int optname, int ms) noexcept {
    struct timeval tv {};
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    ::setsockopt(s, SOL_SOCKET, optname, &tv, sizeof(tv));
}

int SendFlags() noexcept {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

bool LastErrorWouldBlock() noexcept {
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}
#endif

bool SendAll(RawSock fd, const u8* data, std::size_t len) noexcept {
    std::size_t sent = 0;
    while (sent < len) {
        const auto chunk = static_cast<int>(std::min<std::size_t>(len - sent, 65536u));
        const auto n = ::send(fd, reinterpret_cast<const char*>(data + sent), chunk, SendFlags());
        if (n > 0) {
            sent += static_cast<std::size_t>(n);
            continue;
        }
#ifdef _WIN32
        if (n < 0 && ::WSAGetLastError() == WSAEINTR) {
            continue;
        }
#else
        if (n < 0 && errno == EINTR) {
            continue;
        }
#endif
        return false;
    }
    return true;
}

bool RecvExact(RawSock fd, u8* data, std::size_t len, int timeout_ms,
               const std::atomic<bool>& stop_flag) noexcept {
    const u64 deadline_us = MonotonicTimeUs() + static_cast<u64>(timeout_ms) * 1000ULL;
    std::size_t got = 0;
    while (got < len) {
        if (stop_flag.load(std::memory_order_acquire)) {
            return false;
        }
        const u64 now_us = MonotonicTimeUs();
        if (now_us >= deadline_us) {
            return false;
        }
        const int wait_ms = static_cast<int>(
            std::min<u64>(100ULL, (deadline_us - now_us + 999ULL) / 1000ULL));

#ifdef _WIN32
        WSAPOLLFD pfd{};
        pfd.fd = fd;
        pfd.events = POLLRDNORM;
#else
        struct pollfd pfd {};
        pfd.fd = fd;
        pfd.events = POLLIN;
#endif
        const int pr = PollSockets(&pfd, 1, wait_ms);
        if (pr == 0) {
            continue;
        }
        if (pr < 0) {
            if (LastErrorWouldBlock()) {
                continue;
            }
            return false;
        }
        const auto chunk = static_cast<int>(std::min<std::size_t>(len - got, 65536u));
        const auto n = ::recv(fd, reinterpret_cast<char*>(data + got), chunk, 0);
        if (n > 0) {
            got += static_cast<std::size_t>(n);
            continue;
        }
        if (n == 0) {
            return false;
        }
        if (!LastErrorWouldBlock()) {
            return false;
        }
    }
    return true;
}

s16 ClampS16(float v) noexcept {
    const float clamped = std::clamp(v, -32768.0f, 32767.0f);
    return static_cast<s16>(std::lrintf(clamped));
}

struct H264Encoder {
    AVCodecContext* ctx = nullptr;
    SwsContext* sws = nullptr;
    AVFrame* yuv_frame = nullptr;
    AVPacket* pkt = nullptr;
    u32 sws_src_w = 0;
    u32 sws_src_h = 0;
    s64 next_pts = 0;
    std::vector<u8> cached_sps;
    std::vector<u8> cached_pps;

    ~H264Encoder() {
        Destroy();
    }

    bool Init() {
        Destroy();

        const AVCodec* codec = avcodec_find_encoder_by_name("libx264");
        const bool is_x264 = (codec != nullptr);
        if (!codec) {
            codec = avcodec_find_encoder(AV_CODEC_ID_H264);
        }
        if (!codec) {
            LOG_ERROR(Core, "harbor-stream: no FFmpeg H.264 encoder available");
            return false;
        }

        ctx = avcodec_alloc_context3(codec);
        if (!ctx) {
            return false;
        }

        ctx->width = static_cast<int>(OPST_VIDEO_WIDTH);
        ctx->height = static_cast<int>(OPST_VIDEO_HEIGHT);
        ctx->time_base = AVRational{1, static_cast<int>(OPST_VIDEO_FPS)};
        ctx->framerate = AVRational{static_cast<int>(OPST_VIDEO_FPS), 1};
        ctx->pix_fmt = AV_PIX_FMT_YUV420P;
        ctx->bit_rate = 2000000;
        ctx->rc_max_rate = 2000000;
        ctx->rc_buffer_size = 2000000;
        ctx->gop_size = static_cast<int>(OPST_VIDEO_FPS);
        ctx->keyint_min = static_cast<int>(OPST_VIDEO_FPS);
        ctx->max_b_frames = 0;
        ctx->thread_count = 2;

        AVDictionary* opts = nullptr;
        if (is_x264) {
            av_dict_set(&opts, "preset", "ultrafast", 0);
            av_dict_set(&opts, "tune", "zerolatency", 0);
            av_dict_set(&opts, "profile", "baseline", 0);
            av_dict_set(&opts, "x264-params",
                        "repeat-headers=1:annexb=1:keyint=30:min-keyint=30:scenecut=0:bframes=0:"
                        "vbv-maxrate=2000:vbv-bufsize=2000",
                        0);
        } else {
            av_dict_set(&opts, "preset", "ultrafast", 0);
            av_dict_set(&opts, "tune", "zerolatency", 0);
            av_dict_set(&opts, "profile", "baseline", 0);
        }

        const int ret = avcodec_open2(ctx, codec, &opts);
        av_dict_free(&opts);
        if (ret < 0) {
            char errbuf[128]{};
            av_strerror(ret, errbuf, sizeof(errbuf));
            LOG_ERROR(Core, "harbor-stream: avcodec_open2({}) failed: {}", codec->name, errbuf);
            Destroy();
            return false;
        }

        yuv_frame = av_frame_alloc();
        pkt = av_packet_alloc();
        if (!yuv_frame || !pkt) {
            Destroy();
            return false;
        }

        yuv_frame->format = ctx->pix_fmt;
        yuv_frame->width = ctx->width;
        yuv_frame->height = ctx->height;
        if (av_frame_get_buffer(yuv_frame, 32) < 0) {
            Destroy();
            return false;
        }

        // Capture extradata SPS/PPS if the fallback encoder emitted them there.
        if (ctx->extradata && ctx->extradata_size > 0) {
            (void)InspectAnnexB(
                std::span<const u8>{ctx->extradata,
                                    static_cast<std::size_t>(ctx->extradata_size)},
                cached_sps, cached_pps);
        }

        LOG_INFO(Core, "harbor-stream: H.264 encoder initialized ({}, 1280x720@30, 2 Mbps)",
                 codec->name);
        return true;
    }

    void Destroy() {
        if (sws) {
            sws_freeContext(sws);
            sws = nullptr;
        }
        sws_src_w = 0;
        sws_src_h = 0;
        if (pkt) {
            av_packet_free(&pkt);
        }
        if (yuv_frame) {
            av_frame_free(&yuv_frame);
        }
        if (ctx) {
            avcodec_free_context(&ctx);
        }
        next_pts = 0;
        cached_sps.clear();
        cached_pps.clear();
    }

    bool EncodeBGRA(std::span<const u8> bgra, u32 width, u32 height, bool invert_y, bool force_idr,
                    std::vector<u8>& out_payload, u8& out_flags) {
        if (!ctx && !Init()) {
            return false;
        }
        if (width == 0 || height == 0 || bgra.size() < static_cast<std::size_t>(width) * height * 4) {
            return false;
        }

        if (!sws || sws_src_w != width || sws_src_h != height) {
            if (sws) {
                sws_freeContext(sws);
            }
            sws = sws_getContext(static_cast<int>(width), static_cast<int>(height),
                                 AV_PIX_FMT_BGRA, static_cast<int>(OPST_VIDEO_WIDTH),
                                 static_cast<int>(OPST_VIDEO_HEIGHT), AV_PIX_FMT_YUV420P,
                                 SWS_FAST_BILINEAR, nullptr, nullptr, nullptr);
            if (!sws) {
                return false;
            }
            sws_src_w = width;
            sws_src_h = height;
        }

        if (av_frame_make_writable(yuv_frame) < 0) {
            return false;
        }

        const int stride = static_cast<int>(width * 4);
        const u8* src_slices[1];
        int src_strides[1];
        if (invert_y) {
            src_slices[0] = bgra.data() + static_cast<std::size_t>(height - 1) * width * 4;
            src_strides[0] = -stride;
        } else {
            src_slices[0] = bgra.data();
            src_strides[0] = stride;
        }

        sws_scale(sws, src_slices, src_strides, 0, static_cast<int>(height), yuv_frame->data,
                  yuv_frame->linesize);

        yuv_frame->pts = next_pts++;
        if (force_idr) {
            yuv_frame->pict_type = AV_PICTURE_TYPE_I;
#ifdef AV_FRAME_FLAG_KEY
            yuv_frame->flags |= AV_FRAME_FLAG_KEY;
#endif
        } else {
            yuv_frame->pict_type = AV_PICTURE_TYPE_NONE;
#ifdef AV_FRAME_FLAG_KEY
            yuv_frame->flags &= ~AV_FRAME_FLAG_KEY;
#endif
        }

        if (avcodec_send_frame(ctx, yuv_frame) < 0) {
            return false;
        }

        const int rx = avcodec_receive_packet(ctx, pkt);
        if (rx < 0) {
            return false;
        }

        const std::span<const u8> raw_pkt{pkt->data, static_cast<std::size_t>(pkt->size)};
        auto info = InspectAnnexB(raw_pkt, cached_sps, cached_pps);
        if ((pkt->flags & AV_PKT_FLAG_KEY) != 0) {
            info.is_idr = true;
        }

        out_payload.clear();
        const bool need_prepend =
            info.is_idr && (!info.has_sps || !info.has_pps) && !cached_sps.empty() &&
            !cached_pps.empty();
        if (need_prepend) {
            out_payload.reserve(cached_sps.size() + cached_pps.size() + raw_pkt.size());
            out_payload.insert(out_payload.end(), cached_sps.begin(), cached_sps.end());
            out_payload.insert(out_payload.end(), cached_pps.begin(), cached_pps.end());
            out_payload.insert(out_payload.end(), raw_pkt.begin(), raw_pkt.end());
            info.has_sps = true;
            info.has_pps = true;
        } else {
            out_payload.assign(raw_pkt.begin(), raw_pkt.end());
        }

        out_flags = 0;
        if (info.is_idr) {
            out_flags |= OPST_FLAG_KEYFRAME;
        }
        if (info.has_sps && info.has_pps) {
            out_flags |= OPST_FLAG_HAS_SPS_PPS;
        }

        av_packet_unref(pkt);
        return !out_payload.empty() && out_payload.size() <= OPST_MAX_PAYLOAD;
    }
};

} // namespace

LanStreamer::LanStreamer() {
    EnsureSocketsInitialized();
    pin = GenerateRandomPin();
    device_id = GenerateDeviceId();
    device_name = DefaultDeviceName();
}

LanStreamer::~LanStreamer() {
    Stop();
}

bool LanStreamer::Start() {
    std::scoped_lock lk{lifecycle_mutex};
    if (enabled.load(std::memory_order_acquire)) {
        return true;
    }

    EnsureSocketsInitialized();

    const RawSock srv = ::socket(AF_INET, SOCK_STREAM, 0);
    if (srv == kInvalidRawSock) {
        LOG_ERROR(Core, "harbor-stream: failed to create TCP socket");
        return false;
    }

    int reuse = 1;
    ::setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse),
                 sizeof(reuse));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(tcp_port.load(std::memory_order_relaxed));

    if (::bind(srv, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        LOG_ERROR(Core, "harbor-stream: failed to bind TCP port {}",
                  tcp_port.load(std::memory_order_relaxed));
        CloseRawSocket(srv);
        return false;
    }

    sockaddr_in bound{};
    socklen_t bound_len = sizeof(bound);
    if (::getsockname(srv, reinterpret_cast<sockaddr*>(&bound), &bound_len) == 0) {
        bound_tcp_port.store(ntohs(bound.sin_port), std::memory_order_release);
    } else {
        bound_tcp_port.store(tcp_port.load(std::memory_order_relaxed), std::memory_order_release);
    }

    if (::listen(srv, 4) != 0) {
        LOG_ERROR(Core, "harbor-stream: failed to listen on TCP port {}",
                  bound_tcp_port.load(std::memory_order_relaxed));
        CloseRawSocket(srv);
        bound_tcp_port.store(0, std::memory_order_release);
        return false;
    }

    listen_fd.store(static_cast<SocketHandle>(srv), std::memory_order_release);
    stop_requested.store(false, std::memory_order_release);
    client_connected.store(false, std::memory_order_release);
    last_video_capture_us.store(0, std::memory_order_release);
    enabled.store(true, std::memory_order_release);

    tcp_thread = std::thread(&LanStreamer::TcpThreadLoop, this);
    video_thread = std::thread(&LanStreamer::VideoThreadLoop, this);
    audio_thread = std::thread(&LanStreamer::AudioThreadLoop, this);
    if (discovery_enabled.load(std::memory_order_acquire)) {
        discovery_thread = std::thread(&LanStreamer::DiscoveryThreadLoop, this);
    }

    LOG_INFO(Core, "harbor-stream: LAN streamer started on TCP port {} (discovery UDP {})",
             bound_tcp_port.load(std::memory_order_relaxed),
             discovery_port.load(std::memory_order_relaxed));
    return true;
}

void LanStreamer::Stop() {
    std::scoped_lock lk{lifecycle_mutex};
    if (!enabled.exchange(false, std::memory_order_acq_rel)) {
        return;
    }

    stop_requested.store(true, std::memory_order_release);
    client_connected.store(false, std::memory_order_release);

    {
        std::scoped_lock clk{client_mutex};
        CloseActiveClientLocked();
    }

    if (const SocketHandle srv = listen_fd.exchange(InvalidSocket, std::memory_order_acq_rel);
        srv != InvalidSocket) {
        ShutdownRawSocket(static_cast<RawSock>(srv));
        CloseRawSocket(static_cast<RawSock>(srv));
    }

    if (const SocketHandle usock = udp_fd.exchange(InvalidSocket, std::memory_order_acq_rel);
        usock != InvalidSocket) {
        ShutdownRawSocket(static_cast<RawSock>(usock));
        CloseRawSocket(static_cast<RawSock>(usock));
    }

    video_cv.notify_all();
    audio_cv.notify_all();

    if (discovery_thread.joinable()) {
        discovery_thread.join();
    }
    if (tcp_thread.joinable()) {
        tcp_thread.join();
    }
    if (video_thread.joinable()) {
        video_thread.join();
    }
    if (audio_thread.joinable()) {
        audio_thread.join();
    }

    {
        std::vector<HandshakeWorker> pending;
        {
            std::scoped_lock hlk{handshake_mutex};
            pending.swap(handshake_threads);
        }
        for (auto& w : pending) {
            if (w.thread.joinable()) {
                w.thread.join();
            }
        }
    }

    {
        std::scoped_lock vlk{video_mutex};
        pending_video.valid = false;
        pending_video.bgra.clear();
    }
    {
        std::scoped_lock alk{audio_mutex};
        audio_queue.clear();
    }

    bound_tcp_port.store(0, std::memory_order_release);
    bound_discovery_port.store(0, std::memory_order_release);
    LOG_INFO(Core, "harbor-stream: LAN streamer stopped");
}

bool LanStreamer::SetEnabled(bool enable) {
    if (enable) {
        return Start();
    }
    Stop();
    return true;
}

bool LanStreamer::IsEnabled() const noexcept {
    return enabled.load(std::memory_order_acquire);
}

void LanStreamer::DisconnectClient() {
    std::scoped_lock clk{client_mutex};
    CloseActiveClientLocked();
}

StreamStatus LanStreamer::Status() const noexcept {
    if (!enabled.load(std::memory_order_acquire)) {
        return StreamStatus::Off;
    }
    if (client_connected.load(std::memory_order_acquire)) {
        return StreamStatus::Streaming;
    }
    return StreamStatus::Ready;
}

bool LanStreamer::HasClient() const noexcept {
    return client_connected.load(std::memory_order_acquire);
}

std::string LanStreamer::ConnectedPeerAddress() const {
    std::scoped_lock lk{meta_mutex};
    return connected_peer_addr;
}

std::string LanStreamer::Pin() const {
    std::scoped_lock lk{meta_mutex};
    return pin;
}

void LanStreamer::SetPin(std::string new_pin) {
    if (new_pin.empty()) {
        new_pin = GenerateRandomPin();
    }
    std::scoped_lock lk{meta_mutex};
    pin = std::move(new_pin);
}

std::string LanStreamer::RegeneratePin() {
    std::string next = GenerateRandomPin();
    {
        std::scoped_lock lk{meta_mutex};
        pin = next;
    }
    return next;
}

std::string LanStreamer::DeviceId() const {
    std::scoped_lock lk{meta_mutex};
    return device_id;
}

void LanStreamer::SetDeviceId(std::string id) {
    std::scoped_lock lk{meta_mutex};
    device_id = std::move(id);
}

std::string LanStreamer::DeviceName() const {
    std::scoped_lock lk{meta_mutex};
    return device_name;
}

void LanStreamer::SetDeviceName(std::string name) {
    std::scoped_lock lk{meta_mutex};
    device_name = std::move(name);
}

std::string LanStreamer::TitleName() const {
    std::scoped_lock lk{meta_mutex};
    return title_name;
}

void LanStreamer::SetTitleName(std::string title) {
    std::scoped_lock lk{meta_mutex};
    title_name = std::move(title);
}

u16 LanStreamer::TcpPort() const noexcept {
    return tcp_port.load(std::memory_order_relaxed);
}

void LanStreamer::SetTcpPort(u16 port) {
    tcp_port.store(port, std::memory_order_relaxed);
}

u16 LanStreamer::BoundTcpPort() const noexcept {
    return bound_tcp_port.load(std::memory_order_acquire);
}

u16 LanStreamer::DiscoveryPort() const noexcept {
    return discovery_port.load(std::memory_order_relaxed);
}

void LanStreamer::SetDiscoveryPort(u16 port) {
    discovery_port.store(port, std::memory_order_relaxed);
}

u16 LanStreamer::BoundDiscoveryPort() const noexcept {
    return bound_discovery_port.load(std::memory_order_acquire);
}

void LanStreamer::SetDiscoveryEnabled(bool enable) {
    discovery_enabled.store(enable, std::memory_order_relaxed);
}

std::vector<std::string> LanStreamer::LocalAddresses() const {
    return EnumerateLocalIPv4Addresses();
}

bool LanStreamer::ShouldCaptureVideo() const noexcept {
    if (!client_connected.load(std::memory_order_acquire)) {
        return false;
    }
    const u64 now_us = MonotonicTimeUs();
    const u64 last_us = last_video_capture_us.load(std::memory_order_relaxed);
    return (last_us == 0) || (now_us >= last_us && (now_us - last_us) >= VIDEO_FRAME_INTERVAL_US);
}

bool LanStreamer::ShouldCaptureAudio() const noexcept {
    return client_connected.load(std::memory_order_acquire);
}

void LanStreamer::SubmitVideoFrameBGRA(std::span<const u8> bgra, u32 width, u32 height,
                                       bool invert_y) {
    if (!client_connected.load(std::memory_order_acquire)) {
        return;
    }
    const std::size_t expected = static_cast<std::size_t>(width) * height * 4;
    if (width == 0 || height == 0 || bgra.size() < expected) {
        return;
    }

    const u64 now_us = MonotonicTimeUs();
    u64 prev_us = last_video_capture_us.load(std::memory_order_relaxed);
    while (true) {
        if (prev_us != 0 && now_us >= prev_us && (now_us - prev_us) < VIDEO_FRAME_INTERVAL_US) {
            return; // Strictly paced at <= 30 fps
        }
        if (last_video_capture_us.compare_exchange_weak(prev_us, now_us,
                                                        std::memory_order_acq_rel,
                                                        std::memory_order_relaxed)) {
            break;
        }
    }

    {
        std::scoped_lock lk{video_mutex};
        pending_video.bgra.assign(bgra.data(), bgra.data() + expected);
        pending_video.width = width;
        pending_video.height = height;
        pending_video.invert_y = invert_y;
        pending_video.timestamp_us = now_us;
        pending_video.valid = true;
    }
    video_cv.notify_one();
}

void LanStreamer::SubmitAudioSamples(std::span<const s16> samples, u32 sample_rate, u32 channels) {
    if (!client_connected.load(std::memory_order_acquire) || samples.empty() || channels == 0 ||
        sample_rate == 0) {
        return;
    }

    const std::size_t in_frames = samples.size() / channels;
    if (in_frames == 0) {
        return;
    }

    // Fast path: already 48 kHz 2-channel interleaved S16LE.
    if (sample_rate == OPST_AUDIO_RATE && channels == OPST_AUDIO_CHANNELS) {
        const std::size_t count = in_frames * OPST_AUDIO_CHANNELS;
        {
            std::scoped_lock lk{audio_mutex};
            if (audio_queue.size() + count > MAX_AUDIO_QUEUE_SAMPLES) {
                const std::size_t drop =
                    std::min(audio_queue.size(),
                             (audio_queue.size() + count) - MAX_AUDIO_QUEUE_SAMPLES);
                audio_queue.erase(audio_queue.begin(),
                                  audio_queue.begin() + static_cast<std::ptrdiff_t>(drop));
            }
            audio_queue.insert(audio_queue.end(), samples.begin(),
                               samples.begin() + static_cast<std::ptrdiff_t>(count));
        }
        audio_cv.notify_one();
        return;
    }

    // Convert channel layout to stereo first.
    std::vector<s16> stereo(in_frames * 2);
    if (channels == 1) {
        for (std::size_t i = 0; i < in_frames; ++i) {
            stereo[i * 2] = samples[i];
            stereo[i * 2 + 1] = samples[i];
        }
    } else if (channels == 6) {
        // 5.1 surround (FL, FR, FC, LFE, RL, RR) -> stereo ITU downmix
        constexpr float kCenterRear = 0.70710678f;
        for (std::size_t i = 0; i < in_frames; ++i) {
            const float fl = static_cast<float>(samples[i * 6 + 0]);
            const float fr = static_cast<float>(samples[i * 6 + 1]);
            const float fc = static_cast<float>(samples[i * 6 + 2]);
            const float rl = static_cast<float>(samples[i * 6 + 4]);
            const float rr = static_cast<float>(samples[i * 6 + 5]);
            stereo[i * 2 + 0] = ClampS16(fl + kCenterRear * fc + kCenterRear * rl);
            stereo[i * 2 + 1] = ClampS16(fr + kCenterRear * fc + kCenterRear * rr);
        }
    } else {
        for (std::size_t i = 0; i < in_frames; ++i) {
            stereo[i * 2 + 0] = samples[i * channels + 0];
            stereo[i * 2 + 1] = samples[i * channels + 1];
        }
    }

    std::vector<s16> resampled;
    const std::vector<s16>* final_pcm = &stereo;
    if (sample_rate != OPST_AUDIO_RATE) {
        const double ratio =
            static_cast<double>(OPST_AUDIO_RATE) / static_cast<double>(sample_rate);
        const std::size_t out_frames = std::max<std::size_t>(
            1, static_cast<std::size_t>(std::llround(static_cast<double>(in_frames) * ratio)));
        resampled.resize(out_frames * 2);
        for (std::size_t i = 0; i < out_frames; ++i) {
            const double src_pos = static_cast<double>(i) / ratio;
            const std::size_t idx0 = std::min(static_cast<std::size_t>(src_pos), in_frames - 1);
            const std::size_t idx1 = std::min(idx0 + 1, in_frames - 1);
            const float frac = static_cast<float>(src_pos - static_cast<double>(idx0));
            const float l = static_cast<float>(stereo[idx0 * 2]) * (1.0f - frac) +
                            static_cast<float>(stereo[idx1 * 2]) * frac;
            const float r = static_cast<float>(stereo[idx0 * 2 + 1]) * (1.0f - frac) +
                            static_cast<float>(stereo[idx1 * 2 + 1]) * frac;
            resampled[i * 2] = ClampS16(l);
            resampled[i * 2 + 1] = ClampS16(r);
        }
        final_pcm = &resampled;
    }

    {
        std::scoped_lock lk{audio_mutex};
        if (audio_queue.size() + final_pcm->size() > MAX_AUDIO_QUEUE_SAMPLES) {
            const std::size_t drop =
                std::min(audio_queue.size(),
                         (audio_queue.size() + final_pcm->size()) - MAX_AUDIO_QUEUE_SAMPLES);
            audio_queue.erase(audio_queue.begin(),
                              audio_queue.begin() + static_cast<std::ptrdiff_t>(drop));
        }
        audio_queue.insert(audio_queue.end(), final_pcm->begin(), final_pcm->end());
    }
    audio_cv.notify_one();
}

void LanStreamer::CloseActiveClientLocked() {
    client_connected.store(false, std::memory_order_release);
    if (active_client_fd != InvalidSocket) {
        const RawSock fd = static_cast<RawSock>(active_client_fd);
        active_client_fd = InvalidSocket;
        ShutdownRawSocket(fd);
        CloseRawSocket(fd);
    }
    {
        std::scoped_lock mlk{meta_mutex};
        connected_peer_addr.clear();
    }
    {
        std::scoped_lock alk{audio_mutex};
        audio_queue.clear();
    }
}

bool LanStreamer::SendPacket(SocketHandle fd_handle, OpstKind kind, u8 flags,
                             std::span<const u8> payload, u64 timestamp_us) {
    if (fd_handle == InvalidSocket || payload.size() > OPST_MAX_PAYLOAD) {
        return false;
    }
    OpstHeader hdr{};
    hdr.magic = OPST_MAGIC;
    hdr.kind = kind;
    hdr.flags = flags;
    hdr.reserved = 0;
    hdr.payload_len = static_cast<u32>(payload.size());
    hdr.timestamp_us = timestamp_us;

    std::array<u8, OPST_HEADER_SIZE> header_bytes{};
    EncodeHeader(hdr, header_bytes);

    const RawSock fd = static_cast<RawSock>(fd_handle);
    if (!SendAll(fd, header_bytes.data(), header_bytes.size())) {
        return false;
    }
    if (!payload.empty() && !SendAll(fd, payload.data(), payload.size())) {
        return false;
    }
    return true;
}

bool LanStreamer::SendToActiveClient(OpstKind kind, u8 flags, std::span<const u8> payload,
                                     u64 timestamp_us) {
    std::scoped_lock slk{send_mutex};
    SocketHandle fd = InvalidSocket;
    {
        std::scoped_lock clk{client_mutex};
        fd = active_client_fd;
    }
    if (fd == InvalidSocket) {
        return false;
    }
    if (!SendPacket(fd, kind, flags, payload, timestamp_us)) {
        std::scoped_lock clk{client_mutex};
        if (active_client_fd == fd) {
            LOG_INFO(Core, "harbor-stream: client disconnected during send");
            CloseActiveClientLocked();
        }
        return false;
    }
    last_client_send_us.store(MonotonicTimeUs(), std::memory_order_release);
    return true;
}

void LanStreamer::DiscoveryThreadLoop() {
    const RawSock sock = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (sock == kInvalidRawSock) {
        LOG_WARNING(Core, "harbor-stream: failed to create UDP discovery socket");
        return;
    }

    int reuse = 1;
    ::setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse),
                 sizeof(reuse));
#if !defined(_WIN32) && defined(SO_REUSEPORT)
    ::setsockopt(sock, SOL_SOCKET, SO_REUSEPORT, reinterpret_cast<const char*>(&reuse),
                 sizeof(reuse));
#endif
    int broadcast = 1;
    ::setsockopt(sock, SOL_SOCKET, SO_BROADCAST, reinterpret_cast<const char*>(&broadcast),
                 sizeof(broadcast));

    sockaddr_in bind_addr{};
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    bind_addr.sin_port = htons(discovery_port.load(std::memory_order_relaxed));

    if (::bind(sock, reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr)) != 0) {
        LOG_WARNING(Core,
                    "harbor-stream: UDP discovery port {} unavailable; falling back to ephemeral "
                    "broadcast socket",
                    discovery_port.load(std::memory_order_relaxed));
        bind_addr.sin_port = 0;
        ::bind(sock, reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr));
    }

    sockaddr_in actual{};
    socklen_t actual_len = sizeof(actual);
    if (::getsockname(sock, reinterpret_cast<sockaddr*>(&actual), &actual_len) == 0) {
        bound_discovery_port.store(ntohs(actual.sin_port), std::memory_order_release);
    }

    udp_fd.store(static_cast<SocketHandle>(sock), std::memory_order_release);

    auto make_beacon = [this]() -> std::string {
        OpstDiscoveryInfo info{};
        {
            std::scoped_lock lk{meta_mutex};
            info.device_id = device_id;
            info.device_name = device_name;
            info.title_name = title_name;
        }
        info.tcp_port = bound_tcp_port.load(std::memory_order_acquire);
        info.busy = client_connected.load(std::memory_order_acquire);
        return BuildDiscoveryBeaconJson(info);
    };

    sockaddr_in bcast_addr{};
    bcast_addr.sin_family = AF_INET;
    bcast_addr.sin_addr.s_addr = htonl(INADDR_BROADCAST);
    const u16 bcast_port = discovery_port.load(std::memory_order_relaxed) != 0
                               ? discovery_port.load(std::memory_order_relaxed)
                               : bound_discovery_port.load(std::memory_order_acquire);
    bcast_addr.sin_port = htons(bcast_port);

    u64 next_beacon_us = 0;

    while (!stop_requested.load(std::memory_order_acquire)) {
        const u64 now_us = MonotonicTimeUs();
        if (now_us >= next_beacon_us) {
            const std::string beacon = make_beacon();
            ::sendto(sock, beacon.data(), static_cast<int>(beacon.size()), 0,
                     reinterpret_cast<const sockaddr*>(&bcast_addr), sizeof(bcast_addr));
            next_beacon_us = now_us + 2'000'000ULL;
        }

#ifdef _WIN32
        WSAPOLLFD pfd{};
        pfd.fd = sock;
        pfd.events = POLLRDNORM;
#else
        struct pollfd pfd {};
        pfd.fd = sock;
        pfd.events = POLLIN;
#endif
        const int pr = PollSockets(&pfd, 1, 200);
        if (pr <= 0) {
            continue;
        }

        char buf[512]{};
        sockaddr_in from{};
        socklen_t from_len = sizeof(from);
        const auto n = ::recvfrom(sock, buf, sizeof(buf), 0, reinterpret_cast<sockaddr*>(&from),
                                  &from_len);
        if (n > 0 && static_cast<std::size_t>(n) >= OPST_DISCOVER_PREFIX.size() &&
            std::memcmp(buf, OPST_DISCOVER_PREFIX.data(), OPST_DISCOVER_PREFIX.size()) == 0) {
            const std::string beacon = make_beacon();
            ::sendto(sock, beacon.data(), static_cast<int>(beacon.size()), 0,
                     reinterpret_cast<const sockaddr*>(&from), from_len);
        }
    }

    if (const SocketHandle usock = udp_fd.exchange(InvalidSocket, std::memory_order_acq_rel);
        usock != InvalidSocket) {
        CloseRawSocket(static_cast<RawSock>(usock));
    }
}

void LanStreamer::ReapHandshakeThreads() {
    std::vector<HandshakeWorker> finished;
    {
        std::scoped_lock lk{handshake_mutex};
        for (auto it = handshake_threads.begin(); it != handshake_threads.end();) {
            if (it->done && it->done->load(std::memory_order_acquire)) {
                finished.push_back(std::move(*it));
                it = handshake_threads.erase(it);
            } else {
                ++it;
            }
        }
    }
    for (auto& w : finished) {
        if (w.thread.joinable()) {
            w.thread.join();
        }
    }
}

void LanStreamer::HandleIncomingClient(SocketHandle fd_handle, std::string peer_addr,
                                       std::shared_ptr<std::atomic<bool>> done) {
    struct DoneGuard {
        std::shared_ptr<std::atomic<bool>> flag;
        ~DoneGuard() {
            if (flag) {
                flag->store(true, std::memory_order_release);
            }
        }
    } done_guard{std::move(done)};

    const RawSock fd = static_cast<RawSock>(fd_handle);

    int nodelay = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay),
                 sizeof(nodelay));
    SetSocketTimeoutMs(fd, SO_SNDTIMEO, 2000);

    // 1. Send CHALLENGE (16 random bytes)
    std::array<u8, OPST_CHALLENGE_SIZE> nonce{};
    GenerateRandomBytes(nonce);
    if (!SendPacket(fd_handle, OpstKind::Challenge, 0, nonce, MonotonicTimeUs())) {
        CloseRawSocket(fd);
        return;
    }

    // 2. Receive AUTH (20-byte header + 32-byte HMAC-SHA256)
    std::array<u8, OPST_HEADER_SIZE> hdr_buf{};
    if (!RecvExact(fd, hdr_buf.data(), hdr_buf.size(), 5000, stop_requested)) {
        CloseRawSocket(fd);
        return;
    }
    OpstHeader hdr{};
    if (!DecodeHeader(hdr_buf, hdr) || hdr.kind != OpstKind::Auth ||
        hdr.payload_len != OPST_HMAC_SIZE) {
        const std::string_view err = "invalid_pin";
        SendPacket(fd_handle, OpstKind::Error, 0,
                   std::span<const u8>{reinterpret_cast<const u8*>(err.data()), err.size()},
                   MonotonicTimeUs());
        CloseRawSocket(fd);
        return;
    }

    std::array<u8, OPST_HMAC_SIZE> client_hmac{};
    if (!RecvExact(fd, client_hmac.data(), client_hmac.size(), 5000, stop_requested)) {
        CloseRawSocket(fd);
        return;
    }

    std::string current_pin;
    std::string current_device_name;
    {
        std::scoped_lock lk{meta_mutex};
        current_pin = pin;
        current_device_name = device_name;
    }

    const auto expected_hmac = HmacSha256(
        std::span<const u8>{reinterpret_cast<const u8*>(current_pin.data()), current_pin.size()},
        nonce);

    // 3. Verify constant-time equality
    if (!ConstantTimeEqual(client_hmac, expected_hmac)) {
        LOG_WARNING(Core, "harbor-stream: rejected client {} (invalid_pin)", peer_addr);
        const std::string_view err = "invalid_pin";
        SendPacket(fd_handle, OpstKind::Error, 0,
                   std::span<const u8>{reinterpret_cast<const u8*>(err.data()), err.size()},
                   MonotonicTimeUs());
        CloseRawSocket(fd);
        return;
    }

    // 4. Check single active client exclusivity and register
    {
        std::scoped_lock slk{send_mutex};
        std::scoped_lock clk{client_mutex};
        if (stop_requested.load(std::memory_order_acquire)) {
            CloseRawSocket(fd);
            return;
        }
        if (active_client_fd != InvalidSocket) {
            LOG_INFO(Core, "harbor-stream: rejected client {} (busy)", peer_addr);
            const std::string_view err = "busy";
            SendPacket(fd_handle, OpstKind::Error, 0,
                       std::span<const u8>{reinterpret_cast<const u8*>(err.data()), err.size()},
                       MonotonicTimeUs());
            CloseRawSocket(fd);
            return;
        }

        const std::string welcome = BuildWelcomeJson(current_device_name);
        if (!SendPacket(
                fd_handle, OpstKind::Welcome, 0,
                std::span<const u8>{reinterpret_cast<const u8*>(welcome.data()), welcome.size()},
                MonotonicTimeUs())) {
            CloseRawSocket(fd);
            return;
        }

        active_client_fd = fd_handle;
        {
            std::scoped_lock mlk{meta_mutex};
            connected_peer_addr = peer_addr;
        }
        {
            std::scoped_lock alk{audio_mutex};
            audio_queue.clear();
        }
        force_keyframe.store(true, std::memory_order_release);
        last_video_capture_us.store(0, std::memory_order_release);
        last_client_send_us.store(MonotonicTimeUs(), std::memory_order_release);
        client_connected.store(true, std::memory_order_release);
    }

    LOG_INFO(Core, "harbor-stream: client {} authenticated, streaming 720p30", peer_addr);
}

void LanStreamer::TcpThreadLoop() {
    while (!stop_requested.load(std::memory_order_acquire)) {
        const SocketHandle srv_handle = listen_fd.load(std::memory_order_acquire);
        if (srv_handle == InvalidSocket) {
            break;
        }
        const RawSock srv = static_cast<RawSock>(srv_handle);

        SocketHandle client_fd = InvalidSocket;
        {
            std::scoped_lock clk{client_mutex};
            client_fd = active_client_fd;
        }

#ifdef _WIN32
        WSAPOLLFD pfds[2]{};
        pfds[0].fd = srv;
        pfds[0].events = POLLRDNORM;
        ULONG nfds = 1;
        if (client_fd != InvalidSocket) {
            pfds[1].fd = static_cast<RawSock>(client_fd);
            pfds[1].events = POLLRDNORM;
            nfds = 2;
        }
#else
        struct pollfd pfds[2] {};
        pfds[0].fd = srv;
        pfds[0].events = POLLIN;
        nfds_t nfds = 1;
        if (client_fd != InvalidSocket) {
            pfds[1].fd = static_cast<RawSock>(client_fd);
            pfds[1].events = POLLIN;
            nfds = 2;
        }
#endif

        const int pr = PollSockets(pfds, nfds, 100);

        if (pr > 0 && (pfds[0].revents & (POLLIN | POLLRDNORM)) != 0) {
            sockaddr_in peer{};
            socklen_t peer_len = sizeof(peer);
            const RawSock accepted =
                ::accept(srv, reinterpret_cast<sockaddr*>(&peer), &peer_len);
            if (accepted != kInvalidRawSock) {
                char ip[INET_ADDRSTRLEN]{};
                ::inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof(ip));
                std::string peer_addr{ip};
                ReapHandshakeThreads();
                auto done = std::make_shared<std::atomic<bool>>(false);
                std::scoped_lock hlk{handshake_mutex};
                handshake_threads.push_back(HandshakeWorker{
                    std::thread(&LanStreamer::HandleIncomingClient, this,
                                static_cast<SocketHandle>(accepted), std::move(peer_addr), done),
                    done,
                });
            }
        }

        if (pr > 0 && nfds == 2 && pfds[1].revents != 0) {
            if ((pfds[1].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                std::scoped_lock clk{client_mutex};
                if (active_client_fd == client_fd) {
                    LOG_INFO(Core, "harbor-stream: client disconnected");
                    CloseActiveClientLocked();
                }
            } else if ((pfds[1].revents & (POLLIN | POLLRDNORM)) != 0) {
                std::array<u8, OPST_HEADER_SIZE> hdr_buf{};
                if (!RecvExact(static_cast<RawSock>(client_fd), hdr_buf.data(), hdr_buf.size(),
                               1000, stop_requested)) {
                    std::scoped_lock clk{client_mutex};
                    if (active_client_fd == client_fd) {
                        LOG_INFO(Core, "harbor-stream: client closed connection");
                        CloseActiveClientLocked();
                    }
                } else {
                    OpstHeader hdr{};
                    if (!DecodeHeader(hdr_buf, hdr)) {
                        std::scoped_lock clk{client_mutex};
                        if (active_client_fd == client_fd) {
                            LOG_WARNING(Core, "harbor-stream: invalid client packet, disconnecting");
                            CloseActiveClientLocked();
                        }
                    } else {
                        if (hdr.payload_len > 0) {
                            std::vector<u8> discard(hdr.payload_len);
                            if (!RecvExact(static_cast<RawSock>(client_fd), discard.data(),
                                           discard.size(), 1000, stop_requested)) {
                                std::scoped_lock clk{client_mutex};
                                if (active_client_fd == client_fd) {
                                    CloseActiveClientLocked();
                                }
                                continue;
                            }
                        }
                        if (hdr.kind == OpstKind::RequestKeyframe) {
                            force_keyframe.store(true, std::memory_order_release);
                        }
                    }
                }
            }
        }

        // Send periodic KEEPALIVE every 5s when idle
        if (client_connected.load(std::memory_order_acquire)) {
            const u64 now_us = MonotonicTimeUs();
            const u64 last_us = last_client_send_us.load(std::memory_order_acquire);
            if (now_us >= last_us && (now_us - last_us) >= KEEPALIVE_INTERVAL_US) {
                SendToActiveClient(OpstKind::Keepalive, 0, {}, now_us);
            }
        }
    }
}

void LanStreamer::VideoThreadLoop() {
    H264Encoder encoder;
    std::vector<u8> encoded_pkt;
    VideoFrameSlot slot;

    while (!stop_requested.load(std::memory_order_acquire)) {
        {
            std::unique_lock lk{video_mutex};
            video_cv.wait(lk, [this] {
                return stop_requested.load(std::memory_order_acquire) || pending_video.valid;
            });
            if (stop_requested.load(std::memory_order_acquire)) {
                break;
            }
            slot = std::move(pending_video);
            pending_video.valid = false;
        }

        if (!client_connected.load(std::memory_order_acquire)) {
            continue;
        }

        const bool want_idr = force_keyframe.exchange(false, std::memory_order_acq_rel);
        u8 flags = 0;
        if (encoder.EncodeBGRA(slot.bgra, slot.width, slot.height, slot.invert_y, want_idr,
                               encoded_pkt, flags)) {
            SendToActiveClient(OpstKind::VideoH264, flags, encoded_pkt, slot.timestamp_us);
        }
    }
}

void LanStreamer::AudioThreadLoop() {
    std::array<u8, AUDIO_CHUNK_SAMPLES * sizeof(s16)> chunk_bytes{};

    while (!stop_requested.load(std::memory_order_acquire)) {
        {
            std::unique_lock lk{audio_mutex};
            audio_cv.wait(lk, [this] {
                return stop_requested.load(std::memory_order_acquire) ||
                       (client_connected.load(std::memory_order_acquire) &&
                        audio_queue.size() >= AUDIO_CHUNK_SAMPLES);
            });
            if (stop_requested.load(std::memory_order_acquire)) {
                break;
            }
            if (audio_queue.size() < AUDIO_CHUNK_SAMPLES) {
                continue;
            }
            for (std::size_t i = 0; i < AUDIO_CHUNK_SAMPLES; ++i) {
                const u16 u = static_cast<u16>(audio_queue.front());
                audio_queue.pop_front();
                chunk_bytes[i * 2 + 0] = static_cast<u8>(u & 0xFFu);
                chunk_bytes[i * 2 + 1] = static_cast<u8>((u >> 8) & 0xFFu);
            }
        }

        if (client_connected.load(std::memory_order_acquire)) {
            SendToActiveClient(OpstKind::AudioPcm, 0, chunk_bytes, MonotonicTimeUs());
        }
    }
}

} // namespace Core::Stream
