// SPDX-License-Identifier: AGPL-3.0-only
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <map>
#include <mutex>
#include <thread>
#include <utility>
#include <boost/asio.hpp>
#include <nlohmann/json.hpp>
#include "common/httplib.h"
#include "core/hle/service/sockets/relay_proof.h"
#include "core/openpak/relay_lab.h"

namespace OpenPak::RelayLab {
namespace {
using namespace std::chrono_literals;
namespace proof = Service::Sockets::RelayProof;
using UDP = boost::asio::ip::udp;
using V4 = boost::asio::ip::address_v4;
using Clock = std::chrono::steady_clock;
using Error = boost::system::error_code;
struct Route {
    UDP::endpoint remote;
    proof::Key key{};
    bool bound{};
};
using Routes = std::map<std::string, Route>;
struct Shared {
    std::mutex mutex;
    Routes pending;
    Clock::time_point valid{};
    std::map<UDP::endpoint, unsigned short> ports;
    std::jthread poll, pump;
};
Shared state;

unsigned short Port(std::string_view text) {
    unsigned short port{};
    auto end = text.data() + text.size();
    auto r = std::from_chars(text.data(), end, port);
    return r.ec == std::errc{} && r.ptr == end ? port : 0;
}
std::string Credential(const std::string& token, const std::string& title) {
    const std::string scope = "openpak-relay-v1/" + title;
    proof::Key digest{};
    unsigned int len{};
    if (token.size() < 32 || token.size() > 16384 ||
        !HMAC(EVP_sha256(), token.data(), static_cast<int>(token.size()),
              reinterpret_cast<const unsigned char*>(scope.data()), scope.size(), digest.data(),
              &len) ||
        len != 32)
        return {};
    std::string result;
    for (auto b : digest) {
        constexpr char digits[] = "0123456789abcdef";
        result += digits[b >> 4];
        result += digits[b & 15];
    }
    return result;
}
Routes Parse(const std::string& body, const std::string& ip) {
    Routes out;
    auto rows = nlohmann::json::parse(body, nullptr, false);
    if (!rows.is_array() || rows.size() > 64)
        return {};
    for (const auto& row : rows) {
        const auto endpoint = row.at("endpoint").get<std::string>();
        if (!endpoint.starts_with(ip + ":"))
            return {};
        const auto port = Port(std::string_view(endpoint).substr(ip.size() + 1));
        if (port < 1024)
            return {};
        Route route{{boost::asio::ip::make_address_v4(ip), port}, {}, row.at("bound").get<bool>()};
        if (!route.bound) {
            const auto hex = row.at("key").get<std::string>();
            if (hex.size() != 64)
                return {};
            for (size_t i = 0; i < 32; ++i) {
                auto begin = hex.data() + 2 * i;
                auto r = std::from_chars(begin, begin + 2, route.key[i], 16);
                if (r.ec != std::errc{} || r.ptr != begin + 2)
                    return {};
            }
        }
        if (!out.emplace(row.at("id").get<std::string>(), route).second)
            return {};
    }
    return out;
}

// A connected UDP socket holds the verified tuple throughout the match.
// Each dedicated local port pins the first guest sender. Control frames
// terminate here, never in the guest's receive queue.
struct Path {
    UDP::socket wire, local;
    std::optional<UDP::endpoint> guest;
    Clock::time_point next{};
    Path(boost::asio::io_context& io, const Route& route)
        : wire(io, UDP::v4()), local(io, UDP::endpoint(V4::loopback(), 0)) {
        wire.connect(route.remote);
        local.non_blocking(true);
        wire.non_blocking(true);
    }
    void Step(const Route& route, std::array<unsigned char, 65536>& packet) {
        Error ec;
        if (!route.bound && Clock::now() >= next) {
            if (auto hello = proof::Make(route.key))
                wire.send(boost::asio::buffer(*hello), 0, ec);
            next = Clock::now() + 200ms;
        }
        for (int i = 0; i < 32; ++i) {
            auto n = wire.receive(boost::asio::buffer(packet), 0, ec);
            if (ec)
                break;
            if (n == 37 && std::equal(packet.begin(), packet.begin() + 4, "OPR1")) {
                if (!route.bound) {
                    if (auto answer = proof::Make(route.key, std::span(packet).first(n)))
                        wire.send(boost::asio::buffer(*answer), 0, ec);
                }
            } else if (route.bound && guest) {
                local.send_to(boost::asio::buffer(packet.data(), n), *guest, 0, ec);
            }
        }
        if (!route.bound)
            return;
        for (int i = 0; i < 32; ++i) {
            UDP::endpoint from;
            auto n = local.receive_from(boost::asio::buffer(packet), from, 0, ec);
            if (ec)
                break;
            if (from.address() != V4::loopback())
                continue;
            if (!guest)
                guest = from;
            if (*guest == from)
                wire.send(boost::asio::buffer(packet.data(), n), 0, ec);
        }
    }
};

void Pump(std::stop_token stop) {
    boost::asio::io_context io;
    std::map<std::string, Path> paths;
    std::array<unsigned char, 65536> packet{};
    while (!stop.stop_requested()) {
        Routes routes;
        {
            std::lock_guard lock(state.mutex);
            if (Clock::now() < state.valid)
                routes = state.pending;
        }
        std::erase_if(paths, [&](auto& p) { return !routes.contains(p.first); });
        std::map<UDP::endpoint, unsigned short> ports;
        for (const auto& [id, route] : routes) {
            try {
                if (!paths.contains(id) && route.bound)
                    continue;
                auto& path = paths.try_emplace(id, io, route).first->second;
                if (path.wire.remote_endpoint() != route.remote) {
                    paths.erase(id);
                    continue;
                }
                path.Step(route, packet);
                if (route.bound)
                    ports.emplace(route.remote, path.local.local_endpoint().port());
            } catch (const std::exception&) {
                paths.erase(id);
            }
        }
        {
            std::lock_guard lock(state.mutex);
            state.ports.swap(ports);
        }
        std::this_thread::sleep_for(routes.empty() ? 20ms : 1ms);
    }
}
} // namespace
void Start(std::function<std::string()> token) {
    const auto* port = std::getenv("HARBOR_RELAY_LAB_PORT");
    const auto* title = std::getenv("HARBOR_RELAY_LAB_TITLE");
    const auto* ip = std::getenv("HARBOR_RELAY_LAB_IP");
    if (!port || !title || !*title || !ip || Port(port) < 1024 || state.poll.joinable())
        return;
    Error ec;
    auto addr = boost::asio::ip::make_address_v4(ip, ec);
    if (ec || addr.is_multicast() || addr.is_unspecified() || addr == V4::broadcast())
        return;
    state.pump = std::jthread(Pump);
    state.poll = std::jthread([token = std::move(token), title = std::string(title),
                               ip = std::string(ip), port = Port(port)](std::stop_token stop) {
        httplib::Client client("127.0.0.1", port);
        client.set_connection_timeout(0, 300000);
        client.set_read_timeout(0, 500000);
        client.set_write_timeout(0, 500000);
        client.set_payload_max_length(32768);
        std::string last;
        while (!stop.stop_requested()) {
            try {
                auto auth = Credential(token(), title);
                if (auth != last) {
                    std::lock_guard lock(state.mutex);
                    state.pending.clear();
                    state.ports.clear();
                    last = auth;
                }
                if (!auth.empty()) {
                    auto r = client.Post("/v1/harbor/routes", {{"Authorization", "Bearer " + auth}},
                                         "", "application/octet-stream");
                    if (r) {
                        auto routes = r->status == 200 ? Parse(r->body, ip) : Routes{};
                        std::lock_guard lock(state.mutex);
                        state.pending = std::move(routes);
                        state.valid = Clock::now() + 2s;
                    }
                }
            } catch (const std::exception&) {
            }
            std::this_thread::sleep_for(250ms);
        }
    });
}
void Stop() {
    if (state.poll.joinable()) {
        state.poll.request_stop();
        state.poll.join();
    }
    if (state.pump.joinable()) {
        state.pump.request_stop();
        state.pump.join();
    }
    std::lock_guard lock(state.mutex);
    state.pending.clear();
    state.ports.clear();
}
std::optional<unsigned short> LocalPort(IP address, unsigned short port) {
    std::lock_guard lock(state.mutex);
    auto it = state.ports.find({V4(address), port});
    if (it == state.ports.end() || Clock::now() >= state.valid)
        return {};
    return it->second;
}
} // namespace OpenPak::RelayLab
