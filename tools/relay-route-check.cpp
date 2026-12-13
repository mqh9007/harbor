// SPDX-License-Identifier: AGPL-3.0-only
#include <cstdlib>
#include <iostream>
#include <thread>
#include <utility>
#include <boost/asio.hpp>
#include "core/openpak/relay_lab.h"
int main() {
    using namespace std::chrono_literals;
    using UDP = boost::asio::ip::udp;
    using V4 = boost::asio::ip::address_v4;
    std::string token;
    unsigned short relay{};
    char side{};
    const auto* ip = std::getenv("HARBOR_RELAY_LAB_IP");
    if (!ip || !(std::cin >> token >> relay >> side))
        return 2;
    boost::system::error_code parse_error;
    auto address = boost::asio::ip::make_address_v4(ip, parse_error);
    if (parse_error)
        return 2;
    OpenPak::RelayLab::Start([&] { return token; });
    boost::asio::io_context io;
    UDP::socket socket(io, UDP::endpoint(V4::loopback(), 0));
    socket.non_blocking(true);
    bool passed = false;
    for (int i = 0; i < 400; ++i) {
        std::this_thread::sleep_for(20ms);
        auto port = OpenPak::RelayLab::LocalPort(address.to_bytes(), relay);
        if (!port)
            continue;
        UDP::endpoint target(V4::loopback(), *port), from;
        boost::system::error_code ec;
        socket.send_to(boost::asio::buffer(&side, 1), target, 0, ec);
        char received{};
        if (socket.receive_from(boost::asio::buffer(&received, 1), from, 0, ec) == 1 && !ec &&
            from == target && received == (side == 'A' ? 'B' : 'A')) {
            passed = true;
            for (int j = 0; j < 5; ++j) {
                socket.send_to(boost::asio::buffer(&side, 1), target, 0, ec);
                std::this_thread::sleep_for(10ms);
            }
            break;
        }
    }
    OpenPak::RelayLab::Stop();
    return passed ? 0 : 1;
}
