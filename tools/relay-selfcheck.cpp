// SPDX-License-Identifier: AGPL-3.0-only
// POSIX transport test for a local connectivity service. Grants arrive via stdin.
#include <arpa/inet.h>
#include <charconv>
#include <iostream>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include "core/hle/service/sockets/relay_proof.h"

int main() {
    using namespace Service::Sockets::RelayProof;
    std::string address, hex;
    int side{};
    if (!(std::cin >> address >> hex >> side) || hex.size() != 64 || (side != 0 && side != 1))
        return 1;
    Key key{};
    for (size_t i = 0; i < key.size(); ++i) {
        const auto start = hex.data() + 2 * i;
        const auto result = std::from_chars(start, start + 2, key[i], 16);
        if (result.ec != std::errc{} || result.ptr != start + 2)
            return 2;
    }
    sockaddr_in peer{};
    peer.sin_family = AF_INET;
    constexpr std::string_view local{"127.0.0.1:"};
    if (!address.starts_with(local))
        return 3;
    unsigned short port{};
    auto end = address.data() + address.size();
    auto result = std::from_chars(address.data() + local.size(), end, port);
    if (result.ec != std::errc{} || result.ptr != end || port == 0)
        return 3;
    peer.sin_port = htons(port);
    peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    timeval timeout{0, 100000};
    if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
        connect(fd, reinterpret_cast<sockaddr*>(&peer), sizeof(peer)))
        return 4;
    auto hello = Make(key);
    std::array<unsigned char, 128> packet{};
    if (!hello || send(fd, hello->data(), hello->size(), 0) != 37 ||
        recv(fd, packet.data(), packet.size(), 0) != 37)
        return 5;
    auto response = Make(key, std::span{packet}.first(37));
    if (!response || send(fd, response->data(), response->size(), 0) != 37)
        return 6;
    unsigned char mark = static_cast<unsigned char>('A' + side);
    for (int i = 0; i < 30; ++i) {
        if (send(fd, &mark, 1, 0) != 1)
            return 7;
        if (recv(fd, packet.data(), packet.size(), 0) == 1 && packet[0] == 'B' - side) {
            send(fd, &mark, 1, 0);
            close(fd);
            return 0;
        }
    }
    return 8;
}
