// net.cpp - plain POSIX sockets (works on Linux and macOS)
#include "net.h"
#include <arpa/inet.h>
#include <cstring>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0  // macOS doesn't have it, we ignore SIGPIPE in main() instead
#endif

static void send_all(int fd, const uint8_t* p, size_t n) {
    while (n > 0) {
        ssize_t k = ::send(fd, p, n, MSG_NOSIGNAL);
        if (k <= 0) throw NetError("send failed");
        p += k;
        n -= k;
    }
}

static void recv_all(int fd, uint8_t* p, size_t n) {
    while (n > 0) {
        ssize_t k = ::recv(fd, p, n, 0);
        if (k <= 0) throw NetError("connection closed");
        p += k;
        n -= k;
    }
}

void send_frame(int fd, const Bytes& data) {
    if (data.size() > MAX_FRAME) throw NetError("frame too big");
    uint32_t len = data.size();
    uint8_t hdr[4] = {(uint8_t)(len >> 24), (uint8_t)(len >> 16), (uint8_t)(len >> 8), (uint8_t)len};
    send_all(fd, hdr, 4);
    if (len) send_all(fd, data.data(), len);
}

Bytes recv_frame(int fd) {
    uint8_t hdr[4];
    recv_all(fd, hdr, 4);
    uint32_t len = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) | ((uint32_t)hdr[2] << 8) | hdr[3];
    if (len > MAX_FRAME) throw NetError("frame too big");
    Bytes data(len);
    if (len) recv_all(fd, data.data(), len);
    return data;
}

int connect_to(const std::string& host, int port) {
    addrinfo hints{}, *res = nullptr;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0)
        throw NetError("could not resolve " + host);

    int fd = -1;
    for (addrinfo* p = res; p; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) throw NetError("could not connect to " + host + ":" + std::to_string(port));
    return fd;
}

int listen_on(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) throw NetError("socket() failed");
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);
    if (bind(fd, (sockaddr*)&addr, sizeof(addr)) < 0) throw NetError("bind failed (port in use?)");
    if (listen(fd, 16) < 0) throw NetError("listen failed");
    return fd;
}
