// net.h - socket helpers + length prefixed framing
//
// TCP is a byte stream, so we need to know where one message ends.
// Every frame on the wire is: [4 byte length, big endian][that many bytes]
#pragma once
#include "common.h"

struct NetError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

const uint32_t MAX_FRAME = 64 * 1024;  // refuse anything bigger so nobody can make us allocate 4GB

void send_frame(int fd, const Bytes& data);
Bytes recv_frame(int fd);

int connect_to(const std::string& host, int port);
int listen_on(int port);
