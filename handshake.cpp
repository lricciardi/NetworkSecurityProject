// handshake.cpp - STUB handshake, see handshake.h
#include "handshake.h"
#include "net.h"
#include "rng.h"
#include "sha256.h"

static const std::string HELLO = "HELLO1";

static Bytes check_hello(const Bytes& msg) {
    if (msg.size() != HELLO.size() + 32 || to_string(Bytes(msg.begin(), msg.begin() + HELLO.size())) != HELLO)
        throw NetError("bad handshake message");
    return Bytes(msg.begin() + HELLO.size(), msg.end());
}

Bytes client_handshake(int fd) {
    Bytes client_nonce = random_bytes(32);
    send_frame(fd, concat(to_bytes(HELLO), client_nonce));
    Bytes server_nonce = check_hello(recv_frame(fd));
    return sha256(concat(client_nonce, server_nonce));
}

Bytes server_handshake(int fd) {
    Bytes client_nonce = check_hello(recv_frame(fd));
    Bytes server_nonce = random_bytes(32);
    send_frame(fd, concat(to_bytes(HELLO), server_nonce));
    return sha256(concat(client_nonce, server_nonce));
}
