#include <arpa/inet.h>
#include <cstring>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cctype>
#include "ssh.h"

// ----------------------------------------------------------------------------
// net: plain POSIX sockets (works on Linux and macOS)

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

// ----------------------------------------------------------------------------
// protocol

Bytes Message::encode() const {
    std::string out;
    for (auto& kv : fields) {
        // keys can't have '=' or newlines, values can't have newlines, or decode breaks
        if (kv.first.empty() || kv.first.find_first_of("=\n") != std::string::npos ||
            kv.second.find('\n') != std::string::npos)
            throw std::runtime_error("bad message field");
        out += kv.first + "=" + kv.second + "\n";
    }
    return to_bytes(out);
}

Message Message::decode(const Bytes& data) {
    Message m;
    std::string s = to_string(data);
    size_t pos = 0;
    while (pos < s.size()) {
        size_t end = s.find('\n', pos);
        if (end == std::string::npos) throw std::runtime_error("message missing newline");
        std::string line = s.substr(pos, end - pos);
        size_t eq = line.find('=');
        if (eq == std::string::npos || eq == 0) throw std::runtime_error("bad message line");
        std::string key = line.substr(0, eq);
        if (m.fields.count(key)) throw std::runtime_error("duplicate key");
        m.fields[key] = line.substr(eq + 1);
        pos = end + 1;
    }
    return m;
}

bool parse_int(const std::string& s, int64_t& out) {
    if (s.empty() || s.size() > 15) return false;  // 15 digits is way more than any balance
    out = 0;
    for (char c : s) {
        if (!isdigit((unsigned char)c)) return false;
        out = out * 10 + (c - '0');
    }
    return true;
}

bool parse_dollars(const std::string& text, int64_t& cents) {
    size_t dot = text.find('.');
    std::string whole = text.substr(0, dot);
    std::string frac = dot == std::string::npos ? "" : text.substr(dot + 1);
    if (frac.size() > 2) return false;  // no fractions of a cent
    while (frac.size() < 2) frac += '0';

    int64_t w, f;
    if (whole.empty()) whole = "0";
    if (!parse_int(whole, w) || !parse_int(frac, f)) return false;
    if (w > 1000000000) return false;  // sanity limit
    cents = w * 100 + f;
    return cents > 0;
}

std::string format_cents(int64_t cents) {
    std::string sign = cents < 0 ? "-" : "";
    if (cents < 0) cents = -cents;
    std::string c = std::to_string(cents % 100);
    if (c.size() < 2) c = "0" + c;
    return sign + "$" + std::to_string(cents / 100) + "." + c;
}

// ----------------------------------------------------------------------------
// handshake: STUB handshake, see ssh.h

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

// ----------------------------------------------------------------------------
// channel

static const size_t TAG_LEN = 32;

// key derivation: each key = SHA256(master || label).
// 4 different keys so the two directions never share a key, and the
// encryption key is never the same as the MAC key.
static Bytes derive(const Bytes& master, const std::string& label) {
    return sha256(concat(master, to_bytes(label)));
}

SecureChannel::SecureChannel(int fd, const Bytes& master, bool is_client) : fd_(fd) {
    std::string out_dir = is_client ? "client->server" : "server->client";
    std::string in_dir = is_client ? "server->client" : "client->server";
    send_cipher_ = make_cipher(derive(master, "enc " + out_dir));
    recv_cipher_ = make_cipher(derive(master, "enc " + in_dir));
    send_mac_key_ = derive(master, "mac " + out_dir);
    recv_mac_key_ = derive(master, "mac " + in_dir);
}

Bytes SecureChannel::seal(const Message& m) {
    Bytes ct = send_cipher_->encrypt(m.encode());
    Bytes tag = hmac_sha256(send_mac_key_, concat(u64_be(send_seq_), ct));
    send_seq_++;
    return concat(ct, tag);
}

void SecureChannel::send(const Message& m) { send_frame(fd_, seal(m)); }

Message SecureChannel::recv() {
    Bytes frame = recv_frame(fd_);
    if (frame.size() < TAG_LEN) throw ChannelError("record too short");

    Bytes ct(frame.begin(), frame.end() - TAG_LEN);
    Bytes tag(frame.end() - TAG_LEN, frame.end());
    Bytes expected = hmac_sha256(recv_mac_key_, concat(u64_be(recv_seq_), ct));
    if (!constant_time_equal(tag, expected))
        throw ChannelError("MAC check failed (tampered, replayed or out of order)");
    recv_seq_++;

    return Message::decode(recv_cipher_->decrypt(ct));
}
