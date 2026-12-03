#include <arpa/inet.h>
#include <cstring>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cctype>
#include <fstream>
#include "ssh.h"

// ===== net =====
// plain POSIX sockets (works on Linux and macOS)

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

// ===== protocol =====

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

// ===== handshake =====
// see ssh.h for the message layout

static const std::string CLIENT_HELLO = "CHELLO2";
static const std::string SERVER_HELLO = "SHELLO2";
static const size_t NONCE_LEN = 32, POINT_LEN = 65, SIG_LEN = 64;

static Bytes slice(const Bytes& b, size_t start, size_t len) {
    return Bytes(b.begin() + start, b.begin() + start + len);
}

// a bad point from the other side is a handshake failure
static Point read_point(const Bytes& b) {
    try {
        return decode_point(b);
    } catch (EccError& e) {
        throw HandshakeError(e.what());
    }
}

static bool starts_with(const Bytes& b, const std::string& tag) {
    return b.size() >= tag.size() && to_string(slice(b, 0, tag.size())) == tag;
}

static Bytes encode_cs_public(const PublicKey& k) {
    return concat(concat(encode_point(k.C), encode_point(k.D)), encode_point(k.H));
}

static Bytes make_exchange_hash(const Point& sign_pub, const PublicKey& cs_pub,
                                const Bytes& client_hello, const Bytes& server_part) {
    Bytes keys = concat(encode_point(sign_pub), encode_cs_public(cs_pub));
    return sha256(concat(concat(keys, client_hello), server_part));
}

// mix both secrets: ECDH shared point and the Cramer-Shoup point M
static Bytes derive_master(const mpz_class& my_priv, const Point& their_pub,
                           const Point& M, const Bytes& exchange_hash) {
    Point shared = scalar_mult(my_priv, their_pub);  // ECDH: same point on both sides
    if (shared.infinity || M.infinity) throw HandshakeError("bad shared secret");
    Bytes secrets = concat(int_to_bytes(shared.x, 32), int_to_bytes(M.x, 32));
    return sha256(concat(secrets, exchange_hash));
}

// "Finished" check value, like TLS: proves both sides got the same master secret and
// saw the exact same handshake messages. keyed with a key made from the new master
// secret (TLS 1.3 does the same thing with its finished_key)
static Bytes finished_value(const Bytes& master, const std::string& who, const Bytes& exchange_hash) {
    Bytes finished_key = sha256(concat(master, to_bytes("finished")));
    return hmac_sha256(finished_key, concat(to_bytes(who + " finished"), exchange_hash));
}

static void check_finished(const Bytes& got, const Bytes& expected) {
    if (!constant_time_equal(got, expected))
        throw HandshakeError("Finished check failed (handshake was tampered with)");
}

Bytes client_handshake(int fd, const BankPublicKeys& bank) {
    EccKeyPair temp = ecc_generate_keypair();

    // random secret point M = s*G, encrypted so only the bank can read it
    Point M = scalar_mult(ecc_generate_keypair().priv, curve_G());
    Bytes cs_ciphertext = serialize(pkc_encrypt(M, bank.cs));

    Bytes hello = concat(concat(to_bytes(CLIENT_HELLO), random_bytes(NONCE_LEN)), encode_point(temp.pub));
    hello = concat(hello, cs_ciphertext);
    send_frame(fd, hello);

    Bytes reply = recv_frame(fd);
    size_t body_len = SERVER_HELLO.size() + NONCE_LEN + POINT_LEN;
    if (reply.size() != body_len + SIG_LEN || !starts_with(reply, SERVER_HELLO))
        throw HandshakeError("bad server hello");

    Bytes server_part = slice(reply, 0, body_len);
    Bytes signature = slice(reply, body_len, SIG_LEN);
    Bytes exchange_hash = make_exchange_hash(bank.sign, bank.cs, hello, server_part);

    // the signature covers OUR hello too (temp key + CS ciphertext), so an attacker
    // can't swap them or replay an old server reply
    if (!ecdsa_verify(bank.sign, exchange_hash, signature))
        throw HandshakeError("bank signature check failed (not the real bank?)");

    Point server_temp = read_point(slice(reply, SERVER_HELLO.size() + NONCE_LEN, POINT_LEN));
    Bytes master = derive_master(temp.priv, server_temp, M, exchange_hash);

    // Finished: we go first, then check the bank's
    send_frame(fd, finished_value(master, "client", exchange_hash));
    check_finished(recv_frame(fd), finished_value(master, "server", exchange_hash));
    return master;
}

Bytes server_handshake(int fd, const BankKeys& bank) {
    Bytes hello = recv_frame(fd);
    size_t fixed_len = CLIENT_HELLO.size() + NONCE_LEN + POINT_LEN;
    if (hello.size() <= fixed_len || !starts_with(hello, CLIENT_HELLO))
        throw HandshakeError("bad client hello");
    Point client_temp = read_point(slice(hello, CLIENT_HELLO.size() + NONCE_LEN, POINT_LEN));

    // decrypt the ATM's secret. Cramer-Shoup checks v first, so a tampered or made up
    // ciphertext gets rejected here (that's the IND-CCA part)
    Point M;
    try {
        M = pkc_decrypt(deserialize(slice(hello, fixed_len, hello.size() - fixed_len)), bank.cs.privateKey);
    } catch (std::exception& e) {
        throw HandshakeError(std::string("bad Cramer-Shoup ciphertext: ") + e.what());
    }

    EccKeyPair temp = ecc_generate_keypair();
    Bytes server_part = concat(concat(to_bytes(SERVER_HELLO), random_bytes(NONCE_LEN)), encode_point(temp.pub));
    Bytes exchange_hash = make_exchange_hash(bank.sign.pub, bank.cs.publicKey, hello, server_part);
    send_frame(fd, concat(server_part, ecdsa_sign(bank.sign.priv, exchange_hash)));

    Bytes master = derive_master(temp.priv, client_temp, M, exchange_hash);

    // Finished: check the ATM's, then send ours
    check_finished(recv_frame(fd), finished_value(master, "client", exchange_hash));
    send_frame(fd, finished_value(master, "server", exchange_hash));
    return master;
}

// Cramer-Shoup key files

static std::vector<std::string> read_lines(const std::string& path, size_t count) {
    std::ifstream f(path);
    if (!f) throw std::runtime_error("could not read " + path);
    std::vector<std::string> lines;
    std::string line;
    while (lines.size() < count && std::getline(f, line)) lines.push_back(line);
    if (lines.size() != count) throw std::runtime_error("bad key file " + path);
    return lines;
}

void save_cs_private_key(const std::string& path, const KeyPair& kp) {
    const PrivateKey& k = kp.privateKey;
    std::string out;
    for (const mpz_class* v : {&k.x1, &k.x2, &k.y1, &k.y2, &k.z}) out += to_hex(int_to_bytes(*v, 32)) + "\n";
    write_private_file(path, out);
}

KeyPair load_cs_private_key(const std::string& path) {
    std::vector<std::string> lines = read_lines(path, 5);
    KeyPair kp;
    PrivateKey& k = kp.privateKey;
    mpz_class* vals[] = {&k.x1, &k.x2, &k.y1, &k.y2, &k.z};
    for (int i = 0; i < 5; i++) {
        *vals[i] = bytes_to_int(from_hex(lines[i]));
        if (*vals[i] < 1 || *vals[i] >= curve_n()) throw std::runtime_error("bad private key in " + path);
    }
    // public key comes straight from the private key (same math as generate_keypair)
    kp.publicKey.C = point_add(scalar_mult(k.x1, G1()), scalar_mult(k.x2, G2()));
    kp.publicKey.D = point_add(scalar_mult(k.y1, G1()), scalar_mult(k.y2, G2()));
    kp.publicKey.H = scalar_mult(k.z, G1());
    return kp;
}

void save_cs_public_key(const std::string& path, const PublicKey& pub) {
    std::ofstream f(path);
    f << to_hex(encode_point(pub.C)) << "\n" << to_hex(encode_point(pub.D)) << "\n" << to_hex(encode_point(pub.H)) << "\n";
}

PublicKey load_cs_public_key(const std::string& path) {
    std::vector<std::string> lines = read_lines(path, 3);
    PublicKey pub;
    pub.C = decode_point(from_hex(lines[0]));
    pub.D = decode_point(from_hex(lines[1]));
    pub.H = decode_point(from_hex(lines[2]));
    if (pub.H.infinity) throw std::runtime_error("bad public key in " + path);
    return pub;
}

// ===== channel =====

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
