// tests.cpp - quick tests for the banking/message part. run with: make test
#include "bank.h"
#include "channel.h"
#include "handshake.h"
#include "hmac.h"
#include "net.h"
#include "protocol.h"
#include "session.h"
#include "sha256.h"
#include <csignal>
#include <cstdio>
#include <iostream>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

static int passed = 0, failed = 0;
#define CHECK(cond, name)                                       \
    do {                                                        \
        if (cond) { passed++; std::cout << "  ok    " << name << "\n"; } \
        else { failed++; std::cout << "  FAIL  " << name << "\n"; }      \
    } while (0)

static void test_sha_hmac() {
    std::cout << "SHA-256 / HMAC:\n";
    CHECK(to_hex(sha256(to_bytes("abc"))) ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "sha256(\"abc\")");
    CHECK(to_hex(sha256(to_bytes(""))) ==
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "sha256(\"\")");
    // RFC 4231 test case 2
    CHECK(to_hex(hmac_sha256(to_bytes("Jefe"), to_bytes("what do ya want for nothing?"))) ==
              "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", "HMAC RFC 4231 case 2");
}

static void test_protocol() {
    std::cout << "Message format / amounts:\n";
    Message m;
    m.set("op", "DEPOSIT");
    m.set("amount", "1250");
    Message back = Message::decode(m.encode());
    CHECK(back.get("op") == "DEPOSIT" && back.get("amount") == "1250", "encode/decode round trip");

    bool threw = false;
    try { Message::decode(to_bytes("garbage")); } catch (...) { threw = true; }
    CHECK(threw, "decode rejects garbage");

    int64_t c;
    CHECK(parse_dollars("12.50", c) && c == 1250, "12.50 -> 1250 cents");
    CHECK(parse_dollars("20", c) && c == 2000, "20 -> 2000 cents");
    CHECK(!parse_dollars("1.234", c), "rejects 1.234");
    CHECK(!parse_dollars("-5", c), "rejects -5");
    CHECK(!parse_dollars("0", c), "rejects 0");
    CHECK(!parse_dollars("abc", c), "rejects abc");
    CHECK(format_cents(1250) == "$12.50" && format_cents(5) == "$0.05", "format_cents");
}

static void test_bank_logic(Bank& bank) {
    std::cout << "Bank operations (no network):\n";
    std::string acct;
    Message req, r;

    req = Message(); req.set("op", Op::BALANCE);
    CHECK(process_request(req, bank, acct).get("status") == STATUS_ERROR, "balance before login refused");

    req = Message(); req.set("op", Op::LOGIN); req.set("account", "1001"); req.set("pin", "9999");
    CHECK(process_request(req, bank, acct).get("status") == STATUS_ERROR, "wrong PIN refused");

    req.set("pin", "1234");
    CHECK(process_request(req, bank, acct).get("status") == STATUS_OK && acct == "1001", "right PIN works");

    req = Message(); req.set("op", Op::DEPOSIT); req.set("amount", "2500");
    r = process_request(req, bank, acct);
    CHECK(r.get("status") == STATUS_OK && r.get("balance") == "52500", "deposit $25 -> $525");

    req = Message(); req.set("op", Op::WITHDRAW); req.set("amount", "99999999");
    CHECK(process_request(req, bank, acct).get("status") == STATUS_ERROR, "huge withdraw refused");

    req = Message(); req.set("op", Op::WITHDRAW); req.set("amount", "-100");
    CHECK(process_request(req, bank, acct).get("status") == STATUS_ERROR, "negative withdraw refused");

    req = Message(); req.set("op", Op::WITHDRAW); req.set("amount", "10000");
    r = process_request(req, bank, acct);
    CHECK(r.get("status") == STATUS_OK && r.get("balance") == "42500", "withdraw $100 -> $425");

    // account 1002 has $50
    std::string acct2;
    req = Message(); req.set("op", Op::LOGIN); req.set("account", "1002"); req.set("pin", "4321");
    process_request(req, bank, acct2);
    req = Message(); req.set("op", Op::WITHDRAW); req.set("amount", "6000");
    r = process_request(req, bank, acct2);
    CHECK(r.get("status") == STATUS_ERROR && r.get("msg") == "insufficient funds", "overdraft refused");

    // lockout after 3 bad PINs
    std::string acct3;
    req = Message(); req.set("op", Op::LOGIN); req.set("account", "1002"); req.set("pin", "0000");
    for (int i = 0; i < 3; i++) process_request(req, bank, acct3);
    req.set("pin", "4321");
    r = process_request(req, bank, acct3);
    CHECK(r.get("status") == STATUS_ERROR && acct3.empty(), "locked after 3 wrong PINs");

    // data persisted to disk?
    Bank reloaded("test_accounts.txt");
    reloaded.load();
    int64_t bal;
    CHECK(reloaded.balance("1001", bal) && bal == 42500, "balance saved to file");
}

// starts the real server session on one end of a socketpair, returns the client end
static int start_session(Bank& bank, std::thread& t) {
    int sv[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    t = std::thread(handle_client, sv[1], std::ref(bank));
    return sv[0];
}

static void test_over_channel(Bank& bank) {
    std::cout << "Full session over the secure channel:\n";

    // normal session
    {
        std::thread t;
        int fd = start_session(bank, t);
        SecureChannel ch(fd, client_handshake(fd), true);
        Message req;
        req.set("op", Op::LOGIN); req.set("account", "1001"); req.set("pin", "1234");
        ch.send(req);
        CHECK(ch.recv().get("status") == STATUS_OK, "login over channel");
        req = Message(); req.set("op", Op::BALANCE);
        ch.send(req);
        CHECK(ch.recv().get("balance") == "42500", "balance over channel");
        req = Message(); req.set("op", Op::LOGOUT);
        ch.send(req);
        CHECK(ch.recv().get("status") == STATUS_OK, "logout over channel");
        t.join();
        close(fd);
    }

    // tampered record: flip one bit, server should hang up
    {
        std::thread t;
        int fd = start_session(bank, t);
        SecureChannel ch(fd, client_handshake(fd), true);
        Message req;
        req.set("op", Op::LOGIN); req.set("account", "1001"); req.set("pin", "1234");
        Bytes frame = ch.seal(req);
        frame[0] ^= 1;
        send_frame(fd, frame);
        bool closed = false;
        try { recv_frame(fd); } catch (NetError&) { closed = true; }
        CHECK(closed, "tampered record rejected, connection closed");
        t.join();
        close(fd);
    }

    // replayed record: send the same deposit twice, second one should be rejected
    {
        std::thread t;
        int fd = start_session(bank, t);
        SecureChannel ch(fd, client_handshake(fd), true);
        Message req;
        req.set("op", Op::LOGIN); req.set("account", "1001"); req.set("pin", "1234");
        ch.send(req); ch.recv();
        req = Message(); req.set("op", Op::DEPOSIT); req.set("amount", "100");
        Bytes frame = ch.seal(req);
        send_frame(fd, frame);
        ch.recv();
        send_frame(fd, frame);  // replay
        bool closed = false;
        try { recv_frame(fd); } catch (NetError&) { closed = true; }
        int64_t bal;
        bank.balance("1001", bal);
        CHECK(closed && bal == 42600, "replayed deposit rejected (only counted once)");
        t.join();
        close(fd);
    }
}

int main() {
    signal(SIGPIPE, SIG_IGN);
    std::remove("test_accounts.txt");
    std::remove("test_accounts.txt.log");

    Bank bank("test_accounts.txt");
    bank.create_account("1001", "1234", 50000);
    bank.create_account("1002", "4321", 5000);

    test_sha_hmac();
    test_protocol();
    test_bank_logic(bank);
    test_over_channel(bank);

    std::remove("test_accounts.txt");
    std::remove("test_accounts.txt.log");
    std::cout << "\n" << passed << " passed, " << failed << " failed\n";
    return failed ? 1 : 0;
}
