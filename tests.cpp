// tests.cpp - quick tests for the banking/message part. run with: make test
#include "utils.h"
#include "ssh.h"
#include "bank.h"
#include <csignal>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <sys/socket.h>
#include <thread>
#include <sys/stat.h>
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

// the bank's long term key for the tests (made in main)
static BankKeys bank_keys;      // what the bank has
static BankPublicKeys bank_pub;  // what the ATM has

// starts the real server session on one end of a socketpair, returns the client end.
// key = the key the server signs with (normally the real bank key)
static int start_session(Bank& bank, std::thread& t, const BankKeys& key = bank_keys) {
    int sv[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    t = std::thread(handle_client, sv[1], std::ref(bank), std::cref(key));
    return sv[0];
}

static void test_ecc() {
    std::cout << "ECC (P-256) / ECDSA:\n";
    const Point& G = curve_G();
    CHECK(on_curve(G), "G is on the curve");
    CHECK(scalar_mult(curve_n(), G).infinity, "n * G = point at infinity");

    // known value of 2G for P-256
    Point G2 = scalar_mult(2, G);
    CHECK(to_hex(int_to_bytes(G2.x, 32)) ==
              "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978", "2G matches known value");
    CHECK(on_curve(G2) && to_hex(encode_point(point_add(G, G))) == to_hex(encode_point(G2)),
          "G + G == 2G");

    // ECDH: Alice and Bob end up with the same point
    EccKeyPair a = ecc_generate_keypair(), b = ecc_generate_keypair();
    Point s1 = scalar_mult(a.priv, b.pub), s2 = scalar_mult(b.priv, a.pub);
    CHECK(s1.x == s2.x && s1.y == s2.y, "ECDH shared secret matches on both sides");

    // ECDSA
    Bytes msg = to_bytes("withdraw 20 dollars");
    Bytes sig = ecdsa_sign(a.priv, msg);
    CHECK(ecdsa_verify(a.pub, msg, sig), "valid signature verifies");
    Bytes sig2 = ecdsa_sign(a.priv, msg);
    CHECK(sig2 != sig && ecdsa_verify(a.pub, msg, sig2), "new nonce every signature (r differs)");
    CHECK(!ecdsa_verify(a.pub, to_bytes("withdraw 90 dollars"), sig), "changed message fails");
    Bytes bad = sig; bad[10] ^= 1;
    CHECK(!ecdsa_verify(a.pub, msg, bad), "changed signature fails");
    CHECK(!ecdsa_verify(b.pub, msg, sig), "wrong public key fails");

    // invalid curve attack protection: a point that isn't on the curve gets rejected
    Bytes enc = encode_point(a.pub);
    enc[64] ^= 1;
    bool threw = false;
    try { decode_point(enc); } catch (EccError&) { threw = true; }
    CHECK(threw, "point not on the curve is rejected");

    // key files round trip
    save_private_key("test_priv.key", a);
    save_public_key("test_pub.key", a.pub);
    EccKeyPair loaded = load_private_key("test_priv.key");
    Point loaded_pub = load_public_key("test_pub.key");
    CHECK(loaded.priv == a.priv && loaded.pub.x == a.pub.x && loaded_pub.y == a.pub.y, "key files save/load");
    std::remove("test_priv.key");
    std::remove("test_pub.key");
}

static void test_handshake(Bank& bank) {
    std::cout << "Handshake:\n";

    // fake bank: server signs with a different key than the one the ATM trusts
    {
        BankKeys fake = bank_keys;
        fake.sign = ecc_generate_keypair();
        std::thread t;
        int fd = start_session(bank, t, fake);
        bool rejected = false;
        try { client_handshake(fd, bank_pub); } catch (HandshakeError&) { rejected = true; }
        close(fd);
        t.join();
        CHECK(rejected, "ATM refuses a fake bank (bad signature)");
    }

    // client sends a public key that isn't on the curve, server should hang up
    {
        std::thread t;
        int fd = start_session(bank, t);
        Bytes bad_point = encode_point(curve_G());
        bad_point.back() ^= 1;
        Bytes cs = serialize(pkc_encrypt(curve_G(), bank_pub.cs));
        Bytes hello = concat(concat(concat(to_bytes("CHELLO2"), random_bytes(32)), bad_point), cs);
        send_frame(fd, hello);
        bool closed = false;
        try { recv_frame(fd); } catch (NetError&) { closed = true; }
        close(fd);
        t.join();
        CHECK(closed, "bank rejects an invalid client key");
    }

    // man in the middle relays the handshake but changes one bit of the ATM's Finished,
    // the bank should notice and hang up
    {
        int a[2], b[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, a);  // ATM <-> MITM
        socketpair(AF_UNIX, SOCK_STREAM, 0, b);  // MITM <-> bank
        bool bank_rejected = false;
        std::thread bank_side([&] {
            try { server_handshake(b[1], bank_keys); } catch (HandshakeError&) { bank_rejected = true; }
            close(b[1]);
        });
        std::thread mitm([&] {
            try {
                send_frame(b[0], recv_frame(a[1]));  // ATM hello -> bank
                send_frame(a[1], recv_frame(b[0]));  // bank hello -> ATM
                Bytes fin = recv_frame(a[1]);        // ATM Finished
                fin[0] ^= 1;
                send_frame(b[0], fin);
                recv_frame(b[0]);
            } catch (...) {}
            close(a[1]);
            close(b[0]);
        });
        bool atm_failed = false;
        try { client_handshake(a[0], bank_pub); } catch (std::exception&) { atm_failed = true; }
        close(a[0]);
        mitm.join();
        bank_side.join();
        CHECK(bank_rejected && atm_failed, "tampered Finished is caught, handshake fails");
    }

    // Cramer-Shoup part of the handshake

    // ATM has the wrong CS public key -> bank can't decrypt the secret, handshake fails
    {
        BankPublicKeys wrong = bank_pub;
        wrong.cs = generate_keypair().publicKey;
        std::thread t;
        int fd = start_session(bank, t);
        bool hs_failed = false;
        try { client_handshake(fd, wrong); } catch (std::exception&) { hs_failed = true; }
        close(fd);
        t.join();
        CHECK(hs_failed, "wrong Cramer-Shoup key, handshake fails");
    }

    // man in the middle changes one byte of the CS ciphertext in the ATM hello.
    // Cramer-Shoup's v check should reject it (IND-CCA), so the bank hangs up
    {
        int a[2], b[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, a);
        socketpair(AF_UNIX, SOCK_STREAM, 0, b);
        std::string bank_error;
        std::thread bank_side([&] {
            try { server_handshake(b[1], bank_keys); } catch (HandshakeError& e) { bank_error = e.what(); }
            close(b[1]);
        });
        std::thread mitm([&] {
            try {
                Bytes hello = recv_frame(a[1]);
                hello[hello.size() - 40] ^= 1;  // inside the last point (v) of the CS ciphertext
                send_frame(b[0], hello);
                send_frame(a[1], recv_frame(b[0]));
            } catch (...) {}
            close(a[1]);
            close(b[0]);
        });
        bool atm_failed = false;
        try { client_handshake(a[0], bank_pub); } catch (std::exception&) { atm_failed = true; }
        close(a[0]);
        mitm.join();
        bank_side.join();
        CHECK(atm_failed && !bank_error.empty(), "tampered Cramer-Shoup ciphertext is rejected");
    }

    // private key files should only be readable by the owner (600).
    // some drives (like the Windows drive in WSL, /mnt/c) don't store Linux permissions
    // at all, so first check if this one does. if not, skip instead of failing
    {
        std::ofstream("test_perm_probe") << "x\n";
        chmod("test_perm_probe", 0640);
        struct stat probe;
        stat("test_perm_probe", &probe);
        std::remove("test_perm_probe");
        if ((probe.st_mode & 0777) != 0640) {
            std::cout << "  skip  private key file permissions (this drive doesn't store Linux permissions)\n";
        } else {
            std::ofstream("test_perm.key") << "old\n";  // pretend an old file with normal 644 permissions is there
            chmod("test_perm.key", 0644);
            save_private_key("test_perm.key", bank_keys.sign);
            save_cs_private_key("test_perm_cs.key", bank_keys.cs);
            struct stat st1, st2;
            stat("test_perm.key", &st1);
            stat("test_perm_cs.key", &st2);
            bool ok600 = (st1.st_mode & 0777) == 0600 && (st2.st_mode & 0777) == 0600;
            if (!ok600) std::cout << "        (got " << std::oct << (st1.st_mode & 0777) << " and "
                                  << (st2.st_mode & 0777) << std::dec << ")\n";
            CHECK(ok600, "private key files are only readable by the owner (600)");
            std::remove("test_perm.key");
            std::remove("test_perm_cs.key");
        }
    }

    // CS key files round trip
    {
        save_cs_private_key("test_cs_priv.key", bank_keys.cs);
        save_cs_public_key("test_cs_pub.key", bank_keys.cs.publicKey);
        KeyPair loaded = load_cs_private_key("test_cs_priv.key");
        PublicKey loaded_pub = load_cs_public_key("test_cs_pub.key");
        Point m = scalar_mult(777, curve_G());
        Point back = pkc_decrypt(pkc_encrypt(m, loaded_pub), loaded.privateKey);
        CHECK(encode_point(back) == encode_point(m) &&
              encode_point(loaded.publicKey.H) == encode_point(bank_keys.cs.publicKey.H),
              "Cramer-Shoup key files save/load");
        std::remove("test_cs_priv.key");
        std::remove("test_cs_pub.key");
    }

    // two sessions should never get the same master secret (fresh temp keys each time)
    {
        Bytes masters[2];
        for (int i = 0; i < 2; i++) {
            int sv[2];
            socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
            Bytes server_master;
            std::thread t([&] { server_master = server_handshake(sv[1], bank_keys); });
            masters[i] = client_handshake(sv[0], bank_pub);
            t.join();
            CHECK(masters[i] == server_master, "ATM and bank get the same master secret");
            close(sv[0]);
            close(sv[1]);
        }
        CHECK(masters[0] != masters[1], "each session gets a different master secret");
    }
}

static void test_over_channel(Bank& bank) {
    std::cout << "Full session over the secure channel:\n";

    // normal session
    {
        std::thread t;
        int fd = start_session(bank, t);
        SecureChannel ch(fd, client_handshake(fd, bank_pub), true);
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

    // what actually goes over the wire should be encrypted (AES), not readable text
    {
        int sv[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
        Bytes master = random_bytes(32);
        SecureChannel atm(sv[0], master, true), bank_end(sv[1], master, false);
        Message req;
        req.set("op", Op::LOGIN); req.set("account", "1001"); req.set("pin", "1234");
        Bytes frame = atm.seal(req);
        std::string wire = to_string(frame);
        CHECK(wire.find("pin=1234") == std::string::npos && wire.find("LOGIN") == std::string::npos,
              "PIN and op are not readable on the wire");
        Bytes frame2 = atm.seal(req);
        CHECK(frame != frame2, "same message encrypts differently each time (random IV)");
        close(sv[0]);
        close(sv[1]);
    }

    // tampered record: flip one bit, server should hang up
    {
        std::thread t;
        int fd = start_session(bank, t);
        SecureChannel ch(fd, client_handshake(fd, bank_pub), true);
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
        SecureChannel ch(fd, client_handshake(fd, bank_pub), true);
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
    bank_keys.sign = ecc_generate_keypair();
    bank_keys.cs = generate_keypair();
    bank_pub.sign = bank_keys.sign.pub;
    bank_pub.cs = bank_keys.cs.publicKey;

    test_sha_hmac();
    test_protocol();
    test_bank_logic(bank);
    test_ecc();
    test_handshake(bank);
    test_over_channel(bank);

    std::remove("test_accounts.txt");
    std::remove("test_accounts.txt.log");
    std::remove("test_accounts.txt.paillier.key");
    std::cout << "\n" << passed << " passed, " << failed << " failed\n";
    return failed ? 1 : 0;
}
