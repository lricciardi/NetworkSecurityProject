// session.cpp
#include "session.h"
#include "channel.h"
#include "handshake.h"
#include "net.h"
#include <cctype>
#include <iostream>
#include <unistd.h>

static Message ok_msg(const std::string& text) {
    Message m;
    m.set("status", STATUS_OK);
    m.set("msg", text);
    return m;
}

static Message error_msg(const std::string& text) {
    Message m;
    m.set("status", STATUS_ERROR);
    m.set("msg", text);
    return m;
}

static bool all_digits(const std::string& s, size_t min_len, size_t max_len) {
    if (s.size() < min_len || s.size() > max_len) return false;
    for (char c : s)
        if (!isdigit((unsigned char)c)) return false;
    return true;
}

static Message txn_error(TxnResult r) {
    switch (r) {
        case TxnResult::NO_ACCOUNT: return error_msg("account not found");
        case TxnResult::BAD_AMOUNT: return error_msg("invalid amount");
        case TxnResult::INSUFFICIENT_FUNDS: return error_msg("insufficient funds");
        case TxnResult::OVER_LIMIT: return error_msg("amount over limit");
        default: return error_msg("transaction failed");
    }
}

Message process_request(const Message& req, Bank& bank, std::string& acct) {
    std::string op = req.get("op");

    if (op == Op::LOGIN) {
        if (!acct.empty()) return error_msg("already logged in");
        std::string id = req.get("account"), pin = req.get("pin");
        if (!all_digits(id, 4, 12) || !all_digits(pin, 4, 6)) return error_msg("invalid account or PIN");
        LoginResult r = bank.login(id, pin);
        if (r == LoginResult::LOCKED) return error_msg("card locked, too many wrong PINs");
        if (r != LoginResult::OK) return error_msg("invalid account or PIN");
        acct = id;
        return ok_msg("welcome");
    }

    if (op == Op::LOGOUT) {
        acct.clear();
        return ok_msg("goodbye");
    }

    // everything below here needs a logged in user
    if (acct.empty()) return error_msg("not logged in");

    if (op == Op::BALANCE) {
        int64_t bal;
        if (!bank.balance(acct, bal)) return error_msg("account not found");
        Message m = ok_msg("balance");
        m.set("balance", std::to_string(bal));
        return m;
    }

    if (op == Op::DEPOSIT || op == Op::WITHDRAW) {
        int64_t amount, new_bal;
        if (!parse_int(req.get("amount"), amount) || amount <= 0) return error_msg("invalid amount");
        TxnResult r = (op == Op::DEPOSIT) ? bank.deposit(acct, amount, new_bal)
                                          : bank.withdraw(acct, amount, new_bal);
        if (r != TxnResult::OK) return txn_error(r);
        Message m = ok_msg(op == Op::DEPOSIT ? "deposit complete" : "withdrawal complete");
        m.set("balance", std::to_string(new_bal));
        return m;
    }

    return error_msg("unknown operation");
}

void handle_client(int fd, Bank& bank) {
    try {
        Bytes master = server_handshake(fd);
        SecureChannel ch(fd, master, /*is_client=*/false);
        std::string acct;
        while (true) {
            Message req = ch.recv();
            Message resp;
            try {
                resp = process_request(req, bank, acct);
            } catch (std::exception& e) {
                resp = error_msg("server error");
            }
            ch.send(resp);
            if (req.get("op") == Op::LOGOUT) break;
        }
    } catch (ChannelError& e) {
        // somebody messed with the traffic, drop the connection right away
        std::cerr << "[server] security error, closing connection: " << e.what() << "\n";
    } catch (std::exception& e) {
        std::cerr << "[server] connection ended: " << e.what() << "\n";
    }
    close(fd);
}
