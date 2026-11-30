#include <cstdio>
#include <ctime>
#include <fstream>
#include <sstream>
#include <cctype>
#include <iostream>
#include <unistd.h>
#include "bank.h"

// ----------------------------------------------------------------------------
// bank
//
// File format (one account per line):
//     <account id> <salt hex> <pin hash hex> <balance in cents> <failed attempts>

// salted + iterated so a stolen accounts file doesn't just give away all the PINs
// (4 digit PINs are tiny, so this only slows an attacker down, but it's better than nothing)
Bytes hash_pin(const Bytes& salt, const std::string& pin) {
    Bytes h = concat(salt, to_bytes(pin));
    for (int i = 0; i < 10000; i++) h = sha256(concat(h, salt));
    return h;
}

Bank::Bank(const std::string& path) : path_(path) {}

bool Bank::load() {
    std::lock_guard<std::mutex> lock(mu_);
    std::ifstream f(path_);
    if (!f) return false;
    std::string line;
    while (std::getline(f, line)) {
        if (line.empty()) continue;
        std::istringstream in(line);
        std::string id, salt, hash;
        Account a;
        if (!(in >> id >> salt >> hash >> a.balance >> a.failed_attempts))
            throw std::runtime_error("corrupt accounts file");
        a.salt = from_hex(salt);
        a.pin_hash = from_hex(hash);
        accounts_[id] = a;
    }
    return true;
}

void Bank::save() {
    // write to a temp file then rename, so a crash mid-write can't wipe out the file
    std::string tmp = path_ + ".tmp";
    {
        std::ofstream f(tmp);
        for (auto& kv : accounts_) {
            const Account& a = kv.second;
            f << kv.first << " " << to_hex(a.salt) << " " << to_hex(a.pin_hash) << " "
              << a.balance << " " << a.failed_attempts << "\n";
        }
    }
    std::rename(tmp.c_str(), path_.c_str());
}

void Bank::log(const std::string& line) {
    std::ofstream f(path_ + ".log", std::ios::app);
    std::time_t t = std::time(nullptr);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", std::localtime(&t));
    f << buf << "  " << line << "\n";
}

void Bank::create_account(const std::string& id, const std::string& pin, int64_t balance) {
    std::lock_guard<std::mutex> lock(mu_);
    Account a;
    a.salt = random_bytes(16);
    a.pin_hash = hash_pin(a.salt, pin);
    a.balance = balance;
    accounts_[id] = a;
    save();
}

LoginResult Bank::login(const std::string& id, const std::string& pin) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = accounts_.find(id);
    if (it == accounts_.end()) {
        log("LOGIN FAIL unknown account " + id);
        return LoginResult::BAD_CREDENTIALS;  // same answer as wrong PIN on purpose
    }
    Account& a = it->second;
    if (a.failed_attempts >= MAX_PIN_ATTEMPTS) {
        log("LOGIN BLOCKED " + id + " (locked)");
        return LoginResult::LOCKED;
    }
    if (!constant_time_equal(hash_pin(a.salt, pin), a.pin_hash)) {
        a.failed_attempts++;
        save();
        log("LOGIN FAIL " + id + " attempt " + std::to_string(a.failed_attempts));
        return a.failed_attempts >= MAX_PIN_ATTEMPTS ? LoginResult::LOCKED : LoginResult::BAD_CREDENTIALS;
    }
    a.failed_attempts = 0;
    save();
    log("LOGIN OK " + id);
    return LoginResult::OK;
}

bool Bank::balance(const std::string& id, int64_t& out) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = accounts_.find(id);
    if (it == accounts_.end()) return false;
    out = it->second.balance;
    return true;
}

TxnResult Bank::deposit(const std::string& id, int64_t amount, int64_t& new_balance) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = accounts_.find(id);
    if (it == accounts_.end()) return TxnResult::NO_ACCOUNT;
    if (amount <= 0) return TxnResult::BAD_AMOUNT;
    if (amount > MAX_DEPOSIT_CENTS || it->second.balance + amount > MAX_BALANCE_CENTS)
        return TxnResult::OVER_LIMIT;
    it->second.balance += amount;
    new_balance = it->second.balance;
    save();
    log("DEPOSIT " + id + " " + std::to_string(amount) + " -> " + std::to_string(new_balance));
    return TxnResult::OK;
}

TxnResult Bank::withdraw(const std::string& id, int64_t amount, int64_t& new_balance) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = accounts_.find(id);
    if (it == accounts_.end()) return TxnResult::NO_ACCOUNT;
    if (amount <= 0) return TxnResult::BAD_AMOUNT;
    if (amount > MAX_WITHDRAW_CENTS) return TxnResult::OVER_LIMIT;
    if (amount > it->second.balance) return TxnResult::INSUFFICIENT_FUNDS;
    it->second.balance -= amount;
    new_balance = it->second.balance;
    save();
    log("WITHDRAW " + id + " " + std::to_string(amount) + " -> " + std::to_string(new_balance));
    return TxnResult::OK;
}

// ----------------------------------------------------------------------------
// session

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
