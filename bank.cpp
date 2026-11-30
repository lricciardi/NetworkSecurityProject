// bank.cpp
//
// File format (one account per line):
//     <account id> <salt hex> <pin hash hex> <balance in cents> <failed attempts>
#include "bank.h"
#include "hmac.h"
#include "rng.h"
#include "sha256.h"
#include <cstdio>
#include <ctime>
#include <fstream>
#include <sstream>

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
