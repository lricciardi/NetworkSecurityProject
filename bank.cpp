#include <cstdio>
#include <ctime>
#include <fstream>
#include <sstream>
#include <cctype>
#include <iostream>
#include <unistd.h>
#include <stdexcept>
#include <fcntl.h>
#include <sys/stat.h>
#include "bank.h"

namespace {
// anonymous namespace helper functions

// GMP int to int64_t
int64_t to_int64(const mpz_class& val) {
    if (val < 0 || val > MAX_BALANCE_CENTS) {
        throw std::runtime_error("Balance out of valid range");
    }
    return std::stoll(val.get_str(10));
}

// check if accounts file has (non-whitespace) data
bool file_has_data(const std::string& path) {
    std::ifstream f(path);
    std::string contents;
    return static_cast<bool>(f >> contents);
}

} // namespace

// ===== bank =====
//
// File format (one account per line):
//     <account id> <salt hex> <pin hash hex> <encrypted balance in cents> <failed attempts>

// salted + iterated so a stolen accounts file doesn't just give away all the PINs
// (4 digit PINs are tiny, so this only slows an attacker down, but it's better than nothing)
Bytes hash_pin(const Bytes& salt, const std::string& pin) {
    Bytes h = concat(salt, to_bytes(pin));
    for (int i = 0; i < 10000; i++) h = sha256(concat(h, salt));
    return h;
}

Bank::Bank(const std::string& path) : path_(path) {
    load_or_create_paillier_keys();
}

void Bank::load_or_create_paillier_keys() {
    // try and find existing keypair in file or make new key if no such file
    const std::string key_path = path_ + ".paillier.key";

    // try and load from file
    {
        std::ifstream f(key_path);
        if (f) {
            std::string n, g, lambda, mu;
            if (!(f >> n >> g >> lambda >> mu)) {
                throw std::runtime_error("Corrupt Paillier key file");
            }

            // set publickey
            paillier_keys_.publicKey.n = mpz_class(n, 10);
            paillier_keys_.publicKey.g = mpz_class(g, 10);
            paillier_keys_.publicKey.n_squared = 
                paillier_keys_.publicKey.n * paillier_keys_.publicKey.n;

            // set privatekey
            paillier_keys_.privateKey.lambda = mpz_class(lambda, 10);
            paillier_keys_.privateKey.mu = mpz_class(mu, 10);

            // validate keypair
            if (paillier_keys_.publicKey.n <= 0 || 
                paillier_keys_.publicKey.n <= MAX_BALANCE_CENTS ||
                paillier_keys_.privateKey.lambda <= 0 ||
                paillier_keys_.privateKey.mu <= 0 || 
                (paillier_keys_.privateKey.lambda 
                    * paillier_keys_.privateKey.mu) % paillier_keys_.publicKey.n != 1) {
                throw std::runtime_error("Invalid Paillier key loaded");
            }
            return;
        }
    }

    if (file_has_data(path_)) {
        // we have data but no key file which should exist
        throw std::runtime_error("Expected Paillier key file could not be found");
    }

    // no key file, generate new key
    do {
        paillier_keys_ = Paillier::generate_keypair();
    } while (paillier_keys_.publicKey.n <= MAX_BALANCE_CENTS);

    // write to file
    // create temp file with owner-only permissions
    const std::string tmp = key_path + ".tmp";
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL, S_IRUSR | S_IWUSR);
    if (fd < 0) {
        throw std::runtime_error("Couldn't create Paillier key file");
    }
    FILE* f = fdopen(fd, "w");
    if (!f) {
        close(fd);
        std::remove(tmp.c_str());
        throw std::runtime_error("Couldn't open Paillier key file");
    }

    if (fprintf(f, "%s\n%s\n%s\n%s\n",
        paillier_keys_.publicKey.n.get_str(10).c_str(),
        paillier_keys_.publicKey.g.get_str(10).c_str(),
        paillier_keys_.privateKey.lambda.get_str(10).c_str(),
        paillier_keys_.privateKey.mu.get_str(10).c_str()) < 0 ||
        fflush(f) != 0 ||
        fsync(fd) != 0) {

        fclose(f);
        std::remove(tmp.c_str());
        throw std::runtime_error("Could not write Paillier key file");
    }

    if (fclose(f) != 0) {
        std::remove(tmp.c_str());
        throw std::runtime_error("Could not close Paillier key file");
    }

    if (std::rename(tmp.c_str(), key_path.c_str()) != 0) {
        std::remove(tmp.c_str());
        throw std::runtime_error("could not save Paillier key file");
    }
}

bool Bank::load() {
    std::lock_guard<std::mutex> lock(mu_);
    std::ifstream f(path_);
    if (!f) return false;
    std::string line;
    while (std::getline(f, line)) {
        if (line.empty()) continue;
        std::istringstream in(line);
        std::string id, salt, hash, encrypted_balance;
        Account a;
        if (!(in >> id >> salt >> hash >> encrypted_balance >> a.failed_attempts))
            throw std::runtime_error("corrupt accounts file");
        a.salt = from_hex(salt);
        a.pin_hash = from_hex(hash);
        a.balance.c = mpz_class(encrypted_balance, 10);
        // validate balance
        mpz_class balance = Paillier::decrypt(a.balance, paillier_keys_);
        if (balance < 0 || balance > MAX_BALANCE_CENTS) {
            throw std::runtime_error("invalid account balance");
        }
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
              << a.balance.c.get_str(10) << " " << a.failed_attempts << "\n";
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
    if (balance < 0 || balance > MAX_BALANCE_CENTS) {
        throw std::invalid_argument("Invalid initial balance");
    }
    a.balance = Paillier::encrypt(mpz_class(balance), paillier_keys_.publicKey);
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

    mpz_class decrypted = Paillier::decrypt(it->second.balance, paillier_keys_);
    out = to_int64(decrypted);
    return true;
}

TxnResult Bank::deposit(const std::string& id, int64_t amount, int64_t& new_balance) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = accounts_.find(id);
    if (it == accounts_.end()) return TxnResult::NO_ACCOUNT;
    if (amount <= 0) return TxnResult::BAD_AMOUNT;
    mpz_class current = Paillier::decrypt(it->second.balance, paillier_keys_);
    if (amount > MAX_DEPOSIT_CENTS || current + amount > MAX_BALANCE_CENTS)
        return TxnResult::OVER_LIMIT;

    Paillier::CipherText encrypted_amount = Paillier::encrypt(
        mpz_class(amount), paillier_keys_.publicKey);
    it->second.balance = Paillier::add(it->second.balance, encrypted_amount,
        paillier_keys_.publicKey);
    new_balance = to_int64(Paillier::decrypt(it->second.balance, paillier_keys_));
    save();
    log("DEPOSIT " + id + " " + std::to_string(amount));
    return TxnResult::OK;
}

TxnResult Bank::withdraw(const std::string& id, int64_t amount, int64_t& new_balance) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = accounts_.find(id);
    if (it == accounts_.end()) return TxnResult::NO_ACCOUNT;
    if (amount <= 0) return TxnResult::BAD_AMOUNT;
    if (amount > MAX_WITHDRAW_CENTS) return TxnResult::OVER_LIMIT;
    mpz_class current = Paillier::decrypt(it->second.balance, paillier_keys_);
    if (amount > current) return TxnResult::INSUFFICIENT_FUNDS;

    Paillier::CipherText neg_amount = Paillier::encrypt(
        paillier_keys_.publicKey.n - amount,
        paillier_keys_.publicKey);
    it->second.balance = Paillier::add(
        it->second.balance, 
        neg_amount, paillier_keys_.publicKey);
    new_balance = to_int64(Paillier::decrypt(it->second.balance, paillier_keys_));
    save();
    log("WITHDRAW " + id + " " + std::to_string(amount));
    return TxnResult::OK;
}

// ===== session =====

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

void handle_client(int fd, Bank& bank, const BankKeys& bank_keys) {
    try {
        Bytes master = server_handshake(fd, bank_keys);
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
