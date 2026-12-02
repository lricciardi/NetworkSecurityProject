#pragma once
#include <map>
#include <mutex>
#include "paillier.h"
#include "utils.h"
#include "ssh.h"

// ===== bank =====
// the bank's account "database" (a text file) and the actual operations

enum class LoginResult { OK, BAD_CREDENTIALS, LOCKED };
enum class TxnResult { OK, NO_ACCOUNT, BAD_AMOUNT, INSUFFICIENT_FUNDS, OVER_LIMIT };

const int MAX_PIN_ATTEMPTS = 3;
const int64_t MAX_WITHDRAW_CENTS = 100000;   // $1,000 per withdrawal, like a real ATM
const int64_t MAX_DEPOSIT_CENTS = 1000000;   // $10,000 per deposit
const int64_t MAX_BALANCE_CENTS = 100000000000LL;

struct Account {
    Bytes salt;          // random per account
    Bytes pin_hash;      // never store the PIN itself
    Paillier::CipherText balance; // encrypted balance in cents
    int failed_attempts = 0;
};

class Bank {
public:
    explicit Bank(const std::string& path);

    bool load();  // false if the file doesn't exist yet
    void create_account(const std::string& id, const std::string& pin, int64_t balance);

    LoginResult login(const std::string& id, const std::string& pin);
    bool balance(const std::string& id, int64_t& out);
    TxnResult deposit(const std::string& id, int64_t amount, int64_t& new_balance);
    TxnResult withdraw(const std::string& id, int64_t amount, int64_t& new_balance);

private:
    void save();  // caller must hold mu_
    void log(const std::string& line);

    void load_or_create_paillier_keys();

    Paillier::KeyPair paillier_keys_;
    std::mutex mu_;  // one lock for everything, so two ATMs can't race on the same account
    std::map<std::string, Account> accounts_;
    std::string path_;
};

Bytes hash_pin(const Bytes& salt, const std::string& pin);

// ===== session =====
// server side logic for one connected ATM

// Runs one whole session on an already accepted socket: the handshake (signed
// with the bank keys), then the request/response loop. Closes fd when done.
void handle_client(int fd, Bank& bank, const BankKeys& bank_keys);

// Turns one request into one response. Split out from handle_client so it's easy to test.
// logged_in_account is "" until LOGIN works.
Message process_request(const Message& req, Bank& bank, std::string& logged_in_account);
