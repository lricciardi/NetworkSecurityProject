// server.cpp - the bank
//
// usage: ./bank_server [port] [accounts file]
//
// The first time it runs it makes the bank's key pairs (ECDSA + Cramer-Shoup):
//   bank_private.key, bank_cs_private.key  - stay on the server, never share them
//   bank_public.key, bank_cs_public.key    - copy these to every ATM
#include "utils.h"
#include "ssh.h"
#include "bank.h"
#include <csignal>
#include <fstream>
#include <iostream>
#include <sys/socket.h>
#include <thread>

int main(int argc, char** argv) {
    signal(SIGPIPE, SIG_IGN);  // a client disconnecting shouldn't kill the whole server
    int port = argc > 1 ? std::stoi(argv[1]) : 5555;
    std::string file = argc > 2 ? argv[2] : "accounts.txt";

    Bank bank(file);
    if (!bank.load()) {
        std::cout << "No accounts file found, creating demo accounts:\n"
                  << "  account 1001  PIN 1234  balance $500.00\n"
                  << "  account 1002  PIN 4321  balance $50.00\n";
        bank.create_account("1001", "1234", 50000);
        bank.create_account("1002", "4321", 5000);
    }

    // load the bank's long term keys (ECDSA + Cramer-Shoup), or make them on the first run
    BankKeys bank_keys;
    if (std::ifstream("bank_private.key") && std::ifstream("bank_cs_private.key")) {
        bank_keys.sign = load_private_key("bank_private.key");
        bank_keys.cs = load_cs_private_key("bank_cs_private.key");
    } else {
        std::cout << "No bank keys found, generating new ones:\n"
                  << "  bank_private.key, bank_cs_private.key  (keep these secret)\n"
                  << "  bank_public.key, bank_cs_public.key    (give these to the ATMs)\n";
        bank_keys.sign = ecc_generate_keypair();
        bank_keys.cs = generate_keypair();
        save_private_key("bank_private.key", bank_keys.sign);
        save_public_key("bank_public.key", bank_keys.sign.pub);
        save_cs_private_key("bank_cs_private.key", bank_keys.cs);
        save_cs_public_key("bank_cs_public.key", bank_keys.cs.publicKey);
    }

    int lfd = listen_on(port);
    std::cout << "Bank server listening on port " << port << "\n";

    while (true) {
        int cfd = accept(lfd, nullptr, nullptr);
        if (cfd < 0) continue;
        // one thread per ATM. Bank has its own lock so this is safe.
        std::thread(handle_client, cfd, std::ref(bank), std::cref(bank_keys)).detach();
    }
}
