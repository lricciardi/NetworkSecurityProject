// server.cpp - the bank
//
// usage: ./bank_server [port] [accounts file]
//
// The first time it runs it makes the bank's ECC key pair:
//   bank_private.key  - stays on the server, never share it
//   bank_public.key   - copy this to every ATM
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

    // load the bank's long term signing key, or make one if this is the first run
    EccKeyPair bank_key;
    if (std::ifstream("bank_private.key")) {
        bank_key = load_private_key("bank_private.key");
    } else {
        std::cout << "No bank key found, generating a new ECC key pair:\n"
                  << "  bank_private.key (keep this secret)\n"
                  << "  bank_public.key  (give this to the ATMs)\n";
        bank_key = ecc_generate_keypair();
        save_private_key("bank_private.key", bank_key);
        save_public_key("bank_public.key", bank_key.pub);
    }

    int lfd = listen_on(port);
    std::cout << "Bank server listening on port " << port << "\n";

    while (true) {
        int cfd = accept(lfd, nullptr, nullptr);
        if (cfd < 0) continue;
        // one thread per ATM. Bank has its own lock so this is safe.
        std::thread(handle_client, cfd, std::ref(bank), std::cref(bank_key)).detach();
    }
}
