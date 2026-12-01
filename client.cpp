// client.cpp - the ATM client
//
// usage: ./client [host] [port] [bank public key file]
//
// The ATM needs bank_public.key (made by the server the first time it runs)
// so it can check it's talking to the real bank.
#include "utils.h"
#include "ssh.h"
#include "bank.h"
#include <csignal>
#include <iostream>
#include <unistd.h>

static std::string prompt(const std::string& text) {
    std::cout << text;
    std::string s;
    if (!std::getline(std::cin, s)) throw std::runtime_error("input closed");
    return s;
}

// send one request, wait for the answer, print the error if there was one
static bool do_request(SecureChannel& ch, const Message& req, Message& resp) {
    ch.send(req);
    resp = ch.recv();
    if (resp.get("status") != STATUS_OK) {
        std::cout << "  Error: " << resp.get("msg") << "\n";
        return false;
    }
    return true;
}

static void show_balance(const Message& resp) {
    int64_t cents;
    if (parse_int(resp.get("balance"), cents))
        std::cout << "  Balance: " << format_cents(cents) << "\n";
}

int main(int argc, char** argv) {
    signal(SIGPIPE, SIG_IGN);
    std::string host = argc > 1 ? argv[1] : "127.0.0.1";
    int port = argc > 2 ? std::stoi(argv[2]) : 5555;
    std::string key_file = argc > 3 ? argv[3] : "bank_public.key";

    Point bank_pub;
    try {
        bank_pub = load_public_key(key_file);
    } catch (std::exception& e) {
        std::cerr << "Can't load the bank's public key (" << key_file << "): " << e.what() << "\n"
                  << "Run the server once to make it, then copy it next to the ATM.\n";
        return 1;
    }

    int fd;
    try {
        fd = connect_to(host, port);
    } catch (std::exception& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }

    try {
        Bytes master = client_handshake(fd, bank_pub);
        SecureChannel ch(fd, master, /*is_client=*/true);
        std::cout << "Bank identity verified, secure connection established.\n";

        // login
        Message resp;
        while (true) {
            Message req;
            req.set("op", Op::LOGIN);
            req.set("account", prompt("Account number: "));
            req.set("pin", prompt("PIN: "));
            if (do_request(ch, req, resp)) break;
            if (resp.get("msg").find("locked") != std::string::npos) {
                close(fd);
                return 1;
            }
        }

        while (true) {
            std::cout << "\n1) Check balance\n2) Deposit\n3) Withdraw\n4) Quit\n";
            std::string choice = prompt("> ");
            Message req;

            if (choice == "1") {
                req.set("op", Op::BALANCE);
                if (do_request(ch, req, resp)) show_balance(resp);
            } else if (choice == "2" || choice == "3") {
                int64_t cents;
                if (!parse_dollars(prompt("Amount (e.g. 20 or 12.50): $"), cents)) {
                    std::cout << "  Not a valid amount.\n";
                    continue;
                }
                req.set("op", choice == "2" ? Op::DEPOSIT : Op::WITHDRAW);
                req.set("amount", std::to_string(cents));
                if (do_request(ch, req, resp)) {
                    std::cout << "  " << resp.get("msg") << "\n";
                    show_balance(resp);
                }
            } else if (choice == "4") {
                req.set("op", Op::LOGOUT);
                do_request(ch, req, resp);
                std::cout << "Goodbye.\n";
                break;
            } else {
                std::cout << "  Pick 1-4.\n";
            }
        }
    } catch (HandshakeError& e) {
        std::cerr << "Handshake failed: " << e.what() << "\n";
    } catch (ChannelError& e) {
        std::cerr << "Security error: " << e.what() << "\n";
    } catch (std::exception& e) {
        std::cerr << "Connection error: " << e.what() << "\n";
    }
    close(fd);
    return 0;
}
