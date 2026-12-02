// client.cpp - the ATM client
//
// usage: ./client [host] [port]
//
// The ATM needs bank_public.key and bank_cs_public.key (made by the server the
// first time it runs) to check it's the real bank and to encrypt its secret to it.
#include "utils.h"
#include "ssh.h"
#include "bank.h"
#include <csignal>
#include <iostream>
#include <termios.h>
#include <unistd.h>

static std::string prompt(const std::string& text) {
    std::cout << text;
    std::string s;
    if (!std::getline(std::cin, s)) throw std::runtime_error("input closed");
    return s;
}

// same as prompt() but doesn't show what you type, like a real ATM.
// turns off terminal echo while reading, then turns it back on
static std::string prompt_hidden(const std::string& text) {
    termios old_settings;
    bool is_terminal = tcgetattr(STDIN_FILENO, &old_settings) == 0;
    if (is_terminal) {
        termios no_echo = old_settings;
        no_echo.c_lflag &= ~ECHO;
        tcsetattr(STDIN_FILENO, TCSANOW, &no_echo);
    }
    std::string s;
    try {
        s = prompt(text);
    } catch (...) {
        if (is_terminal) tcsetattr(STDIN_FILENO, TCSANOW, &old_settings);
        throw;
    }
    if (is_terminal) {
        tcsetattr(STDIN_FILENO, TCSANOW, &old_settings);
        std::cout << "\n";  // the enter key didn't echo, so add the newline ourselves
    }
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
    BankPublicKeys bank_pub;
    try {
        bank_pub.sign = load_public_key("bank_public.key");
        bank_pub.cs = load_cs_public_key("bank_cs_public.key");
    } catch (std::exception& e) {
        std::cerr << "Can't load the bank's public keys: " << e.what() << "\n"
                  << "Run the server once to make them, then copy bank_public.key and\n"
                  << "bank_cs_public.key next to the ATM.\n";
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
            req.set("pin", prompt_hidden("PIN: "));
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
