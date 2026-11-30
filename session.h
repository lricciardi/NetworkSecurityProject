// session.h - server side logic for one connected ATM
#pragma once
#include "bank.h"
#include "protocol.h"

// Runs one whole session on an already accepted socket: handshake, then the
// request/response loop. Closes fd when done.
void handle_client(int fd, Bank& bank);

// Turns one request into one response. Split out from handle_client so it's easy to test.
// logged_in_account is "" until LOGIN works.
Message process_request(const Message& req, Bank& bank, std::string& logged_in_account);
