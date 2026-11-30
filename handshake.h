// handshake.h - negotiates the shared master secret for a session
//
// Both functions return the same 32 byte master secret on each side.
// channel.cpp turns that into the actual encryption and MAC keys.
//
// TODO(team): the version in handshake.cpp is a STUB. It sends random nonces in the clear
// and hashes them, so anyone watching the wire can compute the secret.
// Replace the insides with the real ECC key exchange (ECDH) + signature check on the
// server's public key. As long as both sides end up with the same 32 bytes,
// the banking code doesn't need to change.
#pragma once
#include "common.h"

Bytes client_handshake(int fd);
Bytes server_handshake(int fd);
