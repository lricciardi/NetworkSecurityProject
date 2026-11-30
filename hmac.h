// hmac.h - HMAC-SHA256 (RFC 2104) on top of our sha256
#pragma once
#include "common.h"

Bytes hmac_sha256(const Bytes& key, const Bytes& msg);

// compares two tags without stopping early, so timing doesn't leak how many bytes matched
bool constant_time_equal(const Bytes& a, const Bytes& b);
