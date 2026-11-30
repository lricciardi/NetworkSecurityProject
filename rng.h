// rng.h - our own random number generator (hash based DRBG)
#pragma once
#include "common.h"

// Returns n random bytes. Thread safe (server handles clients on separate threads).
Bytes random_bytes(size_t n);
